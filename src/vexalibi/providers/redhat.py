"""Proveedor Red Hat CSAF VEX 2.0."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from vexalibi.models.vex import (
    ClaimProduct,
    Justification,
    ProviderDocument,
    ProviderId,
    SourceRef,
    VexClaim,
    VexFormat,
    VexStatus,
)
from vexalibi.providers.base import (
    ProviderParseError,
    VexProvider,
    make_claim_id,
)

_CSAF_CVE_PATTERN = re.compile(r"^CVE-(\d{4})-\d{4,}$", re.IGNORECASE)

_STATUS_KEYS: tuple[tuple[str, VexStatus], ...] = (
    ("known_not_affected", VexStatus.NOT_AFFECTED),
    ("known_affected", VexStatus.AFFECTED),
    ("fixed", VexStatus.FIXED),
    ("under_investigation", VexStatus.UNDER_INVESTIGATION),
)


def _parse_datetime(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


@dataclass(frozen=True)
class _BaseProduct:
    name: str | None
    purls: tuple[str, ...]
    cpes: tuple[str, ...]


@dataclass(frozen=True)
class _ResolvedProduct:
    product_id: str
    name: str | None
    package_purls: tuple[str, ...]
    platform_purls: tuple[str, ...]
    cpes: tuple[str, ...]
    platform_name: str | None
    relationship_category: str | None


def _helper_values(helper: Any) -> tuple[list[str], list[str]]:
    if not isinstance(helper, dict):
        return [], []
    purls: list[str] = []
    cpes: list[str] = []
    purl = helper.get("purl")
    if isinstance(purl, str) and purl.strip():
        purls.append(purl.strip())
    cpe = helper.get("cpe")
    if isinstance(cpe, str) and cpe.strip():
        cpes.append(cpe.strip())
    return purls, cpes


def _base_product(product_obj: Any) -> tuple[str, _BaseProduct] | None:
    if not isinstance(product_obj, dict):
        return None
    product_id = product_obj.get("product_id")
    if not isinstance(product_id, str) or not product_id:
        return None
    purls, cpes = _helper_values(product_obj.get("product_identification_helper"))
    name = product_obj.get("name") if isinstance(product_obj.get("name"), str) else None
    return product_id, _BaseProduct(name=name, purls=tuple(purls), cpes=tuple(cpes))


class _ProductIndex:
    """Resuelve product_id de CSAF a PURLs de paquete y plataforma."""

    def __init__(self, product_tree: Any) -> None:
        self._base: dict[str, _BaseProduct] = {}
        self._relationships: dict[str, list[dict[str, Any]]] = {}
        self._cache: dict[str, _ResolvedProduct] = {}
        if isinstance(product_tree, dict):
            self._walk_branches(product_tree.get("branches"))
            self._add_full_product_names(product_tree.get("full_product_names"))
            self._add_relationships(product_tree.get("relationships"))

    def _walk_branches(self, branches: Any) -> None:
        if not isinstance(branches, list):
            return
        for branch in branches:
            if not isinstance(branch, dict):
                continue
            maybe = _base_product(branch.get("product"))
            if maybe is not None:
                product_id, info = maybe
                self._base.setdefault(product_id, info)
            self._walk_branches(branch.get("branches"))

    def _add_full_product_names(self, names: Any) -> None:
        if not isinstance(names, list):
            return
        for entry in names:
            maybe = _base_product(entry)
            if maybe is not None:
                product_id, info = maybe
                self._base.setdefault(product_id, info)

    def _add_relationships(self, relationships: Any) -> None:
        if not isinstance(relationships, list):
            return
        for rel in relationships:
            if not isinstance(rel, dict):
                continue
            full_name = rel.get("full_product_name")
            if not isinstance(full_name, dict):
                continue
            full_id = full_name.get("product_id")
            if not isinstance(full_id, str) or not full_id:
                continue
            maybe = _base_product(full_name)
            if maybe is not None:
                product_id, info = maybe
                self._base.setdefault(product_id, info)
            self._relationships.setdefault(full_id, []).append(rel)

    def resolve(self, product_id: str, _resolving: frozenset[str] = frozenset()) -> _ResolvedProduct:
        cached = self._cache.get(product_id)
        if cached is not None:
            return cached

        base = self._base.get(product_id)
        rels = self._relationships.get(product_id, [])
        package_purls: list[str] = []
        platform_purls: list[str] = []
        cpes: list[str] = []
        platform_names: list[str] = []
        category: str | None = None
        name: str | None = base.name if base is not None else None

        if base is not None:
            package_purls.extend(base.purls)
            cpes.extend(base.cpes)

        if product_id in _resolving:
            resolved = _ResolvedProduct(
                product_id=product_id,
                name=name or product_id,
                package_purls=tuple(dict.fromkeys(package_purls)),
                platform_purls=(),
                cpes=tuple(dict.fromkeys(cpes)),
                platform_name=None,
                relationship_category=None,
            )
            return resolved

        next_resolving = _resolving | {product_id}
        for rel in rels:
            full_name = rel.get("full_product_name")
            if isinstance(full_name, dict) and isinstance(full_name.get("name"), str):
                if name is None or name == product_id:
                    name = full_name["name"]
            if category is None and isinstance(rel.get("category"), str):
                category = rel["category"]

            ref = rel.get("product_reference")
            if isinstance(ref, str) and ref:
                comp = self.resolve(ref, next_resolving)
                # El componente referenciado es el paquete del producto completo.
                package_purls.extend(comp.package_purls or comp.platform_purls)
                cpes.extend(comp.cpes)

            platform_ref = rel.get("relates_to_product_reference")
            if isinstance(platform_ref, str) and platform_ref:
                platform = self.resolve(platform_ref, next_resolving)
                platform_purls.extend(platform.package_purls)
                platform_purls.extend(platform.platform_purls)
                cpes.extend(platform.cpes)
                if platform.name:
                    platform_names.append(platform.name)

        resolved = _ResolvedProduct(
            product_id=product_id,
            name=name or product_id,
            package_purls=tuple(dict.fromkeys(package_purls)),
            platform_purls=tuple(dict.fromkeys(platform_purls)),
            cpes=tuple(dict.fromkeys(cpes)),
            platform_name=platform_names[0] if platform_names else None,
            relationship_category=category,
        )
        self._cache[product_id] = resolved
        return resolved

    def has_relationship(self, product_id: str) -> bool:
        return bool(self._relationships.get(product_id))


class RedHatCSAFProvider(VexProvider):
    provider_id = ProviderId.REDHAT
    vex_format = VexFormat.CSAF_VEX
    display_name = "Red Hat"

    def document_url(self, cve: str) -> str:
        normalized = cve.strip().upper()
        match = _CSAF_CVE_PATTERN.match(normalized)
        if not match:
            raise ValueError(f"CVE inválido para Red Hat: {cve!r}")
        year = match.group(1)
        return (
            f"https://security.access.redhat.com/data/csaf/v2/vex/"
            f"{year}/cve-{year}-{normalized.split('-', 2)[2]}.json"
        )

    def parse_document(
        self,
        *,
        cve: str,
        url: str,
        raw: bytes,
        retrieved_at: datetime,
        content_sha256: str,
    ) -> ProviderDocument:
        normalized_cve = cve.strip().upper()
        try:
            data = json.loads(raw.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProviderParseError(f"JSON CSAF inválido: {exc}") from exc
        if not isinstance(data, dict):
            raise ProviderParseError("el documento CSAF debe ser un objeto JSON")
        document = data.get("document")
        if not isinstance(document, dict):
            raise ProviderParseError("CSAF sin objeto 'document'")
        if document.get("category") != "csaf_vex":
            raise ProviderParseError(
                f"document.category debe ser 'csaf_vex' (es {document.get('category')!r})"
            )

        tracking = document.get("tracking") if isinstance(document.get("tracking"), dict) else {}
        document_id = tracking.get("id") if isinstance(tracking.get("id"), str) else None
        version_raw = tracking.get("version")
        document_version = str(version_raw) if version_raw is not None else None
        issued_at = _parse_datetime(tracking.get("initial_release_date"))
        updated_at = _parse_datetime(tracking.get("current_release_date"))

        product_index = _ProductIndex(data.get("product_tree"))
        claims: list[VexClaim] = []
        warnings: list[str] = []
        unknown_product_ids: set[str] = set()
        vulnerabilities = data.get("vulnerabilities")
        if not isinstance(vulnerabilities, list):
            vulnerabilities = []

        found_cve = False
        for vuln_index, vuln in enumerate(vulnerabilities):
            if not isinstance(vuln, dict):
                continue
            vuln_cve = vuln.get("cve")
            if not isinstance(vuln_cve, str) or vuln_cve.strip().upper() != normalized_cve:
                continue
            found_cve = True

            justification_map: dict[str, list[Justification]] = {}
            flags = vuln.get("flags")
            if isinstance(flags, list):
                for flag in flags:
                    if not isinstance(flag, dict):
                        continue
                    label = flag.get("label")
                    try:
                        justification = Justification(label)
                    except ValueError:
                        if isinstance(label, str) and label.strip():
                            warnings.append(
                                "Etiqueta CSAF no reconocida como justificación VEX: "
                                f"{label!r}; no se usa."
                            )
                        continue
                    product_ids = flag.get("product_ids")
                    if not isinstance(product_ids, list):
                        continue
                    for product_id in product_ids:
                        if not isinstance(product_id, str) or not product_id:
                            continue
                        bucket = justification_map.setdefault(product_id, [])
                        if justification not in bucket:
                            bucket.append(justification)

            impact_map: dict[str, list[str]] = {}
            threats = vuln.get("threats")
            if isinstance(threats, list):
                for threat in threats:
                    if not isinstance(threat, dict):
                        continue
                    if threat.get("category") != "impact":
                        continue
                    details = threat.get("details")
                    if not isinstance(details, str) or not details.strip():
                        continue
                    product_ids = threat.get("product_ids")
                    if not isinstance(product_ids, list):
                        continue
                    for product_id in product_ids:
                        if not isinstance(product_id, str) or not product_id:
                            continue
                        bucket_text = impact_map.setdefault(product_id, [])
                        if details.strip() not in bucket_text:
                            bucket_text.append(details.strip())

            product_status = vuln.get("product_status")
            if not isinstance(product_status, dict):
                continue
            raw_pointer = f"/vulnerabilities/{vuln_index}"
            for status_key, status in _STATUS_KEYS:
                product_ids = product_status.get(status_key)
                if not isinstance(product_ids, list):
                    continue
                seen_for_status: set[str] = set()
                for product_id in product_ids:
                    if (
                        not isinstance(product_id, str)
                        or not product_id
                        or product_id in seen_for_status
                    ):
                        continue
                    seen_for_status.add(product_id)
                    resolved = product_index.resolve(product_id)
                    if not resolved.package_purls and not resolved.platform_purls:
                        unknown_product_ids.add(product_id)

                    product = ClaimProduct(
                        product_id=product_id,
                        name=resolved.name,
                        package_purls=list(resolved.package_purls),
                        platform_purls=list(resolved.platform_purls),
                        cpes=list(resolved.cpes),
                        platform_name=resolved.platform_name,
                        relationship_category=resolved.relationship_category,
                        source_names=[],
                    )
                    claim = VexClaim(
                        claim_id=make_claim_id(
                            provider=self.provider_id,
                            content_sha256=content_sha256,
                            cve=normalized_cve,
                            product_id=product_id,
                            status=status.value,
                            raw_pointer=raw_pointer,
                        ),
                        provider=self.provider_id,
                        format=self.vex_format,
                        cve=normalized_cve,
                        status=status,
                        product=product,
                        justifications=list(justification_map.get(product_id, [])),
                        impact_statements=list(impact_map.get(product_id, [])),
                        status_notes=None,
                        timestamp=updated_at,
                        source_ref=SourceRef(
                            document_id=document_id,
                            document_version=document_version,
                            document_url=url,
                            raw_pointer=raw_pointer,
                        ),
                    )
                    claims.append(claim)

        if not found_cve:
            warnings.append(
                f"El documento CSAF de Red Hat no contiene una entrada para {normalized_cve}."
            )
        for product_id in sorted(unknown_product_ids):
            warnings.append(
                f"Producto CSAF sin PURL resoluble en product_tree: {product_id!r}."
            )

        return ProviderDocument(
            provider=self.provider_id,
            format=self.vex_format,
            cve=normalized_cve,
            document_id=document_id,
            document_version=document_version,
            document_url=url,
            issued_at=issued_at,
            updated_at=updated_at,
            retrieved_at=retrieved_at,
            content_sha256=content_sha256,
            claims=claims,
            warnings=list(dict.fromkeys(warnings)),
        )
