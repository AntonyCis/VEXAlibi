"""Proveedor Ubuntu OpenVEX v0.2.0."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from vexalibi.matching import ParsedPurl, normalize_ubuntu_distro, parse_purl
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

_CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_OPENVEX_CONTEXT_MARKER = "openvex.dev/ns"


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


def _context_is_openvex(context: Any) -> bool:
    if isinstance(context, str):
        return _OPENVEX_CONTEXT_MARKER in context
    if isinstance(context, list):
        return any(
            isinstance(item, str) and _OPENVEX_CONTEXT_MARKER in item
            for item in context
        )
    return False


@dataclass(frozen=True)
class _ProductInfo:
    index: int
    product_id: str
    purls: tuple[str, ...]
    cpes: tuple[str, ...]
    parsed_purls: tuple[ParsedPurl, ...]


def _extract_product(product: Any, *, statement_index: int, product_index: int) -> _ProductInfo:
    if not isinstance(product, dict):
        return _ProductInfo(
            index=product_index,
            product_id=f"statement-{statement_index}-product-{product_index}",
            purls=(),
            cpes=(),
            parsed_purls=(),
        )

    urls: list[str] = []
    cpes: list[str] = []
    product_id: str | None = None

    raw_id = product.get("@id")
    if isinstance(raw_id, str) and raw_id.strip():
        product_id = raw_id.strip()
        if product_id.startswith("pkg:"):
            urls.append(product_id)

    identifiers = product.get("identifiers")
    if isinstance(identifiers, dict):
        raw_purl = identifiers.get("purl")
        if isinstance(raw_purl, str) and raw_purl.strip():
            urls.append(raw_purl.strip())
        for cpe_key in ("cpe22", "cpe23"):
            cpe = identifiers.get(cpe_key)
            if isinstance(cpe, str) and cpe.strip():
                cpes.append(cpe.strip())

    # Deduplicar PURLs preservando orden.
    unique_urls = tuple(dict.fromkeys(urls))
    unique_cpes = tuple(dict.fromkeys(cpes))
    parsed_list = tuple(
        parsed for parsed in (parse_purl(url) for url in unique_urls) if parsed is not None
    )
    if product_id is None:
        if unique_urls:
            product_id = unique_urls[0]
        else:
            product_id = f"statement-{statement_index}-product-{product_index}"
    return _ProductInfo(
        index=product_index,
        product_id=product_id,
        purls=unique_urls,
        cpes=unique_cpes,
        parsed_purls=parsed_list,
    )


def _source_names_by_product(products: list[_ProductInfo]) -> dict[int, list[str]]:
    """Infiere nombres fuente a partir de PURLs arch=source del mismo statement."""

    sources_by_release: dict[tuple[str, str | None], set[str]] = {}
    for product in products:
        for parsed in product.parsed_purls:
            if (parsed.qualifiers.get("arch") or "").lower() != "source":
                continue
            release = (
                normalize_ubuntu_distro(parsed.qualifiers.get("distro", "")),
                parsed.version,
            )
            sources_by_release.setdefault(release, set()).add(parsed.name)

    mapping: dict[int, list[str]] = {}
    for product in products:
        own_source_names: list[str] = []
        for parsed in product.parsed_purls:
            if (parsed.qualifiers.get("arch") or "").lower() == "source":
                own_source_names.append(parsed.name)
        if own_source_names:
            mapping[product.index] = sorted(set(own_source_names))
            continue

        candidate_names: set[str] = set()
        for parsed in product.parsed_purls:
            release = (
                normalize_ubuntu_distro(parsed.qualifiers.get("distro", "")),
                parsed.version,
            )
            names = sources_by_release.get(release, set())
            if len(names) == 1:
                candidate_names.update(names)
        mapping[product.index] = sorted(candidate_names)
    return mapping


class UbuntuOpenVEXProvider(VexProvider):
    provider_id = ProviderId.UBUNTU
    vex_format = VexFormat.OPENVEX
    display_name = "Ubuntu"

    def document_url(self, cve: str) -> str:
        normalized = cve.strip().upper()
        if not _CVE_PATTERN.match(normalized):
            raise ValueError(f"CVE inválido para Ubuntu: {cve!r}")
        year = normalized.split("-")[1]
        return (
            "https://raw.githubusercontent.com/canonical/ubuntu-security-notices/"
            f"main/vex/cve/{year}/{normalized}.json"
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
            raise ProviderParseError(f"JSON OpenVEX inválido: {exc}") from exc
        if not isinstance(data, dict):
            raise ProviderParseError("el documento OpenVEX debe ser un objeto JSON")
        if not _context_is_openvex(data.get("@context")):
            raise ProviderParseError(
                "el documento no declara un @context OpenVEX reconocible"
            )
        statements = data.get("statements")
        if not isinstance(statements, list):
            raise ProviderParseError("OpenVEX sin lista 'statements'")

        document_id = data.get("@id") if isinstance(data.get("@id"), str) else None
        version_raw = data.get("version")
        document_version = str(version_raw) if version_raw is not None else None
        issued_at = _parse_datetime(data.get("timestamp"))
        updated_at = _parse_datetime(data.get("last_updated")) or issued_at

        claims: list[VexClaim] = []
        warnings: list[str] = []
        found_cve = False

        for stmt_index, statement in enumerate(statements):
            if not isinstance(statement, dict):
                warnings.append(f"Statement OpenVEX {stmt_index} no es un objeto; se omite.")
                continue
            vulnerability = statement.get("vulnerability")
            if not isinstance(vulnerability, dict):
                continue
            name = vulnerability.get("name")
            if not isinstance(name, str) or name.strip().upper() != normalized_cve:
                continue
            found_cve = True

            raw_status = statement.get("status")
            try:
                status = VexStatus(raw_status)
            except ValueError:
                warnings.append(
                    f"Statement OpenVEX {stmt_index} con status no reconocido: {raw_status!r}; se omite."
                )
                continue

            justifications: list[Justification] = []
            raw_justification = statement.get("justification")
            if raw_justification not in (None, ""):
                try:
                    justifications.append(Justification(raw_justification))
                except ValueError:
                    warnings.append(
                        f"Statement OpenVEX {stmt_index} con justification no reconocida: "
                        f"{raw_justification!r}; no cuenta como justificación."
                    )

            impact_statements: list[str] = []
            raw_impact = statement.get("impact_statement")
            if isinstance(raw_impact, str) and raw_impact.strip():
                impact_statements.append(raw_impact.strip())

            raw_notes = statement.get("status_notes")
            status_notes = (
                raw_notes.strip() if isinstance(raw_notes, str) and raw_notes.strip() else None
            )

            raw_products = statement.get("products")
            if not isinstance(raw_products, list) or not raw_products:
                warnings.append(
                    f"Statement OpenVEX {stmt_index} sin productos; no se puede aplicar."
                )
                continue

            products = [
                _extract_product(
                    product, statement_index=stmt_index, product_index=product_index
                )
                for product_index, product in enumerate(raw_products)
            ]
            source_names = _source_names_by_product(products)
            timestamp = _parse_datetime(statement.get("timestamp")) or issued_at
            raw_pointer = f"/statements/{stmt_index}"

            for product in products:
                claim = VexClaim(
                    claim_id=make_claim_id(
                        provider=self.provider_id,
                        content_sha256=content_sha256,
                        cve=normalized_cve,
                        product_id=product.product_id,
                        status=status.value,
                        raw_pointer=raw_pointer,
                    ),
                    provider=self.provider_id,
                    format=self.vex_format,
                    cve=normalized_cve,
                    status=status,
                    product=ClaimProduct(
                        product_id=product.product_id,
                        name=None,
                        package_purls=list(product.purls),
                        platform_purls=[],
                        cpes=list(product.cpes),
                        platform_name=None,
                        relationship_category=None,
                        source_names=source_names.get(product.index, []),
                    ),
                    justifications=list(justifications),
                    impact_statements=list(impact_statements),
                    status_notes=status_notes,
                    timestamp=timestamp,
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
                f"El documento OpenVEX de Ubuntu no contiene statements para {normalized_cve}."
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
            warnings=warnings,
        )
