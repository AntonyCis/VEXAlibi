"""Emparejamiento de PURLs, cobertura de productos y claves entre proveedores."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from packageurl import PackageURL

from vexalibi.models.findings import Component, ObservedFinding
from vexalibi.models.vex import VexClaim, VexStatus


@dataclass(frozen=True)
class ParsedPurl:
    type: str
    namespace: str
    name: str
    version: str | None
    qualifiers: dict[str, str]
    raw: str
    canonical: str


def parse_purl(purl: str | None) -> ParsedPurl | None:
    """Parsea un PURL con packageurl-python; devuelve ``None`` si es inválido."""

    if not purl or not isinstance(purl, str):
        return None
    candidate = purl.strip()
    if not candidate.startswith("pkg:"):
        return None
    try:
        parsed = PackageURL.from_string(candidate)
    except ValueError:
        return None
    return ParsedPurl(
        type=(parsed.type or "").lower(),
        namespace=(parsed.namespace or "").strip("/").lower(),
        name=parsed.name or "",
        version=parsed.version,
        qualifiers={str(k).lower(): str(v) for k, v in (parsed.qualifiers or {}).items()},
        raw=purl,
        canonical=parsed.to_string(),
    )


# Versiones y nombres en clave de Ubuntu. Trivy suele emitir el cualificador
# ``distro`` como ``ubuntu-22.04``, mientras que los documentos VEX de Ubuntu
# usan el nombre en clave (``jammy``). Se normalizan ambos lados para poder
# emparejarlos sin relajar el resto de cualificadores.
_UBUNTU_VERSION_TO_CODENAME: dict[str, str] = {
    "14.04": "trusty",
    "16.04": "xenial",
    "18.04": "bionic",
    "20.04": "focal",
    "22.04": "jammy",
    "24.04": "noble",
    "24.10": "oracular",
    "25.04": "plucky",
    "25.10": "questing",
}


def normalize_ubuntu_distro(value: str) -> str:
    """Normaliza ``ubuntu-22.04``/``22.04``/``jammy`` a un mismo valor."""

    cleaned = value.strip().lower()
    for prefix in ("ubuntu-", "ubuntu:"):
        if cleaned.startswith(prefix):
            cleaned = cleaned[len(prefix) :]
            break
    return _UBUNTU_VERSION_TO_CODENAME.get(cleaned, cleaned)


def _qualifiers_cover(claim_purl: ParsedPurl, observed: Component) -> bool:
    """Compara los cualificadores relevantes del PURL de la declaración.

    Un cualificador ausente en la declaración funciona como comodín; si la
    declaración lo especifica, el hallazgo debe tener el mismo valor. Para
    paquetes ``deb`` de Ubuntu, ``distro`` admite nombre en clave o versión.
    """

    observed_quals = {k.lower(): str(v) for k, v in observed.qualifiers.items()}
    is_ubuntu_deb = claim_purl.type == "deb" and claim_purl.namespace == "ubuntu"
    for key in ("arch", "distro", "epoch"):
        if key not in claim_purl.qualifiers:
            continue
        claim_value = claim_purl.qualifiers[key]
        observed_value = observed_quals.get(key)
        if key == "distro" and is_ubuntu_deb:
            if observed_value is None or normalize_ubuntu_distro(
                observed_value
            ) != normalize_ubuntu_distro(claim_value):
                return False
            continue
        if observed_value != claim_value:
            return False
    return True


def _purl_covers_component(claim_purl: ParsedPurl, observed: Component) -> bool:
    if not observed.has_parsed_purl:
        return False
    if claim_purl.type != (observed.pkg_type or "").lower():
        return False
    if claim_purl.namespace != (observed.namespace or "").lower():
        return False
    if claim_purl.name.lower() != (observed.name or "").lower():
        return False
    if claim_purl.version is None or claim_purl.version != observed.version:
        return False
    return _qualifiers_cover(claim_purl, observed)


def claim_covers_component(claim: VexClaim, component: Component) -> bool:
    """True si algún PURL del producto de la declaración cubre el componente."""

    for raw_purl in claim.product.package_purls:
        parsed = parse_purl(raw_purl)
        if parsed is not None and _purl_covers_component(parsed, component):
            return True
    return False


def claim_covers_finding(claim: VexClaim, finding: ObservedFinding) -> bool:
    return claim_covers_component(claim, finding.component)


def claim_product_identity(claim: VexClaim) -> str:
    """Identidad estable del producto de una declaración.

    Para comparar el mismo producto entre versiones de un documento se usa el
    PURL canónico cuando existe; si el producto no tiene PURL válido se recurre
    a su ``product_id``.
    """

    canonical: list[str] = []
    for raw_purl in claim.product.package_purls:
        parsed = parse_purl(raw_purl)
        if parsed is not None and parsed.canonical not in canonical:
            canonical.append(parsed.canonical)
    if canonical:
        if len(canonical) == 1:
            return canonical[0]
        return "|".join(sorted(canonical))
    return claim.product.product_id


# Tabla explícita de alias de paquetes fuente entre distribuciones.
# En v0.1 está vacía a propósito: no se asumen equivalencias no verificadas.
# Añadir una entrada aquí exige una prueba que la respalde.
SOURCE_ALIASES: dict[str, str] = {}


def normalize_source_key(name: str) -> str | None:
    cleaned = name.strip().lower()
    if not cleaned:
        return None
    return SOURCE_ALIASES.get(cleaned, cleaned)


def source_keys_for_claim(claim: VexClaim) -> list[str]:
    """Claves de paquete fuente de una declaración.

    Si el parser pudo inferir el nombre fuente (por ejemplo, a partir del PURL
    ``arch=source`` del mismo statement OpenVEX), se usa preferentemente ese
    nombre en lugar del nombre del paquete binario.
    """

    names: list[str] = []
    if claim.product.source_names:
        names = list(claim.product.source_names)
    else:
        for raw_purl in claim.product.package_purls:
            parsed = parse_purl(raw_purl)
            if parsed is not None and parsed.name:
                names.append(parsed.name)
    keys: set[str] = set()
    for name in names:
        key = normalize_source_key(name)
        if key:
            keys.add(key)
    return sorted(keys)


class AggregateStatus(StrEnum):
    VULNERABLE = "vulnerable"
    NOT_AFFECTED = "no_afectado"
    MIXED = "mixto"
    UNDER_INVESTIGATION = "en_investigacion"
    NONE = "sin_declaracion"


@dataclass(frozen=True)
class AggregateResult:
    aggregate: AggregateStatus
    claims: list[VexClaim]


def aggregate_claims_for_key(claims: list[VexClaim], source_key: str) -> AggregateResult:
    """Agrega las declaraciones de un proveedor para una clave fuente.

    Precedencia: mixto > en investigación > no afectado > vulnerable > sin
    declaración. Es deliberadamente conservadora para ``disputada``.
    """

    selected = [c for c in claims if source_key in source_keys_for_claim(c)]
    statuses = {c.status for c in selected}
    has_not_affected = VexStatus.NOT_AFFECTED in statuses
    has_vulnerable = bool({VexStatus.AFFECTED, VexStatus.FIXED} & statuses)
    has_under_investigation = VexStatus.UNDER_INVESTIGATION in statuses

    if has_not_affected and has_vulnerable:
        aggregate = AggregateStatus.MIXED
    elif has_under_investigation:
        aggregate = AggregateStatus.UNDER_INVESTIGATION
    elif has_not_affected:
        aggregate = AggregateStatus.NOT_AFFECTED
    elif has_vulnerable:
        aggregate = AggregateStatus.VULNERABLE
    else:
        aggregate = AggregateStatus.NONE
    return AggregateResult(aggregate=aggregate, claims=selected)
