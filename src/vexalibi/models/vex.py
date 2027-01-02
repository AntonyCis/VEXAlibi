"""Modelo normalizado de declaraciones VEX de proveedores."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, Field


class ProviderId(StrEnum):
    REDHAT = "redhat"
    UBUNTU = "ubuntu"


PROVIDER_LABELS: dict[ProviderId, str] = {
    ProviderId.REDHAT: "Red Hat",
    ProviderId.UBUNTU: "Ubuntu",
}


class VexFormat(StrEnum):
    CSAF_VEX = "csaf_vex"
    OPENVEX = "openvex"


class VexStatus(StrEnum):
    NOT_AFFECTED = "not_affected"
    AFFECTED = "affected"
    FIXED = "fixed"
    UNDER_INVESTIGATION = "under_investigation"


class Justification(StrEnum):
    COMPONENT_NOT_PRESENT = "component_not_present"
    VULNERABLE_CODE_NOT_PRESENT = "vulnerable_code_not_present"
    VULNERABLE_CODE_NOT_IN_EXECUTE_PATH = "vulnerable_code_not_in_execute_path"
    VULNERABLE_CODE_CANNOT_BE_CONTROLLED_BY_ADVERSARY = (
        "vulnerable_code_cannot_be_controlled_by_adversary"
    )
    INLINE_MITIGATIONS_ALREADY_EXIST = "inline_mitigations_already_exist"


class Verdict(StrEnum):
    RESPALDADA = "respaldada"
    SIN_RAZON = "sin_razon"
    DISPUTADA = "disputada"
    RETIRADA = "retirada"


class ClaimProduct(BaseModel):
    """Producto concreto al que se aplica una declaración VEX."""

    product_id: str
    name: str | None = None
    package_purls: list[str] = Field(default_factory=list)
    platform_purls: list[str] = Field(default_factory=list)
    cpes: list[str] = Field(default_factory=list)
    platform_name: str | None = None
    relationship_category: str | None = None
    # Nombres de paquete fuente cuando el documento los permite inferir
    # (por ejemplo, el PURL arch=source del mismo statement OpenVEX).
    source_names: list[str] = Field(default_factory=list)


class SourceRef(BaseModel):
    """Referencia trazable al documento y al punto del JSON original."""

    document_id: str | None = None
    document_version: str | None = None
    document_url: str | None = None
    raw_pointer: str


class VexClaim(BaseModel):
    """Declaración VEX normalizada a nivel de producto."""

    claim_id: str
    provider: ProviderId
    format: VexFormat
    cve: str
    status: VexStatus
    product: ClaimProduct
    justifications: list[Justification] = Field(default_factory=list)
    impact_statements: list[str] = Field(default_factory=list)
    status_notes: str | None = None
    timestamp: datetime | None = None
    source_ref: SourceRef


class ProviderDocument(BaseModel):
    """Documento VEX de un proveedor para un CVE."""

    provider: ProviderId
    format: VexFormat
    cve: str
    document_id: str | None = None
    document_version: str | None = None
    document_url: str
    issued_at: datetime | None = None
    updated_at: datetime | None = None
    retrieved_at: datetime
    content_sha256: str
    claims: list[VexClaim] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    # Perfil CSAF 2.1 ``csaf_withdrawn``: documento válido pero retirado, sin
    # product_tree ni vulnerabilities.
    withdrawn: bool = False
    withdrawal_reason: str | None = None
