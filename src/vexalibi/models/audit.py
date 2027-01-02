"""Modelos del resultado de auditoría y de la evidencia."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

from vexalibi.models.vex import (
    Justification,
    ProviderId,
    VexStatus,
    Verdict,
)


class FetchStatus(StrEnum):
    OK = "ok"
    NOT_FOUND = "not_found"
    WITHDRAWN = "withdrawn"
    ERROR = "error"


class EvidenceKind(StrEnum):
    FIELD_PRESENT = "field_present"
    FIELD_ABSENT = "field_absent"
    COMPARISON = "comparison"
    COVERAGE = "coverage"
    RETIREMENT = "retirement"


class Evidence(BaseModel):
    kind: EvidenceKind
    provider: ProviderId | None = None
    claim_id: str | None = None
    document_url: str | None = None
    field_path: str | None = None
    value: Any = None
    other_claim_ids: list[str] = Field(default_factory=list)
    message: str | None = None


class DeclarationSummary(BaseModel):
    claim_id: str
    provider: ProviderId
    document_id: str | None = None
    document_version: str | None = None
    document_url: str | None = None
    product_id: str
    product_name: str | None = None
    package_purls: list[str] = Field(default_factory=list)
    status: VexStatus
    justifications: list[Justification] = Field(default_factory=list)
    impact_statements: list[str] = Field(default_factory=list)
    status_notes: str | None = None


class ComponentSummary(BaseModel):
    purl: str | None = None
    name: str
    installed_version: str
    pkg_type: str | None = None
    namespace: str | None = None


class ReviewFinding(BaseModel):
    id: str
    verdict: Verdict
    rule_id: str
    message: str
    cve: str
    provider: ProviderId
    component: ComponentSummary
    targets: list[str] = Field(default_factory=list)
    declaration: DeclarationSummary
    evidence: list[Evidence] = Field(default_factory=list)
    counter_claims: list[DeclarationSummary] = Field(default_factory=list)
    supporting_claims: list[DeclarationSummary] = Field(default_factory=list)


class AuditSummary(BaseModel):
    findings: int
    unique_cves: int
    claims_evaluated: int
    review_items: int
    sin_razon: int
    disputada: int
    respaldada: int
    retirada: int


class InputInfo(BaseModel):
    path: str | None = None
    sha256: str
    artifact_name: str | None = None
    artifact_type: str | None = None


class ProviderStatus(BaseModel):
    provider: ProviderId
    cve: str
    status: FetchStatus
    document_url: str | None = None
    message: str | None = None
    claims: int = 0


class AuditReport(BaseModel):
    schema_version: str = "vexalibi.report.v0.3"
    tool_version: str
    generated_at: datetime
    input: InputInfo
    summary: AuditSummary
    items: list[ReviewFinding] = Field(default_factory=list)
    provider_status: list[ProviderStatus] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
