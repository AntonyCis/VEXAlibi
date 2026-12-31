"""DTO mínimos del reporte JSON de Trivy.

Los campos usan los nombres oficiales del reporte de Trivy como alias en
PascalCase. Solo se modelan los campos que VEXAlibi necesita; el resto se
ignora para tolerar cambios del formato.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class _TrivyModel(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="ignore")


class PkgIdentifier(_TrivyModel):
    purl: str | None = Field(default=None, alias="PURL")
    uid: str | None = Field(default=None, alias="UID")


class TrivyVulnerability(_TrivyModel):
    vulnerability_id: str = Field(alias="VulnerabilityID")
    pkg_name: str = Field(alias="PkgName")
    installed_version: str = Field(alias="InstalledVersion")
    severity: str | None = Field(default=None, alias="Severity")
    pkg_id: str | None = Field(default=None, alias="PkgID")
    status: str | None = Field(default=None, alias="Status")
    pkg_identifier: PkgIdentifier | None = Field(default=None, alias="PkgIdentifier")


class TrivyModifiedFinding(_TrivyModel):
    type: str = Field(alias="Type")
    status: str | None = Field(default=None, alias="Status")
    statement: str | None = Field(default=None, alias="Statement")
    source: str | None = Field(default=None, alias="Source")
    finding: Any = Field(default=None, alias="Finding")


class TrivyResult(_TrivyModel):
    target: str = Field(alias="Target")
    class_: str | None = Field(default=None, alias="Class")
    type: str | None = Field(default=None, alias="Type")
    vulnerabilities: list[TrivyVulnerability] = Field(
        default_factory=list, alias="Vulnerabilities"
    )
    modified_findings: list[TrivyModifiedFinding] = Field(
        default_factory=list, alias="ExperimentalModifiedFindings"
    )


class TrivyReport(_TrivyModel):
    schema_version: int | None = Field(default=None, alias="SchemaVersion")
    artifact_name: str | None = Field(default=None, alias="ArtifactName")
    artifact_type: str | None = Field(default=None, alias="ArtifactType")
    created_at: datetime | None = Field(default=None, alias="CreatedAt")
    metadata: dict[str, Any] = Field(default_factory=dict, alias="Metadata")
    results: list[TrivyResult] = Field(default_factory=list, alias="Results")
