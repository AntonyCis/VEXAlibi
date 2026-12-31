"""Hallazgos observados y componentes normalizados."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, Field


class FindingOrigin(StrEnum):
    VULNERABILITY = "vulnerability"
    MODIFIED_FINDING = "modified_finding"


class Component(BaseModel):
    """Componente de un hallazgo de Trivy, derivado de su PURL cuando existe."""

    purl: str | None = None
    pkg_type: str | None = None
    namespace: str | None = None
    name: str | None = None
    version: str | None = None
    qualifiers: dict[str, str] = Field(default_factory=dict)
    pkg_name: str
    installed_version: str

    @property
    def display_name(self) -> str:
        return self.name or self.pkg_name

    @property
    def display(self) -> str:
        return f"{self.display_name} {self.installed_version}"

    @property
    def has_parsed_purl(self) -> bool:
        return bool(self.pkg_type and self.name and self.version is not None)


class ObservedFinding(BaseModel):
    """Hallazgo único y deduplicado extraído del reporte de Trivy."""

    key: str
    cve: str
    component: Component
    targets: list[str] = Field(default_factory=list)
    severity: str | None = None
    origins: list[FindingOrigin] = Field(default_factory=list)
