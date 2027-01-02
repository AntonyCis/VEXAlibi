"""Contratos de reglas puras de auditoría."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from vexalibi.matching import AggregateStatus
from vexalibi.models.audit import Evidence
from vexalibi.models.findings import ObservedFinding
from vexalibi.models.vex import ProviderId, VexClaim, Verdict


@dataclass(frozen=True)
class ComparisonAssessment:
    """Evaluación agregada de otro proveedor para una clave de paquete fuente."""

    source_key: str
    other_provider: ProviderId
    aggregate: AggregateStatus
    claims: tuple[VexClaim, ...] = ()


@dataclass(frozen=True)
class RetirementAssessment:
    """Motivo por el que una declaración not_affected dejó de estar vigente."""

    value: str
    cause: str
    replacement_claim: VexClaim | None = None
    detail: str | None = None


@dataclass(frozen=True)
class AuditContext:
    target_claim: VexClaim
    covered_findings: tuple[ObservedFinding, ...]
    comparisons: tuple[ComparisonAssessment, ...] = ()
    retirement: RetirementAssessment | None = None


@dataclass
class RuleHit:
    verdict: Verdict
    message: str
    evidence: list[Evidence] = field(default_factory=list)
    counter_claims: list[VexClaim] = field(default_factory=list)
    supporting_claims: list[VexClaim] = field(default_factory=list)


class Rule(ABC):
    """Regla determinista: no descarga documentos ni usa la caché."""

    id: str
    verdict: Verdict

    @abstractmethod
    def evaluate(self, context: AuditContext) -> RuleHit | None:
        """Devuelve un hallazgo de auditoría o ``None`` si la regla no aplica."""
