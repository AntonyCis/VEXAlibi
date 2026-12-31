"""Regla ``respaldada``: declaración not_affected con razón y corroboración."""

from __future__ import annotations

from vexalibi.matching import AggregateStatus
from vexalibi.models.audit import Evidence, EvidenceKind
from vexalibi.models.vex import (
    PROVIDER_LABELS,
    VexClaim,
    VexStatus,
    Verdict,
)
from vexalibi.rules.base import AuditContext, Rule, RuleHit
from vexalibi.rules.sin_razon import (
    has_usable_reason,
    impact_path,
    justification_path,
    usable_impacts,
    valid_justifications,
)


def _unique_claims(claims: list[VexClaim]) -> list[VexClaim]:
    seen: set[str] = set()
    ordered: list[VexClaim] = []
    for claim in claims:
        if claim.claim_id in seen:
            continue
        seen.add(claim.claim_id)
        ordered.append(claim)
    return ordered


class RespaldadaRule(Rule):
    id = "respaldada"
    verdict = Verdict.RESPALDADA

    def evaluate(self, context: AuditContext) -> RuleHit | None:
        claim = context.target_claim
        if claim.status != VexStatus.NOT_AFFECTED:
            return None
        if context.retirement is not None:
            return None
        if not has_usable_reason(claim):
            # Sin razón utilizable corresponde a ``sin_razon``, no a una
            # declaración respaldada.
            return None

        comparisons = list(context.comparisons)
        if not comparisons:
            return None
        if any(
            comparison.aggregate != AggregateStatus.NOT_AFFECTED
            for comparison in comparisons
        ):
            # Una divergencia, mezcla o investigación en curso impide afirmar
            # que la declaración esté corroborada.
            return None

        target_label = PROVIDER_LABELS[claim.provider]
        evidence: list[Evidence] = []

        for justification in valid_justifications(claim):
            evidence.append(
                Evidence(
                    kind=EvidenceKind.FIELD_PRESENT,
                    provider=claim.provider,
                    claim_id=claim.claim_id,
                    document_url=claim.source_ref.document_url,
                    field_path=justification_path(claim),
                    value=justification.value,
                    message=(
                        "La declaración aporta una justificación VEX reconocida: "
                        f"{justification.value}."
                    ),
                )
            )
        for text in usable_impacts(claim):
            evidence.append(
                Evidence(
                    kind=EvidenceKind.FIELD_PRESENT,
                    provider=claim.provider,
                    claim_id=claim.claim_id,
                    document_url=claim.source_ref.document_url,
                    field_path=impact_path(claim),
                    value=text,
                    message="La declaración aporta una explicación de impacto utilizable.",
                )
            )

        supporting_claims: list[VexClaim] = []
        other_labels: list[str] = []
        source_keys: list[str] = []
        for comparison in comparisons:
            other_label = PROVIDER_LABELS[comparison.other_provider]
            if other_label not in other_labels:
                other_labels.append(other_label)
            if comparison.source_key not in source_keys:
                source_keys.append(comparison.source_key)
            supporting_claims.extend(comparison.claims)
            evidence.append(
                Evidence(
                    kind=EvidenceKind.COMPARISON,
                    provider=comparison.other_provider,
                    claim_id=None,
                    document_url=None,
                    field_path=None,
                    value=comparison.aggregate.value,
                    other_claim_ids=[claim.claim_id]
                    + [other.claim_id for other in comparison.claims],
                    message=(
                        f"{other_label} también clasifica el mismo CVE y paquete fuente "
                        f"'{comparison.source_key}' como no afectado."
                    ),
                )
            )

        supporting_claims = _unique_claims(supporting_claims)
        labels = ", ".join(other_labels) if other_labels else "otro proveedor"
        keys = ", ".join(source_keys)
        return RuleHit(
            verdict=self.verdict,
            message=(
                f"{target_label} declara not_affected para {claim.product.product_id} "
                f"con una razón utilizable y {labels} también clasifica el mismo CVE "
                f"y paquete fuente ({keys}) como no afectado; la declaración está "
                "respaldada."
            ),
            evidence=evidence,
            supporting_claims=supporting_claims,
        )
