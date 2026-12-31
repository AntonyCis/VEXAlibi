"""Regla ``disputada``: divergencia entre proveedores para el mismo paquete fuente."""

from __future__ import annotations

from vexalibi.matching import AggregateStatus
from vexalibi.models.audit import Evidence, EvidenceKind
from vexalibi.models.vex import (
    PROVIDER_LABELS,
    Justification,
    VexClaim,
    VexStatus,
    Verdict,
)
from vexalibi.rules.base import AuditContext, Rule, RuleHit


def _only_component_not_present(claim: VexClaim) -> bool:
    return bool(claim.justifications) and all(
        justification == Justification.COMPONENT_NOT_PRESENT
        for justification in claim.justifications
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


class DisputadaRule(Rule):
    id = "disputada"
    verdict = Verdict.DISPUTADA

    def evaluate(self, context: AuditContext) -> RuleHit | None:
        claim = context.target_claim
        if claim.status != VexStatus.NOT_AFFECTED:
            return None
        if context.retirement is not None:
            return None
        if _only_component_not_present(claim):
            # Indicar que el componente no está incluido no es contradictorio
            # con que otro proveedor lo tenga en su producto.
            return None

        vulnerable_comparisons = [
            comparison
            for comparison in context.comparisons
            if comparison.aggregate == AggregateStatus.VULNERABLE
        ]
        if not vulnerable_comparisons:
            return None

        target_label = PROVIDER_LABELS[claim.provider]
        evidence: list[Evidence] = []
        counter_claims: list[VexClaim] = []
        other_labels: list[str] = []
        source_keys: list[str] = []

        for comparison in vulnerable_comparisons:
            other_label = PROVIDER_LABELS[comparison.other_provider]
            if other_label not in other_labels:
                other_labels.append(other_label)
            if comparison.source_key not in source_keys:
                source_keys.append(comparison.source_key)

            affected_or_fixed = [
                other
                for other in comparison.claims
                if other.status in (VexStatus.AFFECTED, VexStatus.FIXED)
            ]
            counter_claims.extend(affected_or_fixed)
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
                        f"{other_label} clasifica el mismo CVE y paquete fuente "
                        f"'{comparison.source_key}' como {comparison.aggregate.value}; "
                        f"{target_label} declara not_affected."
                    ),
                )
            )
            for other in affected_or_fixed:
                evidence.append(
                    Evidence(
                        kind=EvidenceKind.FIELD_PRESENT,
                        provider=other.provider,
                        claim_id=other.claim_id,
                        document_url=other.source_ref.document_url,
                        field_path=other.source_ref.raw_pointer,
                        value=other.status.value,
                        other_claim_ids=[claim.claim_id],
                        message=(
                            f"{other_label} lista {other.product.product_id} "
                            f"como {other.status.value}."
                        ),
                    )
                )

        counter_claims = _unique_claims(counter_claims)
        labels = ", ".join(other_labels) if other_labels else "otro proveedor"
        keys = ", ".join(source_keys)
        return RuleHit(
            verdict=self.verdict,
            message=(
                f"{target_label} declara not_affected, pero {labels} clasifica el mismo "
                f"CVE y paquete fuente ({keys}) como vulnerable (affected/fixed). "
                "Es una divergencia para revisar; no implica necesariamente un error, "
                "porque pueden diferir versiones o parches entre distribuciones."
            ),
            evidence=evidence,
            counter_claims=counter_claims,
        )
