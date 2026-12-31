"""Regla ``sin_razon``: declaración not_affected sin razón utilizable."""

from __future__ import annotations

from vexalibi.models.audit import Evidence, EvidenceKind
from vexalibi.models.vex import (
    PROVIDER_LABELS,
    Justification,
    VexClaim,
    VexFormat,
    VexStatus,
    Verdict,
)
from vexalibi.rules.base import AuditContext, Rule, RuleHit

# Una palabra de severidad aislada no explica por qué un producto no está afectado.
_SEVERITY_WORDS = frozenset(
    {
        "low",
        "medium",
        "moderate",
        "important",
        "high",
        "critical",
        "none",
        "unknown",
        "low severity",
        "moderate severity",
        "important severity",
        "critical severity",
    }
)


def is_usable_impact(text: str) -> bool:
    """True si el texto de impacto es una explicación y no solo una severidad."""

    cleaned = text.strip().strip("\"'").rstrip(".!").strip().lower()
    if not cleaned:
        return False
    return cleaned not in _SEVERITY_WORDS


def justification_path(claim: VexClaim) -> str:
    if claim.format == VexFormat.OPENVEX:
        return f"{claim.source_ref.raw_pointer}/justification"
    return f"{claim.source_ref.raw_pointer}/flags"


def impact_path(claim: VexClaim) -> str:
    if claim.format == VexFormat.OPENVEX:
        return f"{claim.source_ref.raw_pointer}/impact_statement"
    return f"{claim.source_ref.raw_pointer}/threats[category=impact]"


def valid_justifications(claim: VexClaim) -> list[Justification]:
    # El parser solo produce etiquetas reconocidas; se comprueba igualmente
    # para que la regla sea segura ante futuras fuentes.
    return [j for j in claim.justifications if isinstance(j, Justification)]


def usable_impacts(claim: VexClaim) -> list[str]:
    return [text for text in claim.impact_statements if is_usable_impact(text)]


def has_usable_reason(claim: VexClaim) -> bool:
    return bool(valid_justifications(claim) or usable_impacts(claim))


class SinRazonRule(Rule):
    id = "sin_razon"
    verdict = Verdict.SIN_RAZON

    def evaluate(self, context: AuditContext) -> RuleHit | None:
        claim = context.target_claim
        if claim.status != VexStatus.NOT_AFFECTED:
            return None
        if context.retirement is not None:
            return None

        justifications = valid_justifications(claim)
        usable_impact_texts = usable_impacts(claim)
        if justifications or usable_impact_texts:
            return None

        label = PROVIDER_LABELS[claim.provider]
        evidence: list[Evidence] = [
            Evidence(
                kind=EvidenceKind.FIELD_ABSENT,
                provider=claim.provider,
                claim_id=claim.claim_id,
                document_url=claim.source_ref.document_url,
                field_path=justification_path(claim),
                value=None,
                message=(
                    "No hay una justificación VEX aplicable al producto "
                    f"({claim.product.product_id})."
                ),
            ),
            Evidence(
                kind=EvidenceKind.FIELD_ABSENT,
                provider=claim.provider,
                claim_id=claim.claim_id,
                document_url=claim.source_ref.document_url,
                field_path=impact_path(claim),
                value=None,
                message=(
                    "No hay una explicación de impacto utilizable para el producto "
                    f"({claim.product.product_id})."
                ),
            ),
        ]

        for text in claim.impact_statements:
            if not is_usable_impact(text):
                evidence.append(
                    Evidence(
                        kind=EvidenceKind.FIELD_PRESENT,
                        provider=claim.provider,
                        claim_id=claim.claim_id,
                        document_url=claim.source_ref.document_url,
                        field_path=impact_path(claim),
                        value=text,
                        message=(
                            "El texto de impacto es solo una palabra de severidad "
                            "y no cuenta como explicación."
                        ),
                    )
                )

        return RuleHit(
            verdict=self.verdict,
            message=(
                f"{label} declara not_affected para {claim.product.product_id}, "
                "pero no aporta una justificación VEX aplicable ni una explicación "
                "de impacto utilizable."
            ),
            evidence=evidence,
        )
