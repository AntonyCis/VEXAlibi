"""Regla ``retirada``: declaraciones not_affected que dejaron de estar vigentes."""

from __future__ import annotations

import re
from datetime import datetime, timezone

from vexalibi.matching import claim_product_identity
from vexalibi.models.audit import Evidence, EvidenceKind
from vexalibi.models.vex import (
    PROVIDER_LABELS,
    VexClaim,
    VexFormat,
    VexStatus,
    Verdict,
)
from vexalibi.rules.base import (
    AuditContext,
    RetirementAssessment,
    Rule,
    RuleHit,
)

_STATEMENT_INDEX_PATTERN = re.compile(r"/statements/(\d+)")


def _effective_timestamp(value: datetime | None) -> datetime:
    if value is None:
        return datetime.min.replace(tzinfo=timezone.utc)
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _statement_index(claim: VexClaim) -> int:
    match = _STATEMENT_INDEX_PATTERN.search(claim.source_ref.raw_pointer)
    if match is None:
        return 0
    return int(match.group(1))


def _order_key(claim: VexClaim) -> tuple[datetime, int, str]:
    # Orden OpenVEX: timestamp efectivo; a igual timestamp gana el statement
    # que aparece después en ``statements[]``.
    return (_effective_timestamp(claim.timestamp), _statement_index(claim), claim.claim_id)


def _peers_for_product(claim: VexClaim, claims: list[VexClaim]) -> list[VexClaim]:
    identity = claim_product_identity(claim)
    return [
        candidate
        for candidate in claims
        if candidate.provider == claim.provider
        and candidate.cve == claim.cve
        and claim_product_identity(candidate) == identity
    ]


def effective_claims_for_document(claims: list[VexClaim]) -> list[VexClaim]:
    """Declaraciones vigentes de un documento para comparar entre proveedores.

    En OpenVEX un statement posterior con el mismo CVE y producto sustituye al
    anterior; las declaraciones sustituidas no deben contaminar la comparación
    entre proveedores. En CSAF cada producto ya tiene un único estado.
    """

    result: list[VexClaim] = []
    grouped: dict[tuple[str, str, str], list[VexClaim]] = {}
    for claim in claims:
        if claim.format != VexFormat.OPENVEX:
            result.append(claim)
            continue
        key = (str(claim.provider), claim.cve, claim_product_identity(claim))
        grouped.setdefault(key, []).append(claim)
    for group in grouped.values():
        result.append(max(group, key=_order_key))
    return result


def retirement_for_current_claim(
    claim: VexClaim, document_claims: list[VexClaim]
) -> RetirementAssessment | None:
    """Detecta sustitución por un statement posterior del mismo OpenVEX.

    Solo aplica a OpenVEX: en CSAF cada producto tiene un único estado y la
    retirada se detecta al comparar versiones del documento.
    """

    if claim.status != VexStatus.NOT_AFFECTED:
        return None
    if claim.format != VexFormat.OPENVEX:
        return None

    peers = _peers_for_product(claim, document_claims)
    if not peers:
        return None
    effective = max(peers, key=_order_key)
    if effective.claim_id == claim.claim_id:
        return None
    if effective.status == VexStatus.NOT_AFFECTED:
        return None
    return RetirementAssessment(
        value=effective.status.value,
        cause="same_document",
        replacement_claim=effective,
    )


def retirement_for_previous_claim(
    previous_claim: VexClaim,
    current_claims: list[VexClaim],
    *,
    not_published: bool,
    not_published_value: str = "http_404",
    not_published_detail: str | None = None,
) -> RetirementAssessment | None:
    """Compara una declaración de una copia previa con el documento actual."""

    if previous_claim.status != VexStatus.NOT_AFFECTED:
        return None

    if not_published:
        return RetirementAssessment(
            value=not_published_value,
            cause="not_published",
            detail=not_published_detail,
        )

    peers = _peers_for_product(previous_claim, current_claims)
    if not peers:
        return RetirementAssessment(value="absent", cause="document_revision")

    effective = max(peers, key=_order_key)
    if effective.status == VexStatus.NOT_AFFECTED:
        return None
    return RetirementAssessment(
        value=effective.status.value,
        cause="document_revision",
        replacement_claim=effective,
    )


def _evidence_message(
    assessment: RetirementAssessment, replacement: VexClaim | None
) -> str:
    if assessment.cause == "same_document":
        claim_hint = f" ({replacement.claim_id})" if replacement is not None else ""
        return (
            "Un statement posterior del mismo documento OpenVEX clasifica el producto "
            f"como {assessment.value}{claim_hint}."
        )
    if assessment.cause == "not_published":
        if assessment.value == "deleted":
            timestamp = f" ({assessment.detail})" if assessment.detail else ""
            return f"El documento oficial figura como eliminado en deletions.csv{timestamp}."
        if assessment.value == "withdrawn":
            reason = f" Motivo: {assessment.detail}" if assessment.detail else ""
            return f"El documento CSAF oficial está retirado (csaf_withdrawn).{reason}"
        return "El documento oficial del proveedor respondió HTTP 404."
    if replacement is not None:
        return (
            "El documento actual clasifica el producto como "
            f"{assessment.value} ({replacement.claim_id})."
        )
    return "El producto ya no aparece en el documento actual."


class RetiradaRule(Rule):
    id = "retirada"
    verdict = Verdict.RETIRADA

    def evaluate(self, context: AuditContext) -> RuleHit | None:
        claim = context.target_claim
        assessment = context.retirement
        if assessment is None or claim.status != VexStatus.NOT_AFFECTED:
            return None

        label = PROVIDER_LABELS[claim.provider]
        product_id = claim.product.product_id
        replacement = assessment.replacement_claim
        value = assessment.value

        if assessment.cause == "same_document":
            message = (
                f"{label} declaró not_affected para {product_id}, pero una declaración "
                f"posterior del mismo documento OpenVEX lo clasifica como {value}; "
                "la declaración not_affected quedó retirada."
            )
        elif assessment.cause == "not_published":
            if assessment.value == "deleted":
                message = (
                    f"{label} eliminó el documento VEX de {claim.cve} (deletions.csv); "
                    "las declaraciones not_affected que contenía quedaron retiradas."
                )
            elif assessment.value == "withdrawn":
                message = (
                    f"{label} retiró el documento VEX de {claim.cve} (csaf_withdrawn); "
                    "las declaraciones not_affected que contenía quedaron retiradas."
                )
            else:
                message = (
                    f"{label} ya no publica el documento VEX de {claim.cve} (HTTP 404); "
                    "las declaraciones not_affected que contenía quedaron retiradas."
                )
        elif replacement is not None:
            message = (
                f"{label} ya no mantiene not_affected para {product_id}: la versión "
                f"actual del documento lo clasifica como {value}; la declaración "
                "not_affected anterior quedó retirada."
            )
        else:
            message = (
                f"{label} ya no incluye {product_id} en la versión actual del "
                "documento; la declaración not_affected anterior quedó retirada."
            )

        evidence = Evidence(
            kind=EvidenceKind.RETIREMENT,
            provider=claim.provider,
            claim_id=replacement.claim_id if replacement is not None else None,
            document_url=(
                replacement.source_ref.document_url
                if replacement is not None
                else claim.source_ref.document_url
            ),
            field_path=(
                replacement.source_ref.raw_pointer
                if replacement is not None
                else (
                    "/document/category"
                    if assessment.cause == "not_published"
                    and assessment.value == "withdrawn"
                    else None
                )
            ),
            value=value,
            other_claim_ids=[claim.claim_id],
            message=_evidence_message(assessment, replacement),
        )
        return RuleHit(
            verdict=self.verdict,
            message=message,
            evidence=[evidence],
        )
