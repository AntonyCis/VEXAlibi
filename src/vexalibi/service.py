"""Orquestación de VEXAlibi: reporte Trivy → documentos → reglas → reporte."""

from __future__ import annotations

import contextlib
import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

import httpx

from vexalibi import __version__
from vexalibi.cache import SQLiteCache
from vexalibi.inputs.trivy import load_trivy_report, unique_cves
from vexalibi.matching import (
    aggregate_claims_for_key,
    claim_covers_finding,
    source_keys_for_claim,
)
from vexalibi.models.audit import (
    AuditReport,
    AuditSummary,
    ComponentSummary,
    DeclarationSummary,
    Evidence,
    FetchStatus,
    InputInfo,
    ProviderStatus,
    ReviewFinding,
)
from vexalibi.models.findings import ObservedFinding
from vexalibi.models.vex import (
    PROVIDER_LABELS,
    ProviderDocument,
    ProviderId,
    VexClaim,
    VexStatus,
    Verdict,
)
from vexalibi.providers.base import FetchOutcome, VexProvider
from vexalibi.providers.redhat import RedHatCSAFProvider
from vexalibi.providers.ubuntu import UbuntuOpenVEXProvider
from vexalibi.rules.base import (
    AuditContext,
    ComparisonAssessment,
    RetirementAssessment,
    Rule,
    RuleHit,
)
from vexalibi.rules.registry import default_rules
from vexalibi.rules.retirada import (
    effective_claims_for_document,
    retirement_for_current_claim,
    retirement_for_previous_claim,
)


@dataclass(frozen=True)
class _TargetPlan:
    claim: VexClaim
    covered_findings: tuple[ObservedFinding, ...]
    retirement: RetirementAssessment | None = None


def _dedupe(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))


def _stable_review_id(claim_id: str, rule_id: str, verdict: Verdict) -> str:
    raw = f"{claim_id}|{rule_id}|{verdict.value}"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    return f"rv-{digest}"


def summarize_claim(claim: VexClaim) -> DeclarationSummary:
    source_ref = claim.source_ref
    return DeclarationSummary(
        claim_id=claim.claim_id,
        provider=claim.provider,
        document_id=source_ref.document_id,
        document_version=source_ref.document_version,
        document_url=source_ref.document_url,
        product_id=claim.product.product_id,
        product_name=claim.product.name,
        package_purls=list(claim.product.package_purls),
        status=claim.status,
        justifications=list(claim.justifications),
        impact_statements=list(claim.impact_statements),
        status_notes=claim.status_notes,
    )


def _component_summary(finding: ObservedFinding) -> ComponentSummary:
    component = finding.component
    return ComponentSummary(
        purl=component.purl,
        name=component.display_name,
        installed_version=component.installed_version,
        pkg_type=component.pkg_type,
        namespace=component.namespace,
    )


def _review_finding(
    *,
    claim: VexClaim,
    covered_findings: list[ObservedFinding],
    hit: RuleHit,
    rule: Rule,
) -> ReviewFinding:
    primary = min(covered_findings, key=lambda finding: finding.key)
    targets = sorted(
        {
            target
            for finding in covered_findings
            for target in finding.targets
        }
    )
    return ReviewFinding(
        id=_stable_review_id(claim.claim_id, rule.id, hit.verdict),
        verdict=hit.verdict,
        rule_id=rule.id,
        message=hit.message,
        cve=claim.cve,
        provider=claim.provider,
        component=_component_summary(primary),
        targets=targets,
        declaration=summarize_claim(claim),
        evidence=hit.evidence,
        counter_claims=[summarize_claim(counter) for counter in hit.counter_claims],
        supporting_claims=[
            summarize_claim(supporting) for supporting in hit.supporting_claims
        ],
    )


def _default_providers() -> list[VexProvider]:
    return [RedHatCSAFProvider(), UbuntuOpenVEXProvider()]


def audit_bytes(
    raw: bytes,
    *,
    cache_path: str | Path,
    source_path: str | None = None,
    offline: bool = False,
    refresh: bool = False,
    http_client: httpx.Client | None = None,
    providers: Sequence[VexProvider] | None = None,
    rules: Sequence[Rule] | None = None,
    now: datetime | None = None,
) -> AuditReport:
    """Audita un reporte de Trivy contenido en ``raw``."""

    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    else:
        current = current.astimezone(timezone.utc)

    report, findings, warnings = load_trivy_report(raw)
    warnings = list(warnings)
    cves = unique_cves(findings)
    active_providers = list(providers) if providers is not None else _default_providers()
    active_rules = list(rules) if rules is not None else default_rules()
    provider_order = {provider.provider_id: index for index, provider in enumerate(active_providers)}

    findings_by_cve: dict[str, list[ObservedFinding]] = {}
    for finding in findings:
        findings_by_cve.setdefault(finding.cve, []).append(finding)
    if not findings:
        warnings.append("El reporte de Trivy no contiene hallazgos de vulnerabilidades CVE.")
    elif not cves:
        warnings.append("El reporte de Trivy no contiene CVE auditables.")

    docs: dict[tuple[ProviderId, str], ProviderDocument] = {}
    # (documento previo, valor de no disponibilidad, detalle de no disponibilidad)
    previous_docs: dict[
        tuple[ProviderId, str], tuple[ProviderDocument, str | None, str | None]
    ] = {}
    provider_statuses: list[ProviderStatus] = []

    client_manager = (
        contextlib.nullcontext(http_client)
        if offline or http_client is not None
        else contextlib.closing(httpx.Client(timeout=20.0, follow_redirects=True))
    )

    with SQLiteCache(cache_path) as cache:
        with client_manager as client:
            for cve in cves:
                for provider in active_providers:
                    outcome: FetchOutcome = provider.fetch(
                        cve,
                        cache=cache,
                        client=client,
                        offline=offline,
                        refresh=refresh,
                        now=current,
                    )
                    document = outcome.document
                    if document is not None:
                        docs[(provider.provider_id, cve)] = document
                    if outcome.previous_document is not None:
                        previous_docs[(provider.provider_id, cve)] = (
                            outcome.previous_document,
                            outcome.unavailable_value,
                            outcome.unavailable_detail,
                        )
                    provider_statuses.append(
                        ProviderStatus(
                            provider=provider.provider_id,
                            cve=cve,
                            status=outcome.status,
                            document_url=outcome.document_url,
                            message=outcome.message,
                            claims=len(document.claims) if document is not None else 0,
                        )
                    )
                    if outcome.warning:
                        warnings.append(outcome.warning)
                    if outcome.status == FetchStatus.ERROR:
                        warnings.append(
                            f"{provider.display_name}: no se pudo obtener el documento VEX "
                            f"de {cve}: {outcome.message}"
                        )
                    if document is not None:
                        for document_warning in document.warnings:
                            warnings.append(
                                f"{provider.display_name} ({cve}): {document_warning}"
                            )

    claims_by_key: dict[tuple[ProviderId, str], list[VexClaim]] = {
        (provider_id, cve): effective_claims_for_document(list(document.claims))
        for (provider_id, cve), document in docs.items()
    }

    plans: list[_TargetPlan] = []

    # Declaraciones vigentes en los documentos actuales. Algunas pueden estar
    # retiradas por un statement posterior del mismo OpenVEX.
    for provider in active_providers:
        for cve in cves:
            document = docs.get((provider.provider_id, cve))
            if document is None:
                continue
            cve_findings = findings_by_cve.get(cve, [])
            for claim in document.claims:
                if claim.status != VexStatus.NOT_AFFECTED:
                    continue
                covered = [
                    finding
                    for finding in cve_findings
                    if claim_covers_finding(claim, finding)
                ]
                if not covered:
                    continue
                plans.append(
                    _TargetPlan(
                        claim=claim,
                        covered_findings=tuple(covered),
                        retirement=retirement_for_current_claim(
                            claim, list(document.claims)
                        ),
                    )
                )

    # Declaraciones not_affected de una copia previa en caché que ahora están
    # retiradas (documento revisado o dejó de publicarse con HTTP 404).
    for (provider_id, cve), (
        previous_doc,
        unavailable_value,
        unavailable_detail,
    ) in previous_docs.items():
        cve_findings = findings_by_cve.get(cve, [])
        if not cve_findings:
            continue
        current_doc = docs.get((provider_id, cve))
        current_claims = list(current_doc.claims) if current_doc is not None else []
        for previous_claim in previous_doc.claims:
            if previous_claim.status != VexStatus.NOT_AFFECTED:
                continue
            covered = [
                finding
                for finding in cve_findings
                if claim_covers_finding(previous_claim, finding)
            ]
            if not covered:
                continue
            assessment = retirement_for_previous_claim(
                previous_claim,
                current_claims,
                not_published=unavailable_value is not None,
                not_published_value=unavailable_value or "http_404",
                not_published_detail=unavailable_detail,
            )
            if assessment is None:
                continue
            plans.append(
                _TargetPlan(
                    claim=previous_claim,
                    covered_findings=tuple(covered),
                    retirement=assessment,
                )
            )

    plans.sort(
        key=lambda plan: (
            provider_order.get(plan.claim.provider, 99),
            plan.claim.cve,
            plan.claim.claim_id,
        )
    )

    covered_cves = {plan.claim.cve for plan in plans}
    for cve in cves:
        if cve in covered_cves:
            continue
        components = ", ".join(
            dict.fromkeys(
                f"{finding.component.display_name} {finding.component.installed_version}"
                for finding in findings_by_cve.get(cve, [])
            )
        )
        warnings.append(
            f"Cobertura: ninguna declaración not_affected cubre los hallazgos de "
            f"{cve} ({components})."
        )

    items: list[ReviewFinding] = []
    for plan in plans:
        target_claim = plan.claim
        covered_findings = list(plan.covered_findings)

        if plan.retirement is not None:
            # ``retirada`` es excluyente: no se aplican otras reglas a una
            # declaración que dejó de estar vigente.
            context = AuditContext(
                target_claim=target_claim,
                covered_findings=plan.covered_findings,
                comparisons=(),
                retirement=plan.retirement,
            )
            for rule in active_rules:
                if rule.verdict != Verdict.RETIRADA:
                    continue
                hit = rule.evaluate(context)
                if hit is None:
                    continue
                items.append(
                    _review_finding(
                        claim=target_claim,
                        covered_findings=covered_findings,
                        hit=hit,
                        rule=rule,
                    )
                )
            continue

        target_keys = source_keys_for_claim(target_claim)
        comparisons: list[ComparisonAssessment] = []

        for other in active_providers:
            if other.provider_id == target_claim.provider:
                continue
            other_claims = claims_by_key.get((other.provider_id, target_claim.cve), [])
            if not other_claims:
                continue

            found_for_other = False
            for source_key in target_keys:
                aggregate = aggregate_claims_for_key(other_claims, source_key)
                if aggregate.claims:
                    comparisons.append(
                        ComparisonAssessment(
                            source_key=source_key,
                            other_provider=other.provider_id,
                            aggregate=aggregate.aggregate,
                            claims=tuple(aggregate.claims),
                        )
                    )
                    found_for_other = True

            if not found_for_other:
                other_keys = sorted(
                    {
                        key
                        for other_claim in other_claims
                        for key in source_keys_for_claim(other_claim)
                    }
                )
                target_key_text = ", ".join(target_keys) if target_keys else "sin clave"
                other_key_text = ", ".join(other_keys) if other_keys else "sin clave"
                warnings.append(
                    f"Comparación no concluyente para {target_claim.cve} "
                    f"({PROVIDER_LABELS[target_claim.provider]}: {target_key_text} frente a "
                    f"{other.display_name}: {other_key_text}): sin clave de paquete fuente común."
                )

        context = AuditContext(
            target_claim=target_claim,
            covered_findings=plan.covered_findings,
            comparisons=tuple(comparisons),
        )
        for rule in active_rules:
            hit = rule.evaluate(context)
            if hit is None:
                continue
            items.append(
                _review_finding(
                    claim=target_claim,
                    covered_findings=covered_findings,
                    hit=hit,
                    rule=rule,
                )
            )

    sin_razon = sum(1 for item in items if item.verdict == Verdict.SIN_RAZON)
    disputada = sum(1 for item in items if item.verdict == Verdict.DISPUTADA)
    respaldada = sum(1 for item in items if item.verdict == Verdict.RESPALDADA)
    retirada = sum(1 for item in items if item.verdict == Verdict.RETIRADA)
    summary = AuditSummary(
        findings=len(findings),
        unique_cves=len(cves),
        claims_evaluated=len({plan.claim.claim_id for plan in plans}),
        review_items=sin_razon + disputada + retirada,
        sin_razon=sin_razon,
        disputada=disputada,
        respaldada=respaldada,
        retirada=retirada,
    )
    input_info = InputInfo(
        path=source_path,
        sha256=hashlib.sha256(raw).hexdigest(),
        artifact_name=report.artifact_name,
        artifact_type=report.artifact_type,
    )
    return AuditReport(
        tool_version=__version__,
        generated_at=current,
        input=input_info,
        summary=summary,
        items=items,
        provider_status=provider_statuses,
        warnings=_dedupe(warnings),
    )


def audit_file(
    report_path: str | Path,
    *,
    cache_path: str | Path,
    offline: bool = False,
    refresh: bool = False,
    http_client: httpx.Client | None = None,
    providers: Sequence[VexProvider] | None = None,
    rules: Sequence[Rule] | None = None,
    now: datetime | None = None,
) -> AuditReport:
    path = Path(report_path)
    raw = path.read_bytes()
    return audit_bytes(
        raw,
        cache_path=cache_path,
        source_path=str(path),
        offline=offline,
        refresh=refresh,
        http_client=http_client,
        providers=providers,
        rules=rules,
        now=now,
    )
