"""Pruebas unitarias de las reglas y ayudas incorporadas en v0.2."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from vexalibi.matching import AggregateStatus, claim_product_identity
from vexalibi.models.audit import EvidenceKind
from vexalibi.models.vex import (
    ClaimProduct,
    Justification,
    ProviderId,
    SourceRef,
    VexClaim,
    VexFormat,
    VexStatus,
    Verdict,
)
from vexalibi.rules.base import (
    AuditContext,
    ComparisonAssessment,
    RetirementAssessment,
)
from vexalibi.rules.respaldada import RespaldadaRule
from vexalibi.rules.retirada import (
    RetiradaRule,
    effective_claims_for_document,
    retirement_for_current_claim,
    retirement_for_previous_claim,
)

JAMMY_SERVER = (
    "pkg:deb/ubuntu/openssh-server@1:8.9p1-3ubuntu0.10?arch=amd64&distro=jammy"
)
RPM_OPENSSH = "pkg:rpm/redhat/openssh@8.7p1-38.el9?arch=x86_64"
T0 = datetime(2026, 12, 20, tzinfo=timezone.utc)
T1 = datetime(2026, 12, 21, tzinfo=timezone.utc)


def make_claim(
    *,
    provider: ProviderId = ProviderId.UBUNTU,
    claim_id: str = "ubuntu:claim",
    status: VexStatus = VexStatus.NOT_AFFECTED,
    justifications: tuple[Justification, ...] = (),
    impacts: tuple[str, ...] = (),
    purls: tuple[str, ...] | None = None,
    raw_pointer: str = "/statements/0",
    timestamp: datetime | None = T0,
    product_id: str | None = None,
) -> VexClaim:
    is_ubuntu = provider == ProviderId.UBUNTU
    if purls is None:
        purls = (JAMMY_SERVER,) if is_ubuntu else (RPM_OPENSSH,)
    return VexClaim(
        claim_id=claim_id,
        provider=provider,
        format=VexFormat.OPENVEX if is_ubuntu else VexFormat.CSAF_VEX,
        cve="CVE-2099-0001",
        status=status,
        product=ClaimProduct(
            product_id=product_id
            or (purls[0] if purls else "product-without-purl"),
            package_purls=list(purls),
            source_names=["openssh"] if is_ubuntu else [],
        ),
        justifications=list(justifications),
        impact_statements=list(impacts),
        timestamp=timestamp,
        source_ref=SourceRef(
            document_url="https://example.test/vex.json",
            raw_pointer=raw_pointer,
        ),
    )


def comparison(
    aggregate: AggregateStatus,
    *claims: VexClaim,
    other_provider: ProviderId = ProviderId.REDHAT,
) -> ComparisonAssessment:
    return ComparisonAssessment(
        source_key="openssh",
        other_provider=other_provider,
        aggregate=aggregate,
        claims=claims,
    )


# ---------------------------------------------------------------------------
# respaldada
# ---------------------------------------------------------------------------


def test_respaldada_requires_reason_and_all_not_affected_corroboration():
    target = make_claim(
        justifications=(Justification.VULNERABLE_CODE_NOT_PRESENT,),
        impacts=("The vulnerable code is not present in this package.",),
    )
    other = make_claim(
        provider=ProviderId.REDHAT,
        claim_id="redhat:ok",
        justifications=(Justification.VULNERABLE_CODE_NOT_PRESENT,),
    )
    context = AuditContext(
        target_claim=target,
        covered_findings=(),
        comparisons=(comparison(AggregateStatus.NOT_AFFECTED, other),),
    )

    hit = RespaldadaRule().evaluate(context)

    assert hit is not None
    assert hit.verdict is Verdict.RESPALDADA
    assert [claim.claim_id for claim in hit.supporting_claims] == ["redhat:ok"]
    assert "respaldada" in hit.message
    assert "Ubuntu" in hit.message and "Red Hat" in hit.message
    present = [e for e in hit.evidence if e.kind is EvidenceKind.FIELD_PRESENT]
    assert {e.field_path for e in present} == {
        "/statements/0/justification",
        "/statements/0/impact_statement",
    }
    comparisons = [e for e in hit.evidence if e.kind is EvidenceKind.COMPARISON]
    assert len(comparisons) == 1
    assert comparisons[0].value == "no_afectado"
    assert comparisons[0].provider is ProviderId.REDHAT
    assert comparisons[0].other_claim_ids == ["ubuntu:claim", "redhat:ok"]


@pytest.mark.parametrize(
    "aggregate",
    [
        AggregateStatus.VULNERABLE,
        AggregateStatus.MIXED,
        AggregateStatus.UNDER_INVESTIGATION,
        AggregateStatus.NONE,
    ],
)
def test_respaldada_requires_all_comparisons_not_affected(aggregate):
    target = make_claim(justifications=(Justification.VULNERABLE_CODE_NOT_PRESENT,))
    other = make_claim(provider=ProviderId.REDHAT, claim_id="redhat:other")
    context = AuditContext(
        target_claim=target,
        covered_findings=(),
        comparisons=(comparison(aggregate, other),),
    )

    assert RespaldadaRule().evaluate(context) is None


def test_respaldada_requires_reason_and_at_least_one_comparison():
    other = make_claim(provider=ProviderId.REDHAT, claim_id="redhat:ok")
    good_comparison = comparison(AggregateStatus.NOT_AFFECTED, other)

    without_reason = make_claim()
    assert (
        RespaldadaRule().evaluate(
            AuditContext(
                target_claim=without_reason,
                covered_findings=(),
                comparisons=(good_comparison,),
            )
        )
        is None
    )

    with_reason = make_claim(
        justifications=(Justification.VULNERABLE_CODE_NOT_PRESENT,)
    )
    assert (
        RespaldadaRule().evaluate(
            AuditContext(target_claim=with_reason, covered_findings=(), comparisons=())
        )
        is None
    )


def test_respaldada_dedupes_supporting_claims_and_skips_retired():
    target = make_claim(impacts=("A detailed explanation.",))
    other = make_claim(provider=ProviderId.REDHAT, claim_id="redhat:ok")
    duplicate = comparison(AggregateStatus.NOT_AFFECTED, other)
    context = AuditContext(
        target_claim=target,
        covered_findings=(),
        comparisons=(duplicate, duplicate),
    )

    hit = RespaldadaRule().evaluate(context)
    assert hit is not None
    assert [claim.claim_id for claim in hit.supporting_claims] == ["redhat:ok"]

    retired_context = AuditContext(
        target_claim=target,
        covered_findings=(),
        comparisons=(duplicate,),
        retirement=RetirementAssessment(
            value="fixed", cause="same_document", replacement_claim=other
        ),
    )
    assert RespaldadaRule().evaluate(retired_context) is None


# ---------------------------------------------------------------------------
# retirada: detección y regla
# ---------------------------------------------------------------------------


def test_openvex_same_document_later_statement_retires_previous_claim():
    old = make_claim(raw_pointer="/statements/0", timestamp=T0)
    new = make_claim(
        status=VexStatus.FIXED,
        claim_id="ubuntu:fixed",
        raw_pointer="/statements/1",
        timestamp=T0,
    )

    assessment = retirement_for_current_claim(old, [old, new])

    assert assessment is not None
    assert assessment.value == "fixed"
    assert assessment.cause == "same_document"
    assert assessment.replacement_claim is not None
    assert assessment.replacement_claim.claim_id == "ubuntu:fixed"


def test_openvex_timestamp_takes_precedence_over_array_order():
    old = make_claim(raw_pointer="/statements/0", timestamp=T1)
    earlier_fixed = make_claim(
        status=VexStatus.FIXED,
        claim_id="ubuntu:fixed",
        raw_pointer="/statements/1",
        timestamp=T0,
    )

    # Aunque el fixed está después en el array, su timestamp es anterior.
    assert retirement_for_current_claim(old, [old, earlier_fixed]) is None


def test_openvex_later_not_affected_does_not_retire_old_not_affected():
    old = make_claim(raw_pointer="/statements/0", timestamp=T0)
    newer_same_status = make_claim(
        claim_id="ubuntu:newer",
        raw_pointer="/statements/1",
        timestamp=T1,
    )

    assert retirement_for_current_claim(old, [old, newer_same_status]) is None


def test_csaf_does_not_use_same_document_substitution():
    old = make_claim(provider=ProviderId.REDHAT, raw_pointer="/vulnerabilities/0")
    fixed = make_claim(
        provider=ProviderId.REDHAT,
        claim_id="redhat:fixed",
        status=VexStatus.FIXED,
        raw_pointer="/vulnerabilities/1",
    )

    assert retirement_for_current_claim(old, [old, fixed]) is None


def test_retirement_for_previous_claim_revision_cases():
    old = make_claim()
    still = make_claim(claim_id="ubuntu:still", timestamp=T1)
    fixed = make_claim(
        status=VexStatus.FIXED, claim_id="ubuntu:fixed", timestamp=T1
    )

    assert retirement_for_previous_claim(old, [still], not_published=False) is None

    changed = retirement_for_previous_claim(old, [fixed], not_published=False)
    assert changed is not None
    assert (changed.value, changed.cause) == ("fixed", "document_revision")
    assert changed.replacement_claim is not None
    assert changed.replacement_claim.claim_id == "ubuntu:fixed"

    absent = retirement_for_previous_claim(old, [], not_published=False)
    assert absent is not None
    assert (absent.value, absent.cause) == ("absent", "document_revision")
    assert absent.replacement_claim is None

    not_published = retirement_for_previous_claim(old, [], not_published=True)
    assert not_published is not None
    assert (not_published.value, not_published.cause) == ("http_404", "not_published")


def test_effective_claims_for_document_keeps_only_latest_openvex_statement():
    old = make_claim(raw_pointer="/statements/0", timestamp=T0)
    fixed = make_claim(
        status=VexStatus.FIXED,
        claim_id="ubuntu:fixed",
        raw_pointer="/statements/1",
        timestamp=T1,
    )
    other_product = make_claim(
        claim_id="ubuntu:other",
        purls=("pkg:deb/ubuntu/curl@7.81.0-1ubuntu1.15?arch=amd64&distro=jammy",),
        raw_pointer="/statements/0",
    )
    redhat = make_claim(
        provider=ProviderId.REDHAT,
        claim_id="redhat:one",
        raw_pointer="/vulnerabilities/0",
    )

    effective = effective_claims_for_document([old, fixed, other_product, redhat])

    assert {claim.claim_id for claim in effective} == {
        "ubuntu:fixed",
        "ubuntu:other",
        "redhat:one",
    }


@pytest.mark.parametrize(
    "assessment, expected_value, expected_claim_id",
    [
        (
            RetirementAssessment(value="fixed", cause="document_revision"),
            "fixed",
            None,
        ),
        (
            RetirementAssessment(value="absent", cause="document_revision"),
            "absent",
            None,
        ),
        (
            RetirementAssessment(value="http_404", cause="not_published"),
            "http_404",
            None,
        ),
        (
            RetirementAssessment(
                value="deleted",
                cause="not_published",
                detail="2026-12-30T18:00:00+00:00",
            ),
            "deleted",
            None,
        ),
        (
            RetirementAssessment(
                value="withdrawn",
                cause="not_published",
                detail="Retired by Red Hat.",
            ),
            "withdrawn",
            None,
        ),
    ],
)
def test_retirada_rule_emits_retirement_evidence(
    assessment, expected_value, expected_claim_id
):
    old = make_claim()
    hit = RetiradaRule().evaluate(
        AuditContext(
            target_claim=old,
            covered_findings=(),
            retirement=assessment,
        )
    )

    assert hit is not None
    assert hit.verdict is Verdict.RETIRADA
    assert "retirada" in hit.message
    assert "Ubuntu" in hit.message
    evidence = hit.evidence
    assert len(evidence) == 1
    assert evidence[0].kind is EvidenceKind.RETIREMENT
    assert evidence[0].value == expected_value
    assert evidence[0].claim_id == expected_claim_id
    assert evidence[0].other_claim_ids == ["ubuntu:claim"]
    assert evidence[0].provider is ProviderId.UBUNTU
    if expected_value == "deleted":
        assert "deletions.csv" in (evidence[0].message or "")
        assert "2026-12-30T18:00:00+00:00" in (evidence[0].message or "")
        assert "eliminó" in hit.message
    elif expected_value == "withdrawn":
        assert "csaf_withdrawn" in (evidence[0].message or "")
        assert "Retired by Red Hat." in (evidence[0].message or "")
        assert evidence[0].field_path == "/document/category"
        assert "retiró" in hit.message


def test_retirement_for_previous_claim_uses_unavailable_value_and_detail():
    old = make_claim()

    deleted = retirement_for_previous_claim(
        old,
        [],
        not_published=True,
        not_published_value="deleted",
        not_published_detail="2026-12-30T18:00:00+00:00",
    )
    assert deleted is not None
    assert (deleted.value, deleted.cause, deleted.detail) == (
        "deleted",
        "not_published",
        "2026-12-30T18:00:00+00:00",
    )

    withdrawn = retirement_for_previous_claim(
        old,
        [],
        not_published=True,
        not_published_value="withdrawn",
        not_published_detail="Retired by Red Hat.",
    )
    assert withdrawn is not None
    assert (withdrawn.value, withdrawn.cause, withdrawn.detail) == (
        "withdrawn",
        "not_published",
        "Retired by Red Hat.",
    )


def test_retirada_rule_uses_replacement_claim_and_does_not_apply_without_assessment():
    old = make_claim()
    replacement = make_claim(
        status=VexStatus.AFFECTED,
        claim_id="ubuntu:affected",
        raw_pointer="/statements/1",
        timestamp=T1,
    )
    assessment = RetirementAssessment(
        value="affected", cause="same_document", replacement_claim=replacement
    )
    hit = RetiradaRule().evaluate(
        AuditContext(
            target_claim=old,
            covered_findings=(),
            retirement=assessment,
        )
    )

    assert hit is not None
    assert hit.evidence[0].claim_id == "ubuntu:affected"
    assert hit.evidence[0].field_path == "/statements/1"
    assert "posterior" in (hit.evidence[0].message or "")
    assert RetiradaRule().evaluate(
        AuditContext(target_claim=old, covered_findings=())
    ) is None


def test_product_identity_uses_canonical_purl_or_product_id():
    with_purl = make_claim(
        purls=(
            "pkg:deb/ubuntu/openssh-server@1:8.9p1-3ubuntu0.10?distro=jammy&arch=amd64",
        )
    )
    without_purl = make_claim(purls=(), product_id="RHEL-9:openssh")

    assert claim_product_identity(with_purl) == JAMMY_SERVER
    assert claim_product_identity(without_purl) == "RHEL-9:openssh"
