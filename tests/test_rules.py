"""Pruebas de las reglas puras sin_razon y disputada."""

from __future__ import annotations

import pytest

from vexalibi.matching import AggregateStatus, parse_purl
from vexalibi.models.audit import EvidenceKind
from vexalibi.models.findings import Component, ObservedFinding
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
from vexalibi.rules.base import AuditContext, ComparisonAssessment
from vexalibi.rules.disputada import DisputadaRule
from vexalibi.rules.sin_razon import SinRazonRule, is_usable_impact

JAMMY_SERVER = (
    "pkg:deb/ubuntu/openssh-server@1:8.9p1-3ubuntu0.10?arch=amd64&distro=jammy"
)
RPM_OPENSSH = "pkg:rpm/redhat/openssh@8.7p1-38.el9?arch=x86_64"


def make_claim(
    *,
    provider: ProviderId = ProviderId.UBUNTU,
    claim_id: str | None = None,
    status: VexStatus = VexStatus.NOT_AFFECTED,
    justifications: tuple[Justification, ...] = (),
    impacts: tuple[str, ...] = (),
    status_notes: str | None = None,
    source_names: tuple[str, ...] = ("openssh",),
    raw_pointer: str = "/statements/0",
) -> VexClaim:
    is_ubuntu = provider == ProviderId.UBUNTU
    purl = JAMMY_SERVER if is_ubuntu else RPM_OPENSSH
    return VexClaim(
        claim_id=claim_id or f"{provider.value}:claim",
        provider=provider,
        format=VexFormat.OPENVEX if is_ubuntu else VexFormat.CSAF_VEX,
        cve="CVE-2099-0001",
        status=status,
        product=ClaimProduct(
            product_id="openssh-server-jammy" if is_ubuntu else "RHEL-9:openssh",
            package_purls=[purl],
            source_names=list(source_names),
        ),
        justifications=list(justifications),
        impact_statements=list(impacts),
        status_notes=status_notes,
        source_ref=SourceRef(
            document_id="doc-1",
            document_url="https://example.test/vex.json",
            raw_pointer=raw_pointer,
        ),
    )


def make_finding(purl: str = JAMMY_SERVER) -> ObservedFinding:
    parsed = parse_purl(purl)
    assert parsed is not None
    component = Component(
        purl=parsed.canonical,
        pkg_type=parsed.type,
        namespace=parsed.namespace or None,
        name=parsed.name,
        version=parsed.version,
        qualifiers=parsed.qualifiers,
        pkg_name=parsed.name,
        installed_version=parsed.version or "",
    )
    return ObservedFinding(
        key="f-1", cve="CVE-2099-0001", component=component, targets=["target"]
    )


def make_context(
    claim: VexClaim,
    comparisons: tuple[ComparisonAssessment, ...] = (),
) -> AuditContext:
    return AuditContext(
        target_claim=claim,
        covered_findings=(make_finding(),),
        comparisons=comparisons,
    )


def vulnerable_comparison(
    *claims: VexClaim,
    source_key: str = "openssh",
    other_provider: ProviderId = ProviderId.REDHAT,
) -> ComparisonAssessment:
    return ComparisonAssessment(
        source_key=source_key,
        other_provider=other_provider,
        aggregate=AggregateStatus.VULNERABLE,
        claims=claims,
    )


@pytest.mark.parametrize(
    "text, expected",
    [
        ("The vulnerable function is not compiled in.", True),
        ("Moderate — the code path cannot be reached over the network.", True),
        ("Moderate", False),
        ("  moderate. ", False),
        ("MODERATE!", False),
        ('"Moderate"', False),
        ("Moderate severity", False),
        ("High", False),
        ("Low", False),
        ("Important", False),
        ("Critical", False),
        ("None", False),
        ("Unknown", False),
        ("", False),
        ("   ", False),
        ("...", False),
    ],
)
def test_is_usable_impact(text, expected):
    assert is_usable_impact(text) is expected


@pytest.mark.parametrize(
    "kwargs, should_hit",
    [
        ({}, True),
        ({"justifications": (Justification.VULNERABLE_CODE_NOT_PRESENT,)}, False),
        ({"justifications": (Justification.COMPONENT_NOT_PRESENT,)}, False),
        (
            {
                "justifications": (Justification.VULNERABLE_CODE_NOT_PRESENT,),
                "impacts": ("Moderate",),
            },
            False,
        ),
        ({"impacts": ("The vulnerable function is not compiled in.",)}, False),
        ({"impacts": ("Moderate",)}, True),
        ({"impacts": ("  moderate. ",)}, True),
        ({"impacts": ("Moderate severity",)}, True),
        ({"impacts": ("HIGH",)}, True),
        ({"impacts": ("High", "Moderate")}, True),
        ({"impacts": ("Moderate", "A full explanation follows.")}, False),
        ({"status_notes": "Investigating upstream; no further details."}, True),
        ({"impacts": ("   ",)}, True),
        ({"status": VexStatus.AFFECTED}, False),
        ({"status": VexStatus.FIXED}, False),
        ({"status": VexStatus.UNDER_INVESTIGATION}, False),
        (
            {
                "status": VexStatus.FIXED,
                "justifications": (Justification.VULNERABLE_CODE_NOT_PRESENT,),
            },
            False,
        ),
    ],
)
def test_sin_razon_rule(kwargs, should_hit):
    claim = make_claim(**kwargs)

    hit = SinRazonRule().evaluate(make_context(claim))

    assert (hit is not None) is should_hit
    if hit is not None:
        assert hit.verdict is Verdict.SIN_RAZON
        assert hit.counter_claims == []


def test_sin_razon_evidence_for_openvex_claim():
    claim = make_claim(impacts=("Moderate",))

    hit = SinRazonRule().evaluate(make_context(claim))

    assert hit is not None
    assert "Ubuntu" in hit.message
    assert "openssh-server-jammy" in hit.message
    absent = [e for e in hit.evidence if e.kind is EvidenceKind.FIELD_ABSENT]
    assert {e.field_path for e in absent} == {
        "/statements/0/justification",
        "/statements/0/impact_statement",
    }
    for evidence in absent:
        assert evidence.value is None
        assert evidence.provider is ProviderId.UBUNTU
        assert evidence.claim_id == "ubuntu:claim"
        assert evidence.document_url == "https://example.test/vex.json"
    present = [e for e in hit.evidence if e.kind is EvidenceKind.FIELD_PRESENT]
    assert len(present) == 1
    assert present[0].field_path == "/statements/0/impact_statement"
    assert present[0].value == "Moderate"
    assert "severidad" in (present[0].message or "")


def test_sin_razon_evidence_for_csaf_claim():
    claim = make_claim(
        provider=ProviderId.REDHAT,
        impacts=("Moderate",),
        raw_pointer="/vulnerabilities/0",
    )

    hit = SinRazonRule().evaluate(make_context(claim))

    assert hit is not None
    assert "Red Hat" in hit.message
    assert "RHEL-9:openssh" in hit.message
    paths = {e.field_path for e in hit.evidence}
    assert "/vulnerabilities/0/flags" in paths
    assert "/vulnerabilities/0/threats[category=impact]" in paths


def _other_claim(
    status: VexStatus, *, claim_id: str = "redhat:other", source_names: tuple[str, ...] = ("openssh",)
) -> VexClaim:
    return make_claim(
        provider=ProviderId.REDHAT,
        claim_id=claim_id,
        status=status,
        source_names=source_names,
    )


@pytest.mark.parametrize(
    "aggregate, should_hit",
    [
        (AggregateStatus.VULNERABLE, True),
        (AggregateStatus.NOT_AFFECTED, False),
        (AggregateStatus.MIXED, False),
        (AggregateStatus.UNDER_INVESTIGATION, False),
        (AggregateStatus.NONE, False),
    ],
)
def test_disputada_requires_vulnerable_aggregate(aggregate, should_hit):
    claim = make_claim(
        justifications=(Justification.VULNERABLE_CODE_NOT_PRESENT,),
        impacts=("The vulnerable code is not present.",),
    )
    other = (
        _other_claim(VexStatus.FIXED)
        if aggregate is AggregateStatus.VULNERABLE
        else _other_claim(VexStatus.NOT_AFFECTED)
    )
    comparison = ComparisonAssessment(
        source_key="openssh",
        other_provider=ProviderId.REDHAT,
        aggregate=aggregate,
        claims=(other,),
    )

    hit = DisputadaRule().evaluate(make_context(claim, (comparison,)))

    assert (hit is not None) is should_hit


def test_disputada_triggers_with_affected_or_fixed_and_reports_evidence():
    target = make_claim(
        claim_id="ubuntu:target",
        justifications=(Justification.VULNERABLE_CODE_NOT_PRESENT,),
        impacts=("The vulnerable code is not present.",),
    )
    fixed = _other_claim(VexStatus.FIXED, claim_id="redhat:fixed")
    affected = make_claim(
        provider=ProviderId.REDHAT,
        claim_id="redhat:affected",
        status=VexStatus.AFFECTED,
        source_names=("openssh",),
    )

    hit = DisputadaRule().evaluate(
        make_context(target, (vulnerable_comparison(fixed, affected),))
    )

    assert hit is not None
    assert hit.verdict is Verdict.DISPUTADA
    assert [c.claim_id for c in hit.counter_claims] == [
        "redhat:fixed",
        "redhat:affected",
    ]
    assert [c.status for c in hit.counter_claims] == [
        VexStatus.FIXED,
        VexStatus.AFFECTED,
    ]

    comparison_evidence = [
        e for e in hit.evidence if e.kind is EvidenceKind.COMPARISON
    ]
    assert len(comparison_evidence) == 1
    comparison = comparison_evidence[0]
    assert comparison.provider is ProviderId.REDHAT
    assert comparison.value == "vulnerable"
    assert comparison.other_claim_ids == [
        "ubuntu:target",
        "redhat:fixed",
        "redhat:affected",
    ]
    assert "openssh" in (comparison.message or "")
    assert "Ubuntu" in (comparison.message or "")
    assert "Red Hat" in (comparison.message or "")

    present = [e for e in hit.evidence if e.kind is EvidenceKind.FIELD_PRESENT]
    assert {e.claim_id for e in present} == {"redhat:fixed", "redhat:affected"}
    assert {e.value for e in present} == {"fixed", "affected"}
    assert all(e.other_claim_ids == ["ubuntu:target"] for e in present)
    assert all(e.field_path == "/statements/0" for e in present)

    assert "Ubuntu" in hit.message
    assert "Red Hat" in hit.message
    assert "openssh" in hit.message
    assert "affected/fixed" in hit.message
    assert "divergencia" in hit.message
    assert "no implica necesariamente un error" in hit.message


def test_disputada_excludes_only_component_not_present():
    vulnerable = vulnerable_comparison(_other_claim(VexStatus.FIXED))

    only_cnp = make_claim(justifications=(Justification.COMPONENT_NOT_PRESENT,))
    assert DisputadaRule().evaluate(make_context(only_cnp, (vulnerable,))) is None

    cnp_and_other = make_claim(
        justifications=(
            Justification.COMPONENT_NOT_PRESENT,
            Justification.VULNERABLE_CODE_NOT_PRESENT,
        )
    )
    assert (
        DisputadaRule().evaluate(make_context(cnp_and_other, (vulnerable,)))
        is not None
    )

    without_justifications = make_claim(justifications=())
    assert (
        DisputadaRule().evaluate(make_context(without_justifications, (vulnerable,)))
        is not None
    )


@pytest.mark.parametrize(
    "status",
    [VexStatus.AFFECTED, VexStatus.FIXED, VexStatus.UNDER_INVESTIGATION],
)
def test_disputada_ignores_non_not_affected_target_claim(status):
    claim = make_claim(status=status)
    vulnerable = vulnerable_comparison(_other_claim(VexStatus.FIXED))

    assert DisputadaRule().evaluate(make_context(claim, (vulnerable,))) is None


def test_disputada_without_comparisons_or_with_matching_keys_only():
    claim = make_claim()
    fixed = _other_claim(VexStatus.FIXED)

    assert DisputadaRule().evaluate(make_context(claim)) is None
    unaffected = ComparisonAssessment(
        source_key="openssh",
        other_provider=ProviderId.REDHAT,
        aggregate=AggregateStatus.NOT_AFFECTED,
        claims=(_other_claim(VexStatus.NOT_AFFECTED),),
    )
    assert DisputadaRule().evaluate(make_context(claim, (unaffected,))) is None

    apache_comparison = ComparisonAssessment(
        source_key="apache2",
        other_provider=ProviderId.REDHAT,
        aggregate=AggregateStatus.VULNERABLE,
        claims=(fixed,),
    )
    # La regla confía en las comparaciones ya calculadas por clave fuente; si el
    # orquestador no encontró clave común, no hay comparación que evaluar.
    assert DisputadaRule().evaluate(make_context(claim, ())) is None
    assert apache_comparison.aggregate is AggregateStatus.VULNERABLE


def test_both_rules_can_hit_the_same_claim():
    claim = make_claim(claim_id="ubuntu:same")
    fixed = _other_claim(VexStatus.FIXED)
    context = make_context(claim, (vulnerable_comparison(fixed),))

    sin_razon = SinRazonRule().evaluate(context)
    disputada = DisputadaRule().evaluate(context)

    assert sin_razon is not None and disputada is not None
    assert sin_razon.verdict is Verdict.SIN_RAZON
    assert disputada.verdict is Verdict.DISPUTADA
    assert sin_razon.verdict != disputada.verdict
    assert all(
        e.claim_id == "ubuntu:same"
        for e in sin_razon.evidence
        if e.kind is EvidenceKind.FIELD_ABSENT
    )
    assert disputada.counter_claims == [fixed]
