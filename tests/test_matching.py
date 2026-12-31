"""Pruebas de PURLs, cobertura de productos, claves fuente y agregación."""

from __future__ import annotations

import pytest

from vexalibi import matching
from vexalibi.matching import (
    AggregateStatus,
    aggregate_claims_for_key,
    claim_covers_component,
    claim_covers_finding,
    normalize_source_key,
    normalize_ubuntu_distro,
    parse_purl,
    source_keys_for_claim,
)
from vexalibi.models.findings import Component, ObservedFinding
from vexalibi.models.vex import (
    ClaimProduct,
    Justification,
    ProviderId,
    SourceRef,
    VexClaim,
    VexFormat,
    VexStatus,
)

JAMMY_SERVER = (
    "pkg:deb/ubuntu/openssh-server@1:8.9p1-3ubuntu0.10?arch=amd64&distro=jammy"
)
RPM_OPENSSH = "pkg:rpm/redhat/openssh@8.7p1-38.el9?arch=x86_64"


def make_component(purl: str | None) -> Component:
    if purl is None:
        return Component(pkg_name="sin-purl", installed_version="1.0")
    parsed = parse_purl(purl)
    assert parsed is not None, purl
    return Component(
        purl=parsed.canonical,
        pkg_type=parsed.type,
        namespace=parsed.namespace or None,
        name=parsed.name,
        version=parsed.version,
        qualifiers=parsed.qualifiers,
        pkg_name=parsed.name,
        installed_version=parsed.version or "",
    )


def make_claim(
    purls: tuple[str, ...] = (JAMMY_SERVER,),
    *,
    status: VexStatus = VexStatus.NOT_AFFECTED,
    source_names: tuple[str, ...] = (),
    platform_purls: tuple[str, ...] = (),
    provider: ProviderId = ProviderId.UBUNTU,
    justifications: tuple[Justification, ...] = (),
    claim_id: str | None = None,
) -> VexClaim:
    return VexClaim(
        claim_id=claim_id or f"{provider.value}:{abs(hash((purls, status, source_names))) % 10**8}",
        provider=provider,
        format=VexFormat.OPENVEX if provider == ProviderId.UBUNTU else VexFormat.CSAF_VEX,
        cve="CVE-2099-0001",
        status=status,
        product=ClaimProduct(
            product_id="product-1",
            package_purls=list(purls),
            platform_purls=list(platform_purls),
            source_names=list(source_names),
        ),
        justifications=list(justifications),
        source_ref=SourceRef(document_url="https://example.test/vex.json", raw_pointer="/statements/0"),
    )


@pytest.mark.parametrize(
    "raw, expected",
    [
        (
            RPM_OPENSSH,
            ("rpm", "redhat", "openssh", "8.7p1-38.el9", {"arch": "x86_64"}),
        ),
        (
            JAMMY_SERVER,
            (
                "deb",
                "ubuntu",
                "openssh-server",
                "1:8.9p1-3ubuntu0.10",
                {"arch": "amd64", "distro": "jammy"},
            ),
        ),
        (
            "pkg:golang/github.com/gin-gonic/gin@v1.9.0",
            ("golang", "github.com/gin-gonic", "gin", "v1.9.0", {}),
        ),
    ],
)
def test_parse_purl_valid(raw, expected):
    parsed = parse_purl(raw)

    assert parsed is not None
    assert (
        parsed.type,
        parsed.namespace,
        parsed.name,
        parsed.version,
        parsed.qualifiers,
    ) == expected
    assert parsed.raw == raw
    assert parsed.canonical.startswith("pkg:")


@pytest.mark.parametrize(
    "raw",
    [None, "", "   ", "openssh", "http://example.test/pkg:deb/ubuntu/x", "pkg:", "pkg://"],
)
def test_parse_purl_invalid(raw):
    assert parse_purl(raw) is None


@pytest.mark.parametrize(
    "value, expected",
    [
        ("jammy", "jammy"),
        ("ubuntu-22.04", "jammy"),
        ("22.04", "jammy"),
        ("UBUNTU-24.04", "noble"),
        (" Ubuntu-20.04 ", "focal"),
        ("noble", "noble"),
        ("debian-12", "debian-12"),
        ("", ""),
    ],
)
def test_normalize_ubuntu_distro(value, expected):
    assert normalize_ubuntu_distro(value) == expected


def test_claim_covers_component_exact_purl():
    claim = make_claim((JAMMY_SERVER,))

    assert claim_covers_component(claim, make_component(JAMMY_SERVER)) is True


def test_claim_covers_trivy_distro_version_alias():
    trivy_purl = (
        "pkg:deb/ubuntu/openssh-server@1:8.9p1-3ubuntu0.10?arch=amd64&distro=ubuntu-22.04"
    )
    assert claim_covers_component(make_claim((JAMMY_SERVER,)), make_component(trivy_purl))
    # El alias también funciona en el otro sentido.
    claim_with_version = make_claim((trivy_purl,))
    assert claim_covers_component(
        claim_with_version, make_component(JAMMY_SERVER)
    )


def test_claim_without_qualifiers_wildcards_observed_qualifiers():
    claim = make_claim(("pkg:deb/ubuntu/openssh-server@1:8.9p1-3ubuntu0.10",))

    assert claim_covers_component(claim, make_component(JAMMY_SERVER)) is True


@pytest.mark.parametrize(
    "claim_purl",
    [
        "pkg:deb/ubuntu/openssh-server@1:8.9p1-3ubuntu0.11?arch=amd64&distro=jammy",
        "pkg:deb/ubuntu/openssh@1:8.9p1-3ubuntu0.10?arch=amd64&distro=jammy",
        "pkg:deb/debian/openssh-server@1:8.9p1-3ubuntu0.10?arch=amd64&distro=jammy",
        "pkg:rpm/ubuntu/openssh-server@1:8.9p1-3ubuntu0.10?arch=amd64&distro=jammy",
        "pkg:deb/ubuntu/openssh-server@1:8.9p1-3ubuntu0.10?arch=arm64&distro=jammy",
        "pkg:deb/ubuntu/openssh-server@1:8.9p1-3ubuntu0.10?arch=amd64&distro=noble",
        "pkg:deb/ubuntu/openssh-server@1:8.9p1-3ubuntu0.10?arch=amd64&distro=ubuntu-24.04",
        "pkg:deb/ubuntu/openssh-server@1:8.9p1-3ubuntu0.10?arch=amd64&distro=noble&epoch=1",
    ],
)
def test_claim_does_not_cover_mismatched_product(claim_purl):
    claim = make_claim((claim_purl,))

    assert claim_covers_component(claim, make_component(JAMMY_SERVER)) is False


def test_claim_with_distro_does_not_cover_observed_without_distro():
    observed = make_component("pkg:deb/ubuntu/openssh-server@1:8.9p1-3ubuntu0.10?arch=amd64")
    claim = make_claim((JAMMY_SERVER,))

    assert claim_covers_component(claim, observed) is False


def test_claim_does_not_cover_finding_without_usable_purl():
    claim = make_claim((JAMMY_SERVER,))
    without_purl = make_component(None)
    invalid = Component(
        purl="no-es-un-purl",
        pkg_name="openssh-server",
        installed_version="1:8.9p1-3ubuntu0.10",
    )

    assert claim_covers_component(claim, without_purl) is False
    assert claim_covers_component(claim, invalid) is False


def test_claim_does_not_cover_with_versionless_or_invalid_claim_purl():
    observed = make_component(JAMMY_SERVER)

    assert claim_covers_component(
        make_claim(("pkg:deb/ubuntu/openssh-server?arch=amd64&distro=jammy",)),
        observed,
    ) is False
    assert claim_covers_component(make_claim(("no-es-un-purl",)), observed) is False


def test_platform_purls_do_not_cover_a_package_component():
    claim = make_claim(
        (),
        platform_purls=(JAMMY_SERVER,),
        provider=ProviderId.REDHAT,
    )

    assert claim_covers_component(claim, make_component(JAMMY_SERVER)) is False


def test_claim_covers_finding():
    claim = make_claim((JAMMY_SERVER,))
    finding = ObservedFinding(
        key="f-1",
        cve="CVE-2099-0001",
        component=make_component(JAMMY_SERVER),
    )
    other = ObservedFinding(
        key="f-2",
        cve="CVE-2099-0001",
        component=make_component(RPM_OPENSSH),
    )

    assert claim_covers_finding(claim, finding) is True
    assert claim_covers_finding(claim, other) is False


def test_source_keys_use_source_names_preferentially():
    claim = make_claim(
        (JAMMY_SERVER, "pkg:deb/ubuntu/curl@7.81.0?arch=amd64&distro=jammy"),
        source_names=(" OpenSSH ",),
    )

    assert source_keys_for_claim(claim) == ["openssh"]


def test_source_keys_fall_back_to_package_names():
    claim = make_claim(
        (
            "pkg:rpm/redhat/openssh@8.7p1-38.el9?arch=x86_64",
            "pkg:rpm/redhat/kernel@5.14.0-284.el9?arch=x86_64",
            "no-es-un-purl",
        ),
        provider=ProviderId.REDHAT,
    )

    assert source_keys_for_claim(claim) == ["kernel", "openssh"]


def test_source_keys_without_purls_or_names_are_empty():
    claim = make_claim((), source_names=("   ",))

    assert source_keys_for_claim(claim) == []


def test_no_fuzzy_httpd_apache2_match_in_v01():
    assert matching.SOURCE_ALIASES == {}
    assert normalize_source_key("httpd") == "httpd"
    assert normalize_source_key("Apache2") == "apache2"
    assert normalize_source_key("httpd") != normalize_source_key("apache2")
    assert normalize_source_key("openssh") == normalize_source_key("OpenSSH") == "openssh"


def test_explicit_alias_table_is_used_when_entry_exists(monkeypatch):
    monkeypatch.setitem(matching.SOURCE_ALIASES, "apache2", "httpd")

    assert normalize_source_key("Apache2") == "httpd"
    claim = make_claim(
        ("pkg:deb/ubuntu/apache2@2.4.58?arch=source&distro=noble",),
        source_names=("apache2",),
    )
    assert source_keys_for_claim(claim) == ["httpd"]


def _claims_for_statuses(*statuses: VexStatus) -> list[VexClaim]:
    return [
        make_claim(
            (JAMMY_SERVER,),
            status=status,
            source_names=("openssh",),
            claim_id=f"ubuntu:c{index}",
        )
        for index, status in enumerate(statuses)
    ]


@pytest.mark.parametrize(
    "statuses, expected",
    [
        ((), AggregateStatus.NONE),
        ((VexStatus.AFFECTED,), AggregateStatus.VULNERABLE),
        ((VexStatus.FIXED,), AggregateStatus.VULNERABLE),
        ((VexStatus.AFFECTED, VexStatus.FIXED), AggregateStatus.VULNERABLE),
        ((VexStatus.NOT_AFFECTED,), AggregateStatus.NOT_AFFECTED),
        (
            (VexStatus.NOT_AFFECTED, VexStatus.AFFECTED),
            AggregateStatus.MIXED,
        ),
        ((VexStatus.NOT_AFFECTED, VexStatus.FIXED), AggregateStatus.MIXED),
        (
            (VexStatus.UNDER_INVESTIGATION,),
            AggregateStatus.UNDER_INVESTIGATION,
        ),
        (
            (VexStatus.AFFECTED, VexStatus.UNDER_INVESTIGATION),
            AggregateStatus.UNDER_INVESTIGATION,
        ),
        (
            (VexStatus.FIXED, VexStatus.UNDER_INVESTIGATION),
            AggregateStatus.UNDER_INVESTIGATION,
        ),
        (
            (VexStatus.NOT_AFFECTED, VexStatus.UNDER_INVESTIGATION),
            AggregateStatus.UNDER_INVESTIGATION,
        ),
        (
            (
                VexStatus.NOT_AFFECTED,
                VexStatus.AFFECTED,
                VexStatus.UNDER_INVESTIGATION,
            ),
            AggregateStatus.MIXED,
        ),
    ],
)
def test_aggregate_claims_for_key(statuses, expected):
    result = aggregate_claims_for_key(_claims_for_statuses(*statuses), "openssh")

    assert result.aggregate is expected
    assert len(result.claims) == len(statuses)


def test_aggregate_filters_by_source_key():
    openssh = make_claim(
        (RPM_OPENSSH,), provider=ProviderId.REDHAT, source_names=("openssh",), claim_id="redhat:a"
    )
    curl = make_claim(
        ("pkg:rpm/redhat/curl@8.0.1-1.el9?arch=x86_64",),
        provider=ProviderId.REDHAT,
        source_names=("curl",),
        status=VexStatus.AFFECTED,
        claim_id="redhat:b",
    )
    claims = [openssh, curl]

    result = aggregate_claims_for_key(claims, "openssh")
    assert result.aggregate is AggregateStatus.NOT_AFFECTED
    assert [c.claim_id for c in result.claims] == ["redhat:a"]

    missing = aggregate_claims_for_key(claims, "httpd")
    assert missing.aggregate is AggregateStatus.NONE
    assert missing.claims == []


def test_aggregate_does_not_treat_apache2_as_httpd():
    apache = make_claim(
        ("pkg:deb/ubuntu/apache2@2.4.58-1ubuntu8.4?arch=source&distro=noble",),
        status=VexStatus.FIXED,
        source_names=("apache2",),
    )

    result = aggregate_claims_for_key([apache], "httpd")

    assert result.aggregate is AggregateStatus.NONE
    assert result.claims == []
