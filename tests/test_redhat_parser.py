"""Pruebas del proveedor Red Hat CSAF VEX 2.0."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

import pytest

from vexalibi.models.vex import (
    Justification,
    ProviderId,
    VexFormat,
    VexStatus,
)
from vexalibi.providers.base import ProviderParseError
from vexalibi.providers.redhat import RedHatCSAFProvider
from vexalibi.rules.base import AuditContext
from vexalibi.rules.sin_razon import SinRazonRule

RETRIEVED = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)
CVE = "CVE-2099-1000"
OPENSSH_PURL = "pkg:rpm/redhat/openssh@8.7p1-38.el9?arch=x86_64"
CURL_PURL = "pkg:rpm/redhat/curl@8.0.1-1.el9?arch=x86_64"


def product(
    product_id: str,
    name: str,
    *,
    purl: str | None = None,
    cpe: str | None = None,
) -> dict:
    entry: dict = {"name": name, "product_id": product_id}
    helper: dict = {}
    if purl is not None:
        helper["purl"] = purl
    if cpe is not None:
        helper["cpe"] = cpe
    if helper:
        entry["product_identification_helper"] = helper
    return entry


def relationship(
    full_id: str,
    name: str,
    product_ref: str,
    platform_ref: str,
    *,
    category: str = "default_component_of",
) -> dict:
    return {
        "category": category,
        "full_product_name": {"name": name, "product_id": full_id},
        "product_reference": product_ref,
        "relates_to_product_reference": platform_ref,
    }


def csaf_doc(
    product_tree: dict,
    vulnerabilities: list[dict],
    *,
    category: str = "csaf_vex",
    tracking: dict | None = None,
) -> dict:
    document: dict = {"category": category, "csaf_version": "2.0"}
    if tracking is not None:
        document["tracking"] = tracking
    return {
        "document": document,
        "product_tree": product_tree,
        "vulnerabilities": vulnerabilities,
    }


def parse_raw(raw: bytes, cve: str = CVE, sha: str | None = None):
    provider = RedHatCSAFProvider()
    return provider.parse_document(
        cve=cve,
        url=provider.document_url(cve),
        raw=raw,
        retrieved_at=RETRIEVED,
        content_sha256=sha or hashlib.sha256(raw).hexdigest(),
    )


def parse_doc(data: dict, cve: str = CVE):
    return parse_raw(json.dumps(data).encode("utf-8"), cve=cve)


def two_package_tree() -> dict:
    return {
        "branches": [
            {
                "category": "vendor",
                "name": "Red Hat",
                "branches": [
                    {
                        "category": "product_family",
                        "name": "Red Hat Enterprise Linux",
                        "branches": [
                            {
                                "category": "product_name",
                                "name": "Red Hat Enterprise Linux 9",
                                "product": product(
                                    "RHEL-9",
                                    "Red Hat Enterprise Linux 9",
                                    cpe="cpe:/o:redhat:enterprise_linux:9::baseos",
                                ),
                            }
                        ],
                    },
                    {
                        "category": "product_version",
                        "name": "openssh",
                        "product": product(
                            "openssh-component", "openssh", purl=OPENSSH_PURL
                        ),
                    },
                    {
                        "category": "product_version",
                        "name": "curl",
                        "product": product("curl-component", "curl", purl=CURL_PURL),
                    },
                ],
            }
        ],
        "relationships": [
            relationship(
                "RHEL-9:openssh",
                "openssh as a component of Red Hat Enterprise Linux 9",
                "openssh-component",
                "RHEL-9",
            ),
            relationship(
                "RHEL-9:curl",
                "curl as a component of Red Hat Enterprise Linux 9",
                "curl-component",
                "RHEL-9",
            ),
        ],
    }


@pytest.mark.parametrize(
    "cve, expected",
    [
        (
            "CVE-2026-12345",
            "https://security.access.redhat.com/data/csaf/v2/vex/2026/cve-2026-12345.json",
        ),
        (
            "cve-2099-0002",
            "https://security.access.redhat.com/data/csaf/v2/vex/2099/cve-2099-0002.json",
        ),
        (
            "  CVE-2023-20593 ",
            "https://security.access.redhat.com/data/csaf/v2/vex/2023/cve-2023-20593.json",
        ),
    ],
)
def test_document_url_is_official(cve, expected):
    assert RedHatCSAFProvider().document_url(cve) == expected


@pytest.mark.parametrize("cve", ["", "GHSA-xxxx-yyyy-zzzz", "CVE-2026-123", "CVE-26-1234"])
def test_document_url_rejects_invalid_cve(cve):
    with pytest.raises(ValueError):
        RedHatCSAFProvider().document_url(cve)


@pytest.mark.parametrize(
    "raw, fragment",
    [
        (b"{no es json", "JSON CSAF inválido"),
        (b"[]", "objeto JSON"),
        (b"{}", "sin objeto 'document'"),
        (b'{"document": {"category": "security_advisory"}}', "csaf_vex"),
        (b'{"document": {}}', "csaf_vex"),
    ],
)
def test_invalid_documents_raise_provider_parse_error(raw, fragment):
    with pytest.raises(ProviderParseError, match=fragment):
        parse_raw(raw)


def test_metadata_and_product_resolution_with_relationships_and_full_product_names():
    tracking = {
        "id": "RHSA-2099:1000",
        "version": 2,
        "initial_release_date": "2026-01-02T03:04:05+00:00",
        "current_release_date": "2026-02-03T04:05:06+00:00",
    }
    tree = two_package_tree()
    tree["full_product_names"] = [
        product("curl-full", "curl for RHEL 9", purl=CURL_PURL),
    ]
    data = csaf_doc(
        tree,
        [
            {
                "cve": "cve-2099-1000",
                "product_status": {
                    "known_affected": ["RHEL-9:openssh"],
                    "fixed": ["curl-full"],
                },
            }
        ],
        tracking=tracking,
    )
    raw = json.dumps(data).encode("utf-8")
    sha = hashlib.sha256(raw).hexdigest()

    doc = parse_raw(raw)

    assert doc.provider is ProviderId.REDHAT
    assert doc.format is VexFormat.CSAF_VEX
    assert doc.cve == CVE
    assert doc.document_id == "RHSA-2099:1000"
    assert doc.document_version == "2"
    assert doc.issued_at == datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    assert doc.updated_at == datetime(2026, 2, 3, 4, 5, 6, tzinfo=timezone.utc)
    assert doc.retrieved_at == RETRIEVED
    assert doc.content_sha256 == sha
    assert doc.document_url == RedHatCSAFProvider().document_url(CVE)
    assert doc.warnings == []
    assert len(doc.claims) == 2

    openssh, curl = doc.claims
    assert openssh.cve == CVE
    assert openssh.status is VexStatus.AFFECTED
    assert openssh.timestamp == doc.updated_at
    assert openssh.product.product_id == "RHEL-9:openssh"
    assert openssh.product.name == "openssh as a component of Red Hat Enterprise Linux 9"
    assert openssh.product.package_purls == [OPENSSH_PURL]
    assert openssh.product.platform_purls == []
    assert openssh.product.cpes == ["cpe:/o:redhat:enterprise_linux:9::baseos"]
    assert openssh.product.platform_name == "Red Hat Enterprise Linux 9"
    assert openssh.product.relationship_category == "default_component_of"
    assert openssh.product.source_names == []
    assert openssh.justifications == []
    assert openssh.impact_statements == []
    assert openssh.status_notes is None
    assert openssh.source_ref.document_id == "RHSA-2099:1000"
    assert openssh.source_ref.document_version == "2"
    assert openssh.source_ref.document_url == doc.document_url
    assert openssh.source_ref.raw_pointer == "/vulnerabilities/0"
    assert openssh.claim_id.startswith("redhat:")

    assert curl.status is VexStatus.FIXED
    assert curl.product.product_id == "curl-full"
    assert curl.product.name == "curl for RHEL 9"
    assert curl.product.package_purls == [CURL_PURL]
    assert curl.product.cpes == []
    assert curl.product.platform_name is None
    assert curl.product.relationship_category is None
    assert curl.claim_id != openssh.claim_id

    # IDs deterministas: el mismo documento produce los mismos claim_id.
    again = parse_raw(raw)
    assert [c.claim_id for c in again.claims] == [c.claim_id for c in doc.claims]


def test_flags_and_threats_apply_only_to_their_product_ids():
    tree = two_package_tree()
    data = csaf_doc(
        tree,
        [
            {
                "cve": CVE,
                "product_status": {
                    "known_not_affected": ["RHEL-9:openssh", "RHEL-9:curl"]
                },
                "flags": [
                    {
                        "label": "vulnerable_code_not_present",
                        "product_ids": ["RHEL-9:openssh"],
                    }
                ],
                "threats": [
                    {
                        "category": "impact",
                        "details": "The vulnerable parser is disabled in this build.",
                        "product_ids": ["RHEL-9:curl"],
                    },
                    {
                        "category": "exploit_status",
                        "details": "Functional exploit exists",
                        "product_ids": ["RHEL-9:openssh", "RHEL-9:curl"],
                    },
                ],
            }
        ],
    )

    doc = parse_doc(data)
    claims = {c.product.product_id: c for c in doc.claims}

    openssh = claims["RHEL-9:openssh"]
    curl = claims["RHEL-9:curl"]
    assert openssh.justifications == [Justification.VULNERABLE_CODE_NOT_PRESENT]
    assert openssh.impact_statements == []
    assert curl.justifications == []
    assert curl.impact_statements == [
        "The vulnerable parser is disabled in this build."
    ]
    assert doc.warnings == []

    sin_razon = SinRazonRule()
    assert sin_razon.evaluate(AuditContext(openssh, ())) is None
    assert sin_razon.evaluate(AuditContext(curl, ())) is None


def test_impact_threat_that_is_only_a_severity_word_does_not_justify():
    tree = two_package_tree()
    data = csaf_doc(
        tree,
        [
            {
                "cve": CVE,
                "product_status": {
                    "known_not_affected": ["RHEL-9:openssh", "RHEL-9:curl"]
                },
                "flags": [
                    {
                        "label": "vulnerable_code_not_present",
                        "product_ids": ["RHEL-9:openssh"],
                    }
                ],
                "threats": [
                    {
                        "category": "impact",
                        "details": "Moderate",
                        "product_ids": ["RHEL-9:curl"],
                    }
                ],
            }
        ],
    )

    doc = parse_doc(data)
    claims = {c.product.product_id: c for c in doc.claims}
    sin_razon = SinRazonRule()

    assert sin_razon.evaluate(AuditContext(claims["RHEL-9:openssh"], ())) is None
    hit = sin_razon.evaluate(AuditContext(claims["RHEL-9:curl"], ()))
    assert hit is not None
    assert claims["RHEL-9:curl"].impact_statements == ["Moderate"]
    present = [e for e in hit.evidence if e.value == "Moderate"]
    assert len(present) == 1
    assert present[0].field_path == "/vulnerabilities/0/threats[category=impact]"


def test_unknown_flag_label_is_ignored_with_warning_and_does_not_justify():
    data = csaf_doc(
        two_package_tree(),
        [
            {
                "cve": CVE,
                "product_status": {"known_not_affected": ["RHEL-9:openssh"]},
                "flags": [
                    {
                        "label": "made_up_label",
                        "product_ids": ["RHEL-9:openssh"],
                    },
                    {
                        "label": "another_made_up_label",
                        "product_ids": ["RHEL-9:openssh"],
                    },
                ],
            }
        ],
    )

    doc = parse_doc(data)

    claim = doc.claims[0]
    assert claim.status is VexStatus.NOT_AFFECTED
    assert claim.justifications == []
    assert len(doc.warnings) == 2
    joined = "\n".join(doc.warnings)
    assert "made_up_label" in joined
    assert "another_made_up_label" in joined
    assert "no reconocida" in joined
    hit = SinRazonRule().evaluate(AuditContext(claim, ()))
    assert hit is not None


def test_all_product_status_categories_and_duplicate_ids():
    data = csaf_doc(
        two_package_tree(),
        [
            {
                "cve": CVE,
                "product_status": {
                    "known_not_affected": ["RHEL-9:openssh"],
                    "known_affected": ["RHEL-9:openssh", "RHEL-9:openssh", 123, None],
                    "fixed": ["RHEL-9:openssh"],
                    "under_investigation": ["RHEL-9:openssh"],
                    "first_fixed": ["RHEL-9:openssh"],
                },
            }
        ],
    )

    doc = parse_doc(data)

    assert [c.status for c in doc.claims] == [
        VexStatus.NOT_AFFECTED,
        VexStatus.AFFECTED,
        VexStatus.FIXED,
        VexStatus.UNDER_INVESTIGATION,
    ]
    assert len({c.claim_id for c in doc.claims}) == 4
    assert doc.warnings == []


def test_products_without_resolvable_purl_warn_but_yield_claims():
    data = csaf_doc(
        two_package_tree(),
        [
            {
                "cve": CVE,
                "product_status": {"known_affected": ["RHEL-9", "ghost-product"]},
            }
        ],
    )

    doc = parse_doc(data)

    assert len(doc.claims) == 2
    claims = {c.product.product_id: c for c in doc.claims}
    platform_claim = claims["RHEL-9"]
    ghost_claim = claims["ghost-product"]
    assert platform_claim.product.package_purls == []
    assert platform_claim.product.platform_purls == []
    assert platform_claim.product.cpes == ["cpe:/o:redhat:enterprise_linux:9::baseos"]
    assert ghost_claim.product.package_purls == []
    assert ghost_claim.product.cpes == []
    assert ghost_claim.product.name == "ghost-product"

    assert len(doc.warnings) == 2
    joined = "\n".join(doc.warnings)
    assert "'RHEL-9'" in joined and "sin PURL resoluble" in joined
    assert "'ghost-product'" in joined


def test_cve_filter_normalizes_case_and_reports_pointer_index():
    data = csaf_doc(
        two_package_tree(),
        [
            {
                "cve": "CVE-2099-9999",
                "product_status": {"known_affected": ["RHEL-9:openssh"]},
            },
            {
                "cve": "CVE-2099-1000",
                "product_status": {"fixed": ["RHEL-9:openssh"]},
            },
        ],
    )

    doc = parse_doc(data, cve="cve-2099-1000")

    assert doc.cve == CVE
    assert len(doc.claims) == 1
    claim = doc.claims[0]
    assert claim.cve == CVE
    assert claim.status is VexStatus.FIXED
    assert claim.source_ref.raw_pointer == "/vulnerabilities/1"
    assert doc.warnings == []


def test_document_without_matching_cve_returns_no_claims_and_warning():
    data = csaf_doc(
        two_package_tree(),
        [
            {
                "cve": "CVE-2099-9999",
                "product_status": {"known_affected": ["RHEL-9:openssh"]},
            }
        ],
    )

    doc = parse_doc(data)

    assert doc.claims == []
    assert len(doc.warnings) == 1
    assert "no contiene una entrada para CVE-2099-1000" in doc.warnings[0]


def test_missing_vulnerabilities_key_is_tolerated():
    data = csaf_doc(two_package_tree(), [])
    del data["vulnerabilities"]

    doc = parse_doc(data)

    assert doc.claims == []
    assert len(doc.warnings) == 1
    assert "no contiene una entrada" in doc.warnings[0]


def test_cycle_in_relationships_does_not_recurse_forever():
    tree = {
        "branches": [
            {
                "category": "product_version",
                "product": product("comp", "openssh", purl=OPENSSH_PURL),
            }
        ],
        "relationships": [
            relationship("rel-a", "A", "comp", "rel-b"),
            relationship("rel-b", "B", "comp", "rel-a"),
        ],
    }
    data = csaf_doc(
        tree,
        [{"cve": CVE, "product_status": {"known_affected": ["rel-a"]}}],
    )

    doc = parse_doc(data)

    assert len(doc.claims) == 1
    assert OPENSSH_PURL in doc.claims[0].product.package_purls
    assert doc.claims[0].product.relationship_category == "default_component_of"


def withdrawn_doc(*, lang: str = "en") -> dict:
    title = "Reasoning for Withdrawal" if lang.startswith("en") else "Begründung für die Zurückziehung"
    return {
        "document": {
            "category": "csaf_withdrawn",
            "csaf_version": "2.1",
            "lang": lang,
            "tracking": {
                "id": CVE,
                "version": "2",
                "initial_release_date": "2026-01-02T03:04:05+00:00",
                "current_release_date": "2026-02-03T04:05:06+00:00",
                "revision_history": [
                    {
                        "date": "2026-01-02T03:04:05+00:00",
                        "number": "1",
                        "summary": "Initial version.",
                    },
                    {
                        "date": "2026-02-03T04:05:06+00:00",
                        "number": "2",
                        "summary": "Document withdrawn.",
                    },
                ],
            },
            "notes": [
                {
                    "category": "description",
                    "title": title,
                    "text": "The document was withdrawn by the vendor.",
                },
                {
                    "category": "legal_disclaimer",
                    "title": "Terms of Use",
                    "text": "Synthetic fixture.",
                },
            ],
        }
    }


def test_csaf_withdrawn_profile_is_parsed_as_withdrawn_document():
    raw = json.dumps(withdrawn_doc()).encode("utf-8")

    doc = parse_raw(raw)

    assert doc.withdrawn is True
    assert doc.withdrawal_reason == "The document was withdrawn by the vendor."
    assert doc.claims == []
    assert doc.warnings == []
    assert doc.cve == CVE
    assert doc.document_id == CVE
    assert doc.document_version == "2"
    assert doc.issued_at == datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    assert doc.updated_at == datetime(2026, 2, 3, 4, 5, 6, tzinfo=timezone.utc)
    assert doc.content_sha256 == hashlib.sha256(raw).hexdigest()


def test_csaf_withdrawn_accepts_non_english_translated_title():
    doc = parse_doc(withdrawn_doc(lang="de"))

    assert doc.withdrawn is True
    assert doc.withdrawal_reason == "The document was withdrawn by the vendor."


@pytest.mark.parametrize(
    "mutate, fragment",
    [
        (lambda d: d.update(product_tree={}), "product_tree"),
        (lambda d: d.update(vulnerabilities=[]), "vulnerabilities"),
        (lambda d: d["document"].pop("tracking"), "tracking"),
        (lambda d: d["document"]["tracking"].pop("id"), "tracking.id"),
        (
            lambda d: d["document"]["tracking"].update(revision_history=[]),
            "revision_history",
        ),
        (
            lambda d: d["document"]["tracking"]["revision_history"].pop(),
            "revision_history",
        ),
        (lambda d: d["document"].pop("notes"), "document.notes"),
        (lambda d: d["document"].update(notes=[]), "nota 'description'"),
        (
            lambda d: d["document"]["notes"][0].update(category="summary"),
            "nota 'description'",
        ),
        (
            lambda d: d["document"]["notes"][0].update(title="Retirado"),
            "Reasoning for Withdrawal",
        ),
        (
            lambda d: d["document"]["notes"][0].update(text=""),
            "'text'",
        ),
        (
            lambda d: d["document"]["notes"].append(
                {
                    "category": "description",
                    "title": "Reasoning for Withdrawal",
                    "text": "Duplicate.",
                }
            ),
            "exactamente una nota",
        ),
    ],
)
def test_invalid_csaf_withdrawn_profile_raises_provider_parse_error(mutate, fragment):
    data = withdrawn_doc()
    mutate(data)

    with pytest.raises(ProviderParseError, match=fragment):
        parse_doc(data)


def test_csaf_superseded_category_is_not_treated_as_withdrawn():
    data = withdrawn_doc()
    data["document"]["category"] = "csaf_superseded"

    with pytest.raises(ProviderParseError, match="csaf_withdrawn"):
        parse_doc(data)
