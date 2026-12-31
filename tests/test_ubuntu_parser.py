"""Pruebas del proveedor Ubuntu OpenVEX v0.2.0."""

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
from vexalibi.providers.ubuntu import UbuntuOpenVEXProvider

RETRIEVED = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)
CVE = "CVE-2099-2000"
SOURCE_PURL = "pkg:deb/ubuntu/openssh@1:8.9p1-3ubuntu0.10?arch=source&distro=jammy"
SERVER_PURL = (
    "pkg:deb/ubuntu/openssh-server@1:8.9p1-3ubuntu0.10?arch=amd64&distro=jammy"
)
ARM_SERVER_PURL = (
    "pkg:deb/ubuntu/openssh-server@1:8.9p1-3ubuntu0.10?arch=arm64&distro=jammy"
)


def statement(
    *,
    cve: str = CVE,
    products: list | None = None,
    status: str = "not_affected",
    **extra,
) -> dict:
    entry: dict = {
        "vulnerability": {
            "name": cve,
            "@id": f"https://nvd.nist.gov/vuln/detail/{cve}",
        },
        "products": products if products is not None else [{"@id": SERVER_PURL}],
        "status": status,
    }
    entry.update(extra)
    return entry


def openvex_doc(
    statements: list,
    *,
    context: object = "https://openvex.dev/ns/v0.2.0",
    doc_id: str = "https://ubuntu.com/security/notices/USN-90000-1",
    timestamp: str = "2026-12-20T00:00:00Z",
    version: object = 1,
    last_updated: str | None = None,
) -> dict:
    doc: dict = {
        "@context": context,
        "@id": doc_id,
        "author": "Canonical Ltd.",
        "timestamp": timestamp,
        "version": version,
        "statements": statements,
    }
    if last_updated is not None:
        doc["last_updated"] = last_updated
    return doc


def parse_raw(raw: bytes, cve: str = CVE, sha: str | None = None):
    provider = UbuntuOpenVEXProvider()
    return provider.parse_document(
        cve=cve,
        url=provider.document_url(cve),
        raw=raw,
        retrieved_at=RETRIEVED,
        content_sha256=sha or hashlib.sha256(raw).hexdigest(),
    )


def parse_doc(data: dict, cve: str = CVE):
    return parse_raw(json.dumps(data).encode("utf-8"), cve=cve)


def test_document_url_is_official():
    provider = UbuntuOpenVEXProvider()

    assert provider.document_url("CVE-2026-12345") == (
        "https://raw.githubusercontent.com/canonical/ubuntu-security-notices/"
        "main/vex/cve/2026/CVE-2026-12345.json"
    )
    assert provider.document_url(" cve-2099-0002 ") == (
        "https://raw.githubusercontent.com/canonical/ubuntu-security-notices/"
        "main/vex/cve/2099/CVE-2099-0002.json"
    )


@pytest.mark.parametrize("cve", ["", "GHSA-xxxx", "CVE-2026-123", "CVE-26-1234"])
def test_document_url_rejects_invalid_cve(cve):
    with pytest.raises(ValueError):
        UbuntuOpenVEXProvider().document_url(cve)


@pytest.mark.parametrize(
    "raw, fragment",
    [
        (b"{no es json", "JSON OpenVEX inválido"),
        (b"[]", "objeto JSON"),
        (b"{}", "@context OpenVEX"),
        (
            b'{"@context": "https://example.test/other", "statements": []}',
            "@context OpenVEX",
        ),
        (
            b'{"@context": {"@vocab": "https://openvex.dev/ns/v0.2.0"}, "statements": []}',
            "@context OpenVEX",
        ),
        (b'{"@context": "https://openvex.dev/ns/v0.2.0"}', "statements"),
        (
            b'{"@context": "https://openvex.dev/ns/v0.2.0", "statements": {}}',
            "statements",
        ),
        (
            b'{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [null]}',
            None,
        ),
    ],
)
def test_invalid_documents(raw, fragment):
    if fragment is None:
        # Una lista con un statement no-objeto es tolerable: se avisa y se omite.
        doc = parse_raw(raw)
        assert doc.claims == []
        assert any("no es un objeto" in w for w in doc.warnings)
        return
    with pytest.raises(ProviderParseError, match=fragment):
        parse_raw(raw)


def test_full_document_metadata_products_and_statement_fields():
    doc_data = openvex_doc(
        [
            statement(
                products=[
                    {"@id": SOURCE_PURL},
                    {
                        "@id": "https://example.test/product/openssh-server",
                        "identifiers": {
                            "purl": SERVER_PURL,
                            "cpe23": "cpe:2.3:a:openbsd:openssh:8.9:*:*:*:*:*:*:*",
                        },
                    },
                ],
                justification="vulnerable_code_not_present",
                impact_statement="  The vulnerable code is not present.  ",
                status_notes="  Reviewed by the Ubuntu Security Team.  ",
                timestamp="2026-12-21T00:00:00Z",
            ),
            statement(
                cve="cve-2099-2000",
                products=[{"@id": ARM_SERVER_PURL}],
                status="affected",
            ),
        ],
        context=["https://openvex.dev/ns/v0.2.0"],
        doc_id="https://ubuntu.com/security/notices/USN-90000-1",
        timestamp="2026-12-20T00:00:00Z",
        version=3,
        last_updated="2026-12-25T00:00:00+00:00",
    )
    raw = json.dumps(doc_data).encode("utf-8")
    sha = hashlib.sha256(raw).hexdigest()

    doc = parse_raw(raw)

    assert doc.provider is ProviderId.UBUNTU
    assert doc.format is VexFormat.OPENVEX
    assert doc.cve == CVE
    assert doc.document_id == "https://ubuntu.com/security/notices/USN-90000-1"
    assert doc.document_version == "3"
    assert doc.issued_at == datetime(2026, 12, 20, tzinfo=timezone.utc)
    assert doc.updated_at == datetime(2026, 12, 25, tzinfo=timezone.utc)
    assert doc.retrieved_at == RETRIEVED
    assert doc.content_sha256 == sha
    assert doc.document_url == UbuntuOpenVEXProvider().document_url(CVE)
    assert doc.warnings == []
    assert len(doc.claims) == 3

    source_claim, server_claim, arm_claim = doc.claims

    for claim in (source_claim, server_claim):
        assert claim.status is VexStatus.NOT_AFFECTED
        assert claim.justifications == [Justification.VULNERABLE_CODE_NOT_PRESENT]
        assert claim.impact_statements == ["The vulnerable code is not present."]
        assert claim.status_notes == "Reviewed by the Ubuntu Security Team."
        assert claim.timestamp == datetime(2026, 12, 21, tzinfo=timezone.utc)
        assert claim.source_ref.raw_pointer == "/statements/0"
        assert claim.source_ref.document_id == doc.document_id
        assert claim.source_ref.document_version == "3"
        assert claim.source_ref.document_url == doc.document_url

    assert source_claim.product.product_id == SOURCE_PURL
    assert source_claim.product.name is None
    assert source_claim.product.package_purls == [SOURCE_PURL]
    assert source_claim.product.platform_purls == []
    assert source_claim.product.cpes == []
    assert source_claim.product.source_names == ["openssh"]

    assert server_claim.product.product_id == "https://example.test/product/openssh-server"
    assert server_claim.product.package_purls == [SERVER_PURL]
    assert server_claim.product.cpes == [
        "cpe:2.3:a:openbsd:openssh:8.9:*:*:*:*:*:*:*"
    ]
    assert server_claim.product.source_names == ["openssh"]

    assert arm_claim.status is VexStatus.AFFECTED
    assert arm_claim.justifications == []
    assert arm_claim.impact_statements == []
    assert arm_claim.status_notes is None
    # Sin un PURL arch=source en su statement, no se infiere nombre fuente.
    assert arm_claim.product.source_names == []
    assert arm_claim.timestamp == doc.issued_at
    assert arm_claim.source_ref.raw_pointer == "/statements/1"
    assert arm_claim.claim_id not in {
        source_claim.claim_id,
        server_claim.claim_id,
    }


def test_claim_ids_are_deterministic_and_depend_on_document_hash():
    data = openvex_doc([statement()])
    raw = json.dumps(data).encode("utf-8")

    first = parse_raw(raw)
    second = parse_raw(raw)
    other_hash = parse_raw(raw, sha="a" * 64)
    another_hash = parse_raw(raw, sha="b" * 64)

    assert first.claims[0].claim_id == second.claims[0].claim_id
    assert first.claims[0].claim_id != other_hash.claims[0].claim_id
    assert other_hash.claims[0].claim_id != another_hash.claims[0].claim_id
    assert first.claims[0].claim_id.startswith("ubuntu:")
    assert len(first.claims[0].claim_id) == len("ubuntu:") + 16


def test_product_deduplicates_id_and_identifiers_purl():
    data = openvex_doc(
        [
            statement(
                products=[
                    {
                        "@id": SERVER_PURL,
                        "identifiers": {"purl": SERVER_PURL},
                    }
                ]
            )
        ]
    )

    doc = parse_doc(data)

    assert len(doc.claims) == 1
    assert doc.claims[0].product.product_id == SERVER_PURL
    assert doc.claims[0].product.package_purls == [SERVER_PURL]


def test_source_name_inference_unique_source_in_statement():
    data = openvex_doc(
        [
            statement(
                products=[{"@id": SOURCE_PURL}, {"@id": SERVER_PURL}],
                justification="vulnerable_code_not_present",
            )
        ]
    )

    doc = parse_doc(data)
    claims = {c.product.product_id: c for c in doc.claims}

    assert claims[SOURCE_PURL].product.source_names == ["openssh"]
    assert claims[SERVER_PURL].product.source_names == ["openssh"]


def test_source_name_inference_ambiguous_sources_leave_binaries_unmapped():
    foo_source = "pkg:deb/ubuntu/foo@1.0-1?arch=source&distro=jammy"
    bar_source = "pkg:deb/ubuntu/bar@1.0-1?arch=source&distro=jammy"
    foo_binary = "pkg:deb/ubuntu/foo-server@1.0-1?arch=amd64&distro=jammy"
    bar_binary = "pkg:deb/ubuntu/bar-server@1.0-1?arch=amd64&distro=jammy"
    data = openvex_doc(
        [
            statement(
                products=[
                    {"@id": foo_source},
                    {"@id": bar_source},
                    {"@id": foo_binary},
                    {"@id": bar_binary},
                ],
                justification="vulnerable_code_not_present",
            )
        ]
    )

    doc = parse_doc(data)
    claims = {c.product.product_id: c for c in doc.claims}

    # Cada PURL arch=source conserva su propio nombre.
    assert claims[foo_source].product.source_names == ["foo"]
    assert claims[bar_source].product.source_names == ["bar"]
    # Con dos fuentes candidatas para la misma release, no se adivina.
    assert claims[foo_binary].product.source_names == []
    assert claims[bar_binary].product.source_names == []


def test_source_name_inference_respects_release_version_and_distro_alias():
    noble_source = "pkg:deb/ubuntu/openssh@2:9.6p1?arch=source&distro=noble"
    jammy_source = "pkg:deb/ubuntu/openssh@1:8.9p1?arch=source&distro=jammy"
    jammy_binary = "pkg:deb/ubuntu/openssh-server@1:8.9p1?arch=amd64&distro=jammy"
    trivy_style_binary = (
        "pkg:deb/ubuntu/openssh-server@1:8.9p1?arch=amd64&distro=ubuntu-22.04"
    )
    version_mismatch = "pkg:deb/ubuntu/openssh-server@1:8.8p1?arch=amd64&distro=jammy"

    data = openvex_doc(
        [
            statement(
                products=[
                    {"@id": noble_source},
                    {"@id": jammy_source},
                    {"@id": jammy_binary},
                    {"@id": trivy_style_binary},
                    {"@id": version_mismatch},
                ],
                justification="vulnerable_code_not_present",
            )
        ]
    )

    doc = parse_doc(data)
    claims = {c.product.product_id: c for c in doc.claims}

    assert claims[jammy_binary].product.source_names == ["openssh"]
    # ``ubuntu-22.04`` se normaliza a ``jammy`` para emparejar la release.
    assert claims[trivy_style_binary].product.source_names == ["openssh"]
    # La versión binaria no coincide con la del PURL fuente.
    assert claims[version_mismatch].product.source_names == []
    # El PURL fuente de noble no contamina a los binarios de jammy.
    assert claims[noble_source].product.source_names == ["openssh"]


def test_malformed_statements_warn_and_do_not_produce_claims():
    data = openvex_doc(
        [
            "no-es-un-objeto",
            {"vulnerability": "no-es-un-objeto", "status": "affected"},
            statement(cve="CVE-2099-9999", status="affected"),
            statement(status="not_a_real_status"),
            statement(
                justification="made_up_justification",
                impact_statement="   ",
                status_notes="   ",
            ),
            statement(products=[], status="not_affected"),
            statement(status="not_affected"),
        ]
    )
    del data["statements"][6]["products"]

    doc = parse_doc(data)

    assert len(doc.claims) == 1
    claim = doc.claims[0]
    assert claim.source_ref.raw_pointer == "/statements/4"
    assert claim.status is VexStatus.NOT_AFFECTED
    assert claim.justifications == []
    assert claim.impact_statements == []
    assert claim.status_notes is None

    joined = "\n".join(doc.warnings)
    assert "Statement OpenVEX 0 no es un objeto" in joined
    assert "Statement OpenVEX 3 con status no reconocido" in joined
    assert "'not_a_real_status'" in joined
    assert "made_up_justification" in joined
    assert "no reconocida" in joined
    assert "Statement OpenVEX 5 sin productos" in joined
    assert "Statement OpenVEX 6 sin productos" in joined
    # El CVE de otro proveedor/documento no genera aviso de CVE ausente.
    assert "no contiene statements" not in joined


def test_document_without_matching_cve_warns():
    data = openvex_doc(
        [statement(cve="CVE-2099-9999", status="affected")],
    )

    doc = parse_doc(data)

    assert doc.claims == []
    assert len(doc.warnings) == 1
    assert "no contiene statements para CVE-2099-2000" in doc.warnings[0]


def test_empty_string_justification_is_ignored_without_warning():
    data = openvex_doc(
        [
            statement(
                justification="",
                impact_statement="",
                status_notes="",
            )
        ]
    )

    doc = parse_doc(data)

    assert doc.claims[0].justifications == []
    assert doc.claims[0].impact_statements == []
    assert doc.claims[0].status_notes is None
    assert doc.warnings == []


def test_unknown_justification_is_reported_but_claim_is_kept_for_sin_razon():
    data = openvex_doc(
        [
            statement(
                justification="vulnerable_code_not_present_typo",
                impact_statement="Moderate",
            )
        ]
    )

    doc = parse_doc(data)

    claim = doc.claims[0]
    assert claim.justifications == []
    assert claim.impact_statements == ["Moderate"]
    assert any("vulnerable_code_not_present_typo" in w for w in doc.warnings)


def test_statement_without_products_is_skipped_even_if_other_statements_validate():
    data = openvex_doc(
        [
            statement(products=[], status="not_affected"),
            statement(status="affected", cve="cve-2099-2000"),
        ]
    )

    doc = parse_doc(data)

    assert len(doc.claims) == 1
    assert doc.claims[0].status is VexStatus.AFFECTED
    assert doc.claims[0].source_ref.raw_pointer == "/statements/1"
    assert any("Statement OpenVEX 0 sin productos" in w for w in doc.warnings)
    assert not any("no contiene statements" in w for w in doc.warnings)


def test_missing_last_updated_falls_back_to_issued_at():
    data = openvex_doc([statement()])

    doc = parse_doc(data)

    assert doc.updated_at == doc.issued_at == datetime(
        2026, 12, 20, tzinfo=timezone.utc
    )
