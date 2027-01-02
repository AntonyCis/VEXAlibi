"""Los diez casos de aceptación aprobados para VEXAlibi v0.3."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import httpx
from conftest import NOW
from vexalibi import __version__
from vexalibi.cache import SQLiteCache
from vexalibi.models.audit import EvidenceKind, FetchStatus
from vexalibi.models.vex import Justification, ProviderId, VexStatus, Verdict
from vexalibi.providers.redhat import RedHatCSAFProvider
from vexalibi.providers.ubuntu import UbuntuOpenVEXProvider
from vexalibi.reports.json_report import to_json
from vexalibi.service import audit_file

FIXTURES = Path(__file__).parent / "fixtures"


def _client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def _status_map(report):
    return {
        (status.provider, status.cve): status for status in report.provider_status
    }


def test_case_1_sin_razon_en_ubuntu(run_case):
    """Caso 1: Ubuntu OpenVEX not_affected sin justificación, impacto ni notas."""

    report = run_case("case1", [(ProviderId.UBUNTU, "CVE-2099-0001")])

    assert report.summary.findings == 1
    assert report.summary.unique_cves == 1
    assert report.summary.claims_evaluated == 1
    assert report.summary.review_items == 1
    assert report.summary.sin_razon == 1
    assert report.summary.disputada == 0
    assert report.summary.respaldada == 0
    assert report.summary.retirada == 0
    assert report.warnings == []

    assert len(report.items) == 1
    item = report.items[0]
    assert item.cve == "CVE-2099-0001"
    assert item.verdict is Verdict.SIN_RAZON
    assert item.provider is ProviderId.UBUNTU
    assert item.rule_id == "sin_razon"
    assert item.component.name == "openssh-server"
    assert item.component.installed_version == "1:8.9p1-3ubuntu0.10"
    assert item.component.purl == (
        "pkg:deb/ubuntu/openssh-server@1:8.9p1-3ubuntu0.10?arch=amd64&distro=jammy"
    )

    declaration = item.declaration
    assert declaration.claim_id.startswith("ubuntu:")
    assert declaration.status is VexStatus.NOT_AFFECTED
    assert declaration.justifications == []
    assert declaration.impact_statements == []
    assert declaration.status_notes is None
    assert declaration.document_url == (
        "https://raw.githubusercontent.com/canonical/ubuntu-security-notices/"
        "main/vex/cve/2099/CVE-2099-0001.json"
    )
    assert declaration.product_id == (
        "pkg:deb/ubuntu/openssh-server@1:8.9p1-3ubuntu0.10?arch=amd64&distro=jammy"
    )
    assert item.counter_claims == []

    absent = [e for e in item.evidence if e.kind is EvidenceKind.FIELD_ABSENT]
    assert {e.field_path for e in absent} == {
        "/statements/0/justification",
        "/statements/0/impact_statement",
    }
    assert all(e.value is None for e in absent)
    assert "justificación" in item.message
    assert "Ubuntu" in item.message

    statuses = _status_map(report)
    ubuntu_status = statuses[(ProviderId.UBUNTU, "CVE-2099-0001")]
    redhat_status = statuses[(ProviderId.REDHAT, "CVE-2099-0001")]
    assert ubuntu_status.status is FetchStatus.OK
    assert ubuntu_status.claims == 2
    assert redhat_status.status is FetchStatus.NOT_FOUND
    assert redhat_status.claims == 0
    assert redhat_status.document_url == (
        "https://security.access.redhat.com/data/csaf/v2/vex/"
        "2099/cve-2099-0001.json"
    )

    payload = json.loads(to_json(report))
    assert payload["schema_version"] == "vexalibi.report.v0.3"
    assert payload["tool_version"] == __version__
    assert report.generated_at == NOW
    assert payload["summary"] == {
        "findings": 1,
        "unique_cves": 1,
        "claims_evaluated": 1,
        "review_items": 1,
        "sin_razon": 1,
        "disputada": 0,
        "respaldada": 0,
        "retirada": 0,
    }
    assert payload["items"][0]["verdict"] == "sin_razon"
    assert payload["items"][0]["declaration"]["claim_id"] == item.declaration.claim_id
    assert payload["provider_status"][0]["provider"] == "redhat"
    assert payload["provider_status"][0]["status"] == "not_found"


def test_case_2_disputada_ubuntu_frente_a_redhat(run_case):
    """Caso 2: Ubuntu declarada not_affected; Red Hat la da por fixed en RHEL 9."""

    report = run_case(
        "case2",
        [
            (ProviderId.REDHAT, "CVE-2099-0002"),
            (ProviderId.UBUNTU, "CVE-2099-0002"),
        ],
    )

    assert report.summary.findings == 2
    assert report.summary.unique_cves == 1
    assert report.summary.claims_evaluated == 1
    assert report.summary.review_items == 1
    assert report.summary.sin_razon == 0
    assert report.summary.disputada == 1
    assert report.summary.respaldada == 0
    assert report.summary.retirada == 0
    assert report.warnings == []

    assert len(report.items) == 1
    item = report.items[0]
    assert item.cve == "CVE-2099-0002"
    assert item.verdict is Verdict.DISPUTADA
    assert item.rule_id == "disputada"
    assert item.provider is ProviderId.UBUNTU
    assert item.component.name == "openssh-server"
    assert item.declaration.claim_id.startswith("ubuntu:")
    assert item.declaration.status is VexStatus.NOT_AFFECTED
    assert item.declaration.justifications == [
        Justification.VULNERABLE_CODE_NOT_PRESENT
    ]
    assert item.declaration.impact_statements == [
        "The vulnerable code is not present in Ubuntu's OpenSSH packages; "
        "this CVE affects a different SSH implementation."
    ]

    assert len(item.counter_claims) == 1
    counter = item.counter_claims[0]
    assert counter.provider is ProviderId.REDHAT
    assert counter.status is VexStatus.FIXED
    assert counter.product_id == "RHEL-9:openssh"
    assert counter.product_name == (
        "openssh as a component of Red Hat Enterprise Linux 9"
    )
    assert counter.package_purls == [
        "pkg:rpm/redhat/openssh@8.7p1-38.el9?arch=x86_64"
    ]
    assert counter.document_url == (
        "https://security.access.redhat.com/data/csaf/v2/vex/"
        "2099/cve-2099-0002.json"
    )

    kinds = {evidence.kind for evidence in item.evidence}
    assert EvidenceKind.COMPARISON in kinds
    comparison = next(
        e for e in item.evidence if e.kind is EvidenceKind.COMPARISON
    )
    assert comparison.provider is ProviderId.REDHAT
    assert comparison.value == "vulnerable"
    assert "openssh" in (comparison.message or "")
    assert counter.claim_id in comparison.other_claim_ids
    present = [e for e in item.evidence if e.kind is EvidenceKind.FIELD_PRESENT]
    assert len(present) == 1
    assert present[0].claim_id == counter.claim_id
    assert present[0].value == "fixed"
    assert present[0].field_path == "/vulnerabilities/0"

    assert "Ubuntu" in item.message and "Red Hat" in item.message
    assert "divergencia" in item.message
    assert "no implica necesariamente un error" in item.message

    statuses = _status_map(report)
    assert statuses[(ProviderId.UBUNTU, "CVE-2099-0002")].status is FetchStatus.OK
    assert statuses[(ProviderId.UBUNTU, "CVE-2099-0002")].claims == 2
    assert statuses[(ProviderId.REDHAT, "CVE-2099-0002")].status is FetchStatus.OK
    assert statuses[(ProviderId.REDHAT, "CVE-2099-0002")].claims == 1


def test_case_3_sin_declaracion_no_emite_veredicto(run_case):
    """Caso 3: no hay declaración que cubra curl; 0 ítems y sin veredicto."""

    report = run_case("case3", [(ProviderId.UBUNTU, "CVE-2099-0003")])

    assert report.summary.findings == 1
    assert report.summary.unique_cves == 1
    assert report.summary.claims_evaluated == 0
    assert report.summary.review_items == 0
    assert report.summary.sin_razon == 0
    assert report.summary.disputada == 0
    assert report.summary.respaldada == 0
    assert report.summary.retirada == 0
    assert report.items == []

    statuses = _status_map(report)
    assert statuses[(ProviderId.UBUNTU, "CVE-2099-0003")].status is FetchStatus.OK
    assert statuses[(ProviderId.UBUNTU, "CVE-2099-0003")].claims == 2
    assert statuses[(ProviderId.REDHAT, "CVE-2099-0003")].status is FetchStatus.NOT_FOUND

    coverage = [w for w in report.warnings if "Cobertura" in w]
    assert len(coverage) == 1
    assert "CVE-2099-0003" in coverage[0]
    assert "curl" in coverage[0]

    payload = json.loads(to_json(report))
    assert payload["items"] == []
    assert payload["summary"]["review_items"] == 0


def test_case_4_declaraciones_respaldadas_por_ambos_proveedores(run_case):
    """Caso 4: ambos proveedores tienen razón y se corroboran mutuamente."""

    report = run_case(
        "case4",
        [
            (ProviderId.REDHAT, "CVE-2099-0004"),
            (ProviderId.UBUNTU, "CVE-2099-0004"),
        ],
    )

    assert report.summary.findings == 2
    assert report.summary.unique_cves == 1
    assert report.summary.claims_evaluated == 2
    assert report.summary.review_items == 0
    assert report.summary.sin_razon == 0
    assert report.summary.disputada == 0
    assert report.summary.respaldada == 2
    assert report.summary.retirada == 0
    assert len(report.items) == 2
    assert report.warnings == []
    assert all(item.verdict is Verdict.RESPALDADA for item in report.items)
    assert all(item.rule_id == "respaldada" for item in report.items)
    assert {item.provider for item in report.items} == {
        ProviderId.REDHAT,
        ProviderId.UBUNTU,
    }
    for item in report.items:
        assert item.declaration.status is VexStatus.NOT_AFFECTED
        assert item.supporting_claims
        assert all(
            claim.status is VexStatus.NOT_AFFECTED
            and claim.provider is not item.provider
            for claim in item.supporting_claims
        )
        assert item.counter_claims == []
        kinds = {evidence.kind for evidence in item.evidence}
        assert EvidenceKind.FIELD_PRESENT in kinds
        assert EvidenceKind.COMPARISON in kinds
        comparison = next(
            e for e in item.evidence if e.kind is EvidenceKind.COMPARISON
        )
        assert comparison.value == "no_afectado"
        assert "también clasifica" in (comparison.message or "")
        assert "respaldada" in item.message

    statuses = _status_map(report)
    assert statuses[(ProviderId.REDHAT, "CVE-2099-0004")].status is FetchStatus.OK
    assert statuses[(ProviderId.REDHAT, "CVE-2099-0004")].claims == 1
    assert statuses[(ProviderId.UBUNTU, "CVE-2099-0004")].status is FetchStatus.OK
    assert statuses[(ProviderId.UBUNTU, "CVE-2099-0004")].claims == 2


def test_case_5_sin_alias_httpd_apache2_no_es_comparable(run_case):
    """Caso 5: httpd (RHEL) y apache2 (Ubuntu) no comparten clave fuente."""

    report = run_case(
        "case5",
        [
            (ProviderId.REDHAT, "CVE-2099-0005"),
            (ProviderId.UBUNTU, "CVE-2099-0005"),
        ],
    )

    assert report.summary.findings == 1
    assert report.summary.unique_cves == 1
    assert report.summary.claims_evaluated == 1
    assert report.summary.review_items == 0
    assert report.summary.sin_razon == 0
    assert report.summary.disputada == 0
    assert report.summary.respaldada == 0
    assert report.summary.retirada == 0
    assert report.items == []

    statuses = _status_map(report)
    assert statuses[(ProviderId.REDHAT, "CVE-2099-0005")].status is FetchStatus.OK
    assert statuses[(ProviderId.REDHAT, "CVE-2099-0005")].claims == 1
    assert statuses[(ProviderId.UBUNTU, "CVE-2099-0005")].status is FetchStatus.OK
    assert statuses[(ProviderId.UBUNTU, "CVE-2099-0005")].claims == 2

    assert len(report.warnings) == 1
    warning = report.warnings[0]
    assert "Comparación no concluyente" in warning
    assert "CVE-2099-0005" in warning
    assert "httpd" in warning
    assert "apache2" in warning
    assert "sin clave de paquete fuente común" in warning
    assert not any("Cobertura" in w for w in report.warnings)

    payload = json.loads(to_json(report))
    assert payload["items"] == []
    assert payload["warnings"] == report.warnings


def test_case_6_retirada_por_statement_posterior_openvex(run_case):
    """Caso 6: un statement posterior del mismo OpenVEX sustituye not_affected por fixed."""

    report = run_case("case6", [(ProviderId.UBUNTU, "CVE-2099-0006")])

    assert report.summary.findings == 1
    assert report.summary.unique_cves == 1
    assert report.summary.claims_evaluated == 1
    assert report.summary.review_items == 1
    assert report.summary.sin_razon == 0
    assert report.summary.disputada == 0
    assert report.summary.respaldada == 0
    assert report.summary.retirada == 1
    assert report.warnings == []

    assert len(report.items) == 1
    item = report.items[0]
    assert item.verdict is Verdict.RETIRADA
    assert item.rule_id == "retirada"
    assert item.provider is ProviderId.UBUNTU
    assert item.declaration.status is VexStatus.NOT_AFFECTED
    assert item.declaration.document_version == "1"
    assert item.declaration.claim_id.startswith("ubuntu:")
    assert item.supporting_claims == []
    assert item.counter_claims == []

    retirement = [
        evidence for evidence in item.evidence if evidence.kind is EvidenceKind.RETIREMENT
    ]
    assert len(retirement) == 1
    event = retirement[0]
    assert event.value == "fixed"
    assert event.claim_id is not None
    assert event.claim_id != item.declaration.claim_id
    assert event.other_claim_ids == [item.declaration.claim_id]
    assert event.field_path == "/statements/1"
    assert "posterior" in (event.message or "")
    assert "fixed" in (event.message or "")
    assert "retirada" in item.message
    assert "fixed" in item.message

    statuses = _status_map(report)
    assert statuses[(ProviderId.UBUNTU, "CVE-2099-0006")].status is FetchStatus.OK
    assert statuses[(ProviderId.UBUNTU, "CVE-2099-0006")].claims == 2
    assert statuses[(ProviderId.REDHAT, "CVE-2099-0006")].status is FetchStatus.NOT_FOUND


def test_case_7_retirada_por_revision_del_documento(cached_report):
    """Caso 7: el documento actualizado cambia not_affected por fixed."""

    report_path, cache_path = cached_report(
        "case7", [(ProviderId.UBUNTU, "CVE-2099-0007")]
    )
    new_raw = (FIXTURES / "ubuntu" / "CVE-2099-0007-v2.json").read_bytes()
    ubuntu_url = UbuntuOpenVEXProvider().document_url("CVE-2099-0007")
    redhat_url = RedHatCSAFProvider().document_url("CVE-2099-0007")
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        seen.append(url)
        if url == ubuntu_url:
            return httpx.Response(200, content=new_raw, headers={"etag": '"v2"'})
        assert url == redhat_url
        return httpx.Response(404)

    with _client(handler) as client:
        report = audit_file(
            report_path,
            cache_path=cache_path,
            http_client=client,
            now=NOW,
        )

    assert seen == [redhat_url, ubuntu_url]
    assert report.summary.findings == 1
    assert report.summary.unique_cves == 1
    assert report.summary.claims_evaluated == 1
    assert report.summary.review_items == 1
    assert report.summary.sin_razon == 0
    assert report.summary.disputada == 0
    assert report.summary.respaldada == 0
    assert report.summary.retirada == 1
    assert report.warnings == []

    assert len(report.items) == 1
    item = report.items[0]
    assert item.verdict is Verdict.RETIRADA
    assert item.rule_id == "retirada"
    assert item.provider is ProviderId.UBUNTU
    # La declaración del ítem es la copia antigua, no la nueva.
    assert item.declaration.document_version == "1"
    assert item.declaration.status is VexStatus.NOT_AFFECTED
    assert item.declaration.claim_id.startswith("ubuntu:")

    retirement = [
        evidence for evidence in item.evidence if evidence.kind is EvidenceKind.RETIREMENT
    ]
    assert len(retirement) == 1
    event = retirement[0]
    assert event.value == "fixed"
    assert event.claim_id is not None
    assert event.claim_id != item.declaration.claim_id
    assert event.other_claim_ids == [item.declaration.claim_id]
    assert event.document_url == ubuntu_url
    assert "documento actual" in (event.message or "")
    assert "ya no mantiene not_affected" in item.message
    assert "retirada" in item.message

    statuses = _status_map(report)
    assert statuses[(ProviderId.UBUNTU, "CVE-2099-0007")].status is FetchStatus.OK
    assert statuses[(ProviderId.UBUNTU, "CVE-2099-0007")].claims == 1
    assert statuses[(ProviderId.REDHAT, "CVE-2099-0007")].status is FetchStatus.NOT_FOUND

    with SQLiteCache(cache_path) as cache:
        stored = cache.get(ProviderId.UBUNTU, "CVE-2099-0007")
        assert stored is not None
        assert stored.body == new_raw
        assert stored.content_sha256 == hashlib.sha256(new_raw).hexdigest()
        assert stored.etag == '"v2"'


def test_case_8_retirada_por_http_404_tras_copia_en_cache(cached_report):
    """Caso 8: el documento deja de publicarse (404) tras una copia 200."""

    report_path, cache_path = cached_report(
        "case8", [(ProviderId.UBUNTU, "CVE-2099-0008")]
    )
    ubuntu_url = UbuntuOpenVEXProvider().document_url("CVE-2099-0008")
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(404)

    with _client(handler) as client:
        report = audit_file(
            report_path,
            cache_path=cache_path,
            http_client=client,
            now=NOW,
        )

    assert len(seen) == 2
    assert report.summary.findings == 1
    assert report.summary.unique_cves == 1
    assert report.summary.claims_evaluated == 1
    assert report.summary.review_items == 1
    assert report.summary.sin_razon == 0
    assert report.summary.disputada == 0
    assert report.summary.respaldada == 0
    assert report.summary.retirada == 1
    assert report.warnings == []

    assert len(report.items) == 1
    item = report.items[0]
    assert item.verdict is Verdict.RETIRADA
    assert item.rule_id == "retirada"
    assert item.provider is ProviderId.UBUNTU
    assert item.declaration.status is VexStatus.NOT_AFFECTED
    assert item.declaration.document_version == "1"
    assert item.declaration.document_url == ubuntu_url

    retirement = [
        evidence for evidence in item.evidence if evidence.kind is EvidenceKind.RETIREMENT
    ]
    assert len(retirement) == 1
    event = retirement[0]
    assert event.value == "http_404"
    assert event.claim_id is None
    assert event.other_claim_ids == [item.declaration.claim_id]
    assert event.document_url == ubuntu_url
    assert "HTTP 404" in (event.message or "")
    assert "retirada" in item.message

    statuses = _status_map(report)
    assert statuses[(ProviderId.UBUNTU, "CVE-2099-0008")].status is FetchStatus.NOT_FOUND
    assert statuses[(ProviderId.UBUNTU, "CVE-2099-0008")].claims == 0
    assert statuses[(ProviderId.REDHAT, "CVE-2099-0008")].status is FetchStatus.NOT_FOUND
    assert not any("Cobertura" in warning for warning in report.warnings)

    # La copia retirada se invalida: no se vuelve a servir en ejecuciones posteriores.
    with SQLiteCache(cache_path) as cache:
        assert cache.get(ProviderId.UBUNTU, "CVE-2099-0008") is None


def test_case_9_retirada_redhat_por_deletions_csv(cached_report):
    """Caso 9: Red Hat responde 404 y deletions.csv confirma la eliminación."""

    report_path, cache_path = cached_report(
        "case9", [(ProviderId.REDHAT, "CVE-2099-0009")]
    )
    provider = RedHatCSAFProvider()
    redhat_url = provider.document_url("CVE-2099-0009")
    ubuntu_url = UbuntuOpenVEXProvider().document_url("CVE-2099-0009")
    deletions_url = provider.deletions_url()
    feed = (FIXTURES / "redhat" / "deletions.csv").read_bytes()
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        seen.append(url)
        if url == redhat_url:
            return httpx.Response(404)
        if url == deletions_url:
            return httpx.Response(200, content=feed)
        assert url == ubuntu_url
        return httpx.Response(404)

    with _client(handler) as client:
        report = audit_file(
            report_path,
            cache_path=cache_path,
            http_client=client,
            now=NOW,
        )

    assert seen == [redhat_url, deletions_url, ubuntu_url]
    assert report.summary.findings == 1
    assert report.summary.unique_cves == 1
    assert report.summary.claims_evaluated == 1
    assert report.summary.review_items == 1
    assert report.summary.sin_razon == 0
    assert report.summary.disputada == 0
    assert report.summary.respaldada == 0
    assert report.summary.retirada == 1
    assert report.warnings == []

    assert len(report.items) == 1
    item = report.items[0]
    assert item.verdict is Verdict.RETIRADA
    assert item.rule_id == "retirada"
    assert item.provider is ProviderId.REDHAT
    assert item.declaration.status is VexStatus.NOT_AFFECTED
    assert item.declaration.document_version == "1"
    assert item.declaration.document_url == redhat_url

    retirement = [
        evidence for evidence in item.evidence if evidence.kind is EvidenceKind.RETIREMENT
    ]
    assert len(retirement) == 1
    event = retirement[0]
    assert event.value == "deleted"
    assert event.claim_id is None
    assert event.other_claim_ids == [item.declaration.claim_id]
    assert event.document_url == redhat_url
    assert event.field_path is None
    assert "deletions.csv" in (event.message or "")
    assert "2026-12-30T17:12:06+00:00" in (event.message or "")
    assert "eliminó" in item.message
    assert "deletions.csv" in item.message

    statuses = _status_map(report)
    assert statuses[(ProviderId.REDHAT, "CVE-2099-0009")].status is FetchStatus.NOT_FOUND
    assert statuses[(ProviderId.REDHAT, "CVE-2099-0009")].claims == 0
    assert statuses[(ProviderId.UBUNTU, "CVE-2099-0009")].status is FetchStatus.NOT_FOUND
    assert not any("Cobertura" in warning for warning in report.warnings)

    with SQLiteCache(cache_path) as cache:
        assert cache.get(ProviderId.REDHAT, "CVE-2099-0009") is None


def test_case_10_retirada_redhat_por_csaf_withdrawn(cached_report):
    """Caso 10: Red Hat sirve un documento CSAF 2.1 csaf_withdrawn."""

    report_path, cache_path = cached_report(
        "case10", [(ProviderId.REDHAT, "CVE-2099-0010")]
    )
    provider = RedHatCSAFProvider()
    redhat_url = provider.document_url("CVE-2099-0010")
    ubuntu_url = UbuntuOpenVEXProvider().document_url("CVE-2099-0010")
    withdrawn_raw = (
        FIXTURES / "redhat" / "CVE-2099-0010-withdrawn.json"
    ).read_bytes()
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        seen.append(url)
        if url == redhat_url:
            return httpx.Response(
                200,
                content=withdrawn_raw,
                headers={"content-type": "application/json"},
            )
        assert url == ubuntu_url
        return httpx.Response(404)

    with _client(handler) as client:
        report = audit_file(
            report_path,
            cache_path=cache_path,
            http_client=client,
            now=NOW,
        )

    assert seen == [redhat_url, ubuntu_url]
    assert report.summary.findings == 1
    assert report.summary.unique_cves == 1
    assert report.summary.claims_evaluated == 1
    assert report.summary.review_items == 1
    assert report.summary.sin_razon == 0
    assert report.summary.disputada == 0
    assert report.summary.respaldada == 0
    assert report.summary.retirada == 1
    assert report.warnings == []

    assert len(report.items) == 1
    item = report.items[0]
    assert item.verdict is Verdict.RETIRADA
    assert item.rule_id == "retirada"
    assert item.provider is ProviderId.REDHAT
    assert item.declaration.status is VexStatus.NOT_AFFECTED
    assert item.declaration.document_version == "1"
    assert item.declaration.document_url == redhat_url

    retirement = [
        evidence for evidence in item.evidence if evidence.kind is EvidenceKind.RETIREMENT
    ]
    assert len(retirement) == 1
    event = retirement[0]
    assert event.value == "withdrawn"
    assert event.claim_id is None
    assert event.other_claim_ids == [item.declaration.claim_id]
    assert event.document_url == redhat_url
    assert event.field_path == "/document/category"
    assert "csaf_withdrawn" in (event.message or "")
    assert "Reasoning for Withdrawal" not in (event.message or "")
    assert "withdrawn because Red Hat" in (event.message or "")
    assert "retiró" in item.message
    assert "csaf_withdrawn" in item.message

    statuses = _status_map(report)
    assert statuses[(ProviderId.REDHAT, "CVE-2099-0010")].status is FetchStatus.WITHDRAWN
    assert statuses[(ProviderId.REDHAT, "CVE-2099-0010")].claims == 0
    assert statuses[(ProviderId.UBUNTU, "CVE-2099-0010")].status is FetchStatus.NOT_FOUND
    assert not any("Cobertura" in warning for warning in report.warnings)

    payload = json.loads(to_json(report))
    assert payload["schema_version"] == "vexalibi.report.v0.3"
    status_by_provider = {
        entry["provider"]: entry["status"] for entry in payload["provider_status"]
    }
    assert status_by_provider["redhat"] == "withdrawn"

    with SQLiteCache(cache_path) as cache:
        assert cache.get(ProviderId.REDHAT, "CVE-2099-0010") is None
