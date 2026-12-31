"""Los cinco casos de aceptación aprobados para VEXAlibi v0.1."""

from __future__ import annotations

import json

from conftest import NOW
from vexalibi import __version__
from vexalibi.models.audit import EvidenceKind, FetchStatus
from vexalibi.models.vex import Justification, ProviderId, VexStatus, Verdict
from vexalibi.reports.json_report import to_json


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
    assert payload["schema_version"] == "vexalibi.report.v0.1"
    assert payload["tool_version"] == __version__
    assert report.generated_at == NOW
    assert payload["summary"] == {
        "findings": 1,
        "unique_cves": 1,
        "claims_evaluated": 1,
        "review_items": 1,
        "sin_razon": 1,
        "disputada": 0,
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


def test_case_4_declaracion_respaldada_no_se_emite(run_case):
    """Caso 4: ambos proveedores tienen razón utilizable; 0 ítems."""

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
    assert report.items == []
    assert report.warnings == []

    statuses = _status_map(report)
    assert statuses[(ProviderId.REDHAT, "CVE-2099-0004")].status is FetchStatus.OK
    assert statuses[(ProviderId.REDHAT, "CVE-2099-0004")].claims == 1
    assert statuses[(ProviderId.UBUNTU, "CVE-2099-0004")].status is FetchStatus.OK
    assert statuses[(ProviderId.UBUNTU, "CVE-2099-0004")].claims == 2
    assert all(
        item.verdict not in (Verdict.RESPALDADA, Verdict.RETIRADA)
        for item in report.items
    )


def test_case_5_sin_alias_httpd_apache2_no_es_disputada(run_case):
    """Caso 5: httpd (RHEL) y apache2 (Ubuntu) no son comparables en v0.1."""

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
