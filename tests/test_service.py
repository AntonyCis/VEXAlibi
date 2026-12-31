"""Pruebas de integración del orquestador (servicio de auditoría)."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import timedelta

import httpx
from conftest import (
    FETCHED_AT,
    NOW,
    fixture_bytes,
    preload_document,
    report_fixture_data,
    report_fixture_path,
)

from vexalibi import __version__
from vexalibi.cache import SQLiteCache
from vexalibi.models.audit import EvidenceKind, FetchStatus
from vexalibi.models.vex import ProviderId, VexStatus, Verdict
from vexalibi.providers.redhat import RedHatCSAFProvider
from vexalibi.providers.ubuntu import UbuntuOpenVEXProvider
from vexalibi.service import audit_bytes, audit_file

COINCIDENCE_CVE = "CVE-2099-0006"
SERVER_PURL = (
    "pkg:deb/ubuntu/openssh-server@1:8.9p1-3ubuntu0.10?arch=amd64&distro=jammy"
)
SOURCE_PURL = "pkg:deb/ubuntu/openssh@1:8.9p1-3ubuntu0.10?arch=source&distro=jammy"


def _ubuntu_doc_without_reason(cve: str) -> dict:
    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://ubuntu.com/security/notices/USN-{cve}",
        "author": "Canonical Ltd.",
        "timestamp": "2026-12-20T00:00:00Z",
        "version": 1,
        "statements": [
            {
                "vulnerability": {
                    "name": cve,
                    "@id": f"https://nvd.nist.gov/vuln/detail/{cve}",
                },
                "products": [
                    {"@id": SOURCE_PURL},
                    {"@id": SERVER_PURL},
                ],
                "status": "not_affected",
            }
        ],
    }


def _redhat_affected_doc(cve: str) -> dict:
    """Toma el CSAF sintético del caso 2 y lo convierte en known_affected."""

    data = json.loads(fixture_bytes(ProviderId.REDHAT, "CVE-2099-0002"))
    data["document"]["tracking"]["id"] = cve
    vulnerability = data["vulnerabilities"][0]
    vulnerability["cve"] = cve
    vulnerability["product_status"] = {"known_affected": ["RHEL-9:openssh"]}
    return data


def _integration_trivy_report(cve: str) -> dict:
    return {
        "SchemaVersion": 2,
        "CreatedAt": "2026-12-30T10:00:00Z",
        "ArtifactName": "integration-ubuntu",
        "ArtifactType": "container_image",
        "Results": [
            {
                "Target": "integration (ubuntu 22.04)",
                "Class": "os-pkgs",
                "Type": "ubuntu",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": cve,
                        "PkgName": "openssh-server",
                        "InstalledVersion": "1:8.9p1-3ubuntu0.10",
                        "Status": "installed",
                        "Severity": "HIGH",
                        "PkgIdentifier": {"PURL": SERVER_PURL},
                    }
                ],
            }
        ],
    }


def test_same_claim_can_produce_sin_razon_and_disputada(tmp_path):
    ubuntu_raw = json.dumps(_ubuntu_doc_without_reason(COINCIDENCE_CVE)).encode("utf-8")
    redhat_raw = json.dumps(_redhat_affected_doc(COINCIDENCE_CVE)).encode("utf-8")
    report_raw = json.dumps(_integration_trivy_report(COINCIDENCE_CVE)).encode("utf-8")

    ubuntu_url = UbuntuOpenVEXProvider().document_url(COINCIDENCE_CVE)
    redhat_url = RedHatCSAFProvider().document_url(COINCIDENCE_CVE)
    routes = {ubuntu_url: ubuntu_raw, redhat_url: redhat_raw}
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        calls.append(url)
        return httpx.Response(
            200,
            content=routes[url],
            headers={"etag": f'"response-{len(calls)}"'},
        )

    cache_path = tmp_path / "cache.sqlite3"
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        report = audit_bytes(
            report_raw,
            cache_path=cache_path,
            http_client=client,
            now=NOW,
        )

    # Se consultaron ambos proveedores para el CVE, en orden Red Hat, Ubuntu.
    assert calls == [redhat_url, ubuntu_url]
    assert report.summary.findings == 1
    assert report.summary.unique_cves == 1
    assert report.summary.claims_evaluated == 1
    assert report.summary.review_items == 2
    assert report.summary.sin_razon == 1
    assert report.summary.disputada == 1
    assert report.warnings == []

    assert report.generated_at == NOW
    assert report.tool_version == __version__
    assert report.input.path is None
    assert report.input.sha256 == hashlib.sha256(report_raw).hexdigest()
    assert report.input.artifact_name == "integration-ubuntu"

    assert len(report.items) == 2
    sin_razon_item = next(i for i in report.items if i.verdict is Verdict.SIN_RAZON)
    disputada_item = next(i for i in report.items if i.verdict is Verdict.DISPUTADA)

    # Dos ReviewFinding con el mismo claim_id: no se oculta ninguna regla.
    assert sin_razon_item.declaration.claim_id == disputada_item.declaration.claim_id
    assert sin_razon_item.declaration.claim_id.startswith("ubuntu:")
    assert sin_razon_item.id != disputada_item.id
    assert sin_razon_item.id.startswith("rv-")
    assert sin_razon_item.rule_id == "sin_razon"
    assert disputada_item.rule_id == "disputada"
    for item in report.items:
        assert item.cve == COINCIDENCE_CVE
        assert item.provider is ProviderId.UBUNTU
        assert item.component.name == "openssh-server"
        assert item.declaration.status is VexStatus.NOT_AFFECTED
        assert item.declaration.justifications == []
        assert item.declaration.impact_statements == []
        assert item.declaration.document_url == ubuntu_url
        assert item.targets == ["integration (ubuntu 22.04)"]

    # El ítem sin_razon no mezcla la evidencia de la otra regla.
    assert sin_razon_item.counter_claims == []
    assert all(e.kind is EvidenceKind.FIELD_ABSENT for e in sin_razon_item.evidence)

    # El ítem disputada aporta la declaración contraria de Red Hat.
    assert len(disputada_item.counter_claims) == 1
    counter = disputada_item.counter_claims[0]
    assert counter.provider is ProviderId.REDHAT
    assert counter.status is VexStatus.AFFECTED
    assert counter.product_id == "RHEL-9:openssh"
    assert counter.document_url == redhat_url
    assert any(e.kind is EvidenceKind.COMPARISON for e in disputada_item.evidence)
    assert any(
        e.kind is EvidenceKind.FIELD_PRESENT and e.value == "affected"
        for e in disputada_item.evidence
    )

    statuses = {(s.provider, s.cve): s for s in report.provider_status}
    assert statuses[(ProviderId.REDHAT, COINCIDENCE_CVE)].status is FetchStatus.OK
    assert statuses[(ProviderId.REDHAT, COINCIDENCE_CVE)].claims == 1
    assert statuses[(ProviderId.UBUNTU, COINCIDENCE_CVE)].status is FetchStatus.OK
    assert statuses[(ProviderId.UBUNTU, COINCIDENCE_CVE)].claims == 2

    # La caché guarda los documentos crudos con su proveedor y CVE.
    connection = sqlite3.connect(cache_path)
    try:
        rows = connection.execute(
            "SELECT provider, cve, url, http_status, etag, body "
            "FROM provider_documents ORDER BY provider"
        ).fetchall()
    finally:
        connection.close()
    assert len(rows) == 2
    stored = {row[0]: row for row in rows}
    assert stored["redhat"][1:] == (
        COINCIDENCE_CVE,
        redhat_url,
        200,
        '"response-1"',
        redhat_raw,
    )
    assert stored["ubuntu"][1:] == (
        COINCIDENCE_CVE,
        ubuntu_url,
        200,
        '"response-2"',
        ubuntu_raw,
    )

    # Segunda pasada en offline: mismos resultados sin tocar la red.
    def forbidden(request: httpx.Request) -> httpx.Response:
        raise AssertionError("la pasada offline no debe llamar a la red")

    with httpx.Client(transport=httpx.MockTransport(forbidden)) as client:
        offline_report = audit_bytes(
            report_raw,
            cache_path=cache_path,
            offline=True,
            http_client=client,
            now=NOW + timedelta(hours=1),
        )

    assert [i.id for i in offline_report.items] == [i.id for i in report.items]
    assert [
        (i.verdict, i.declaration.claim_id) for i in offline_report.items
    ] == [(i.verdict, i.declaration.claim_id) for i in report.items]
    assert offline_report.summary == report.summary
    assert offline_report.warnings == []
    assert all(
        s.status is FetchStatus.OK for s in offline_report.provider_status
    )


def test_finding_without_purl_is_not_covered_and_reports_coverage_warning(tmp_path):
    cache_path = tmp_path / "cache.sqlite3"
    preload_document(cache_path, ProviderId.UBUNTU, "CVE-2099-0001")
    data = report_fixture_data("case1")
    del data["Results"][0]["Vulnerabilities"][0]["PkgIdentifier"]
    raw = json.dumps(data).encode("utf-8")

    report = audit_bytes(raw, cache_path=cache_path, offline=True, now=NOW)

    assert report.summary.findings == 1
    assert report.summary.unique_cves == 1
    assert report.summary.claims_evaluated == 0
    assert report.summary.review_items == 0
    assert report.summary.sin_razon == 0
    assert report.summary.disputada == 0
    assert report.items == []
    joined = "\n".join(report.warnings)
    assert "sin PURL" in joined
    assert "Cobertura" in joined
    assert "CVE-2099-0001" in joined
    assert "openssh-server" in joined

    statuses = {s.provider: s for s in report.provider_status}
    assert statuses[ProviderId.UBUNTU].status is FetchStatus.OK
    assert statuses[ProviderId.REDHAT].status is FetchStatus.NOT_FOUND


def test_empty_trivy_report_produces_no_items_no_provider_queries(tmp_path):
    raw = b'{"SchemaVersion": 2, "ArtifactName": "empty", "Results": []}'
    cache_path = tmp_path / "cache.sqlite3"

    report = audit_bytes(raw, cache_path=cache_path, offline=True, now=NOW)

    assert report.summary.findings == 0
    assert report.summary.unique_cves == 0
    assert report.summary.claims_evaluated == 0
    assert report.summary.review_items == 0
    assert report.summary.sin_razon == 0
    assert report.summary.disputada == 0
    assert report.items == []
    assert report.provider_status == []
    assert report.warnings == [
        "El reporte de Trivy no contiene hallazgos de vulnerabilidades CVE."
    ]
    assert report.input.sha256 == hashlib.sha256(raw).hexdigest()


def test_audit_file_fills_input_info_and_hash(tmp_path):
    cache_path = tmp_path / "cache.sqlite3"
    preload_document(cache_path, ProviderId.UBUNTU, "CVE-2099-0001")
    report_path = report_fixture_path("case1")

    report = audit_file(report_path, cache_path=cache_path, offline=True, now=NOW)

    assert report.input.path == str(report_path)
    assert report.input.sha256 == hashlib.sha256(report_path.read_bytes()).hexdigest()
    assert report.input.artifact_name == "case1-ubuntu-jammy"
    assert report.input.artifact_type == "container_image"
    assert report.schema_version == "vexalibi.report.v0.2"
    assert report.tool_version == __version__
    assert report.generated_at == NOW
    assert report.summary.sin_razon == 1


def test_provider_http_error_is_reported_but_audit_continues(tmp_path):
    report_raw = report_fixture_path("case1").read_bytes()
    ubuntu_raw = fixture_bytes(ProviderId.UBUNTU, "CVE-2099-0001")
    routes = {UbuntuOpenVEXProvider().document_url("CVE-2099-0001"): ubuntu_raw}

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url in routes:
            return httpx.Response(200, content=routes[url])
        return httpx.Response(500, text="upstream error")

    cache_path = tmp_path / "cache.sqlite3"
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        report = audit_bytes(
            report_raw, cache_path=cache_path, http_client=client, now=NOW
        )

    # El fallo de Red Hat no impide evaluar la declaración de Ubuntu.
    assert report.summary.review_items == 1
    assert report.items[0].verdict is Verdict.SIN_RAZON
    statuses = {s.provider: s for s in report.provider_status}
    assert statuses[ProviderId.REDHAT].status is FetchStatus.ERROR
    assert statuses[ProviderId.UBUNTU].status is FetchStatus.OK
    assert len(report.warnings) == 1
    assert "Red Hat" in report.warnings[0]
    assert "no se pudo obtener el documento VEX de CVE-2099-0001" in report.warnings[0]
    assert "HTTP 500" in report.warnings[0]

    with SQLiteCache(cache_path) as cache:
        assert cache.get(ProviderId.UBUNTU, "CVE-2099-0001") is not None
        assert cache.get(ProviderId.REDHAT, "CVE-2099-0001") is None


def test_revision_without_previous_product_retires_with_absent_evidence(tmp_path):
    cve = "CVE-2099-0007"
    cache_path = tmp_path / "cache.sqlite3"
    preload_document(cache_path, ProviderId.UBUNTU, cve)
    report_path = report_fixture_path("case7")

    new_doc = json.loads(fixture_bytes(ProviderId.UBUNTU, cve))
    new_doc["version"] = 2
    new_doc["timestamp"] = "2026-12-21T00:00:00Z"
    new_doc["statements"] = [
        {
            "vulnerability": {
                "name": cve,
                "@id": f"https://nvd.nist.gov/vuln/detail/{cve}",
            },
            "products": [
                {
                    "@id": "pkg:deb/ubuntu/curl@7.81.0-1ubuntu1.15?arch=amd64&distro=jammy"
                }
            ],
            "status": "fixed",
        }
    ]
    new_raw = json.dumps(new_doc).encode("utf-8")
    ubuntu_url = UbuntuOpenVEXProvider().document_url(cve)

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == ubuntu_url:
            return httpx.Response(200, content=new_raw)
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        report = audit_file(
            report_path,
            cache_path=cache_path,
            http_client=client,
            now=NOW,
        )

    assert report.summary.claims_evaluated == 1
    assert report.summary.review_items == 1
    assert report.summary.retirada == 1
    assert len(report.items) == 1
    item = report.items[0]
    assert item.verdict is Verdict.RETIRADA
    assert item.declaration.document_version == "1"
    evidence = [e for e in item.evidence if e.kind is EvidenceKind.RETIREMENT]
    assert len(evidence) == 1
    assert evidence[0].value == "absent"
    assert evidence[0].claim_id is None
    assert evidence[0].other_claim_ids == [item.declaration.claim_id]
    assert "ya no aparece" in (evidence[0].message or "")
    assert "ya no incluye" in item.message
    assert not any("Cobertura" in warning for warning in report.warnings)
    assert report.warnings == []


def test_document_warnings_are_propagated_to_report(tmp_path):
    cve = "CVE-2099-0007"
    doc = _ubuntu_doc_without_reason(cve)
    doc["statements"][0]["justification"] = "not_a_real_justification"
    doc_raw = json.dumps(doc).encode("utf-8")
    report_raw = json.dumps(_integration_trivy_report(cve)).encode("utf-8")
    cache_path = tmp_path / "cache.sqlite3"
    with SQLiteCache(cache_path) as cache:
        cache.put(
            ProviderId.UBUNTU,
            cve,
            url=UbuntuOpenVEXProvider().document_url(cve),
            http_status=200,
            body=doc_raw,
            fetched_at=FETCHED_AT,
        )

    report = audit_bytes(report_raw, cache_path=cache_path, offline=True, now=NOW)

    assert report.summary.sin_razon == 1
    assert report.summary.disputada == 0
    assert len(report.items) == 1
    assert report.items[0].declaration.justifications == []
    assert len(report.warnings) == 1
    warning = report.warnings[0]
    assert "Ubuntu" in warning and cve in warning
    assert "not_a_real_justification" in warning
    assert "no reconocida" in warning
