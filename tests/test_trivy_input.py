"""Pruebas del adaptador de entrada Trivy."""

from __future__ import annotations

import json

import pytest
from conftest import report_fixture_data

from vexalibi.inputs.trivy import (
    TrivyInputError,
    extract_observed_findings,
    load_trivy_report,
    parse_trivy_json,
    unique_cves,
)
from vexalibi.models.findings import FindingOrigin

UBUNTU_PURL = "pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.10?arch=amd64&distro=jammy"


def _raw(data: object) -> bytes:
    return json.dumps(data).encode("utf-8")


def _vuln(
    cve: str = "CVE-2099-0100",
    *,
    pkg_name: str = "openssl",
    version: str = "3.0.2-0ubuntu1.10",
    purl: str | None = UBUNTU_PURL,
    severity: str | None = "MEDIUM",
    with_identifier: bool = True,
) -> dict:
    entry: dict = {
        "VulnerabilityID": cve,
        "PkgID": f"{pkg_name}@{version}",
        "PkgName": pkg_name,
        "InstalledVersion": version,
        "Status": "installed",
    }
    if severity is not None:
        entry["Severity"] = severity
    if with_identifier:
        identifier: dict = {}
        if purl is not None:
            identifier["PURL"] = purl
        entry["PkgIdentifier"] = identifier
    return entry


def _report(
    *,
    vulns: list[dict] | None = None,
    modified: list[dict] | None = None,
    target: str = "image (ubuntu 22.04)",
    result_type: str | None = "ubuntu",
    extra_results: list[dict] | None = None,
) -> dict:
    result: dict = {"Target": target, "Class": "os-pkgs"}
    if result_type is not None:
        result["Type"] = result_type
    if vulns is not None:
        result["Vulnerabilities"] = vulns
    if modified is not None:
        result["ExperimentalModifiedFindings"] = modified
    results = [result]
    if extra_results:
        results.extend(extra_results)
    return {
        "SchemaVersion": 2,
        "CreatedAt": "2026-12-30T10:00:00Z",
        "ArtifactName": "demo:latest",
        "ArtifactType": "container_image",
        "Metadata": {"OS": {"Family": "ubuntu", "Name": "22.04"}},
        "Results": results,
    }


def test_all_acceptance_reports_parse():
    expected = {"case1": 1, "case2": 2, "case3": 1, "case4": 2, "case5": 1}
    for case, count in expected.items():
        report = parse_trivy_json(_raw(report_fixture_data(case)))
        findings, warnings = extract_observed_findings(report)
        assert len(findings) == count, case
        assert warnings == [], case


def test_extracts_vulnerabilities_and_deduplicates_modified_findings():
    nested = _vuln(severity="HIGH")
    modified = [
        {
            "Type": "vulnerability",
            "Status": "not_affected",
            "Statement": "vulnerable_code_not_present",
            "Source": "ubuntu",
            "Finding": nested,
        },
        {
            "Type": "secret",
            "Status": "ignored",
            "Finding": {"RuleID": "aws-secret", "Severity": "HIGH"},
        },
    ]
    raw = _raw(_report(vulns=[_vuln(severity=None)], modified=modified))

    report, findings, warnings = load_trivy_report(raw)

    assert report.artifact_name == "demo:latest"
    assert report.artifact_type == "container_image"
    assert len(report.results) == 1
    assert warnings == []
    assert len(findings) == 1
    finding = findings[0]
    assert finding.cve == "CVE-2099-0100"
    assert finding.component.purl == UBUNTU_PURL
    assert finding.component.name == "openssl"
    assert finding.component.version == "3.0.2-0ubuntu1.10"
    assert finding.targets == ["image (ubuntu 22.04)"]
    assert finding.origins == [
        FindingOrigin.VULNERABILITY,
        FindingOrigin.MODIFIED_FINDING,
    ]
    # La severidad que faltaba en Vulnerabilities se completa desde el hallazgo modificado.
    assert finding.severity == "HIGH"


def test_recovers_hidden_finding_only_present_in_experimental_modified_findings():
    modified = [
        {
            "Type": "vulnerability",
            "Status": "not_affected",
            "Statement": "Moderate",
            "Source": "redhat",
            "Finding": _vuln(
                "CVE-2099-0101",
                pkg_name="openssl",
                purl=UBUNTU_PURL,
                severity="LOW",
            ),
        }
    ]
    raw = _raw(_report(vulns=[], modified=modified))

    _, findings, warnings = load_trivy_report(raw)

    assert warnings == []
    assert len(findings) == 1
    finding = findings[0]
    assert finding.cve == "CVE-2099-0101"
    assert finding.origins == [FindingOrigin.MODIFIED_FINDING]
    assert finding.component.purl == UBUNTU_PURL
    assert finding.severity == "LOW"


def test_invalid_modified_vulnerability_is_warned_and_skipped():
    modified = [
        {"Type": "vulnerability", "Finding": None},
        {"Type": "vulnerability", "Finding": {"PkgName": "openssl"}},
        {"Type": "vulnerability", "Finding": "no-es-un-objeto"},
    ]
    raw = _raw(_report(vulns=[], modified=modified))

    _, findings, warnings = load_trivy_report(raw)

    assert findings == []
    assert len(warnings) == 3
    assert all("ExperimentalModifiedFindings" in w for w in warnings)


def test_warns_missing_invalid_purl_and_skips_non_cve():
    vulns = [
        _vuln("GHSA-xxxx-yyyy-zzzz"),
        _vuln("not-a-cve"),
        _vuln("CVE-2099-0101", pkg_name="sin-purl", with_identifier=False),
        _vuln("CVE-2099-0102", pkg_name="purl-invalido", purl="no-es-un-purl"),
        _vuln("CVE-2099-0103", pkg_name="purl-vacio", purl="   "),
    ]
    raw = _raw(_report(vulns=vulns))

    _, findings, warnings = load_trivy_report(raw)

    assert [f.cve for f in findings] == [
        "CVE-2099-0101",
        "CVE-2099-0102",
        "CVE-2099-0103",
    ]
    assert unique_cves(findings) == [
        "CVE-2099-0101",
        "CVE-2099-0102",
        "CVE-2099-0103",
    ]

    by_cve = {f.cve: f for f in findings}
    assert by_cve["CVE-2099-0101"].component.purl is None
    assert by_cve["CVE-2099-0101"].component.has_parsed_purl is False
    assert by_cve["CVE-2099-0102"].component.purl == "no-es-un-purl"
    assert by_cve["CVE-2099-0102"].component.has_parsed_purl is False
    # Un PURL en blanco se trata como ausente.
    assert by_cve["CVE-2099-0103"].component.purl is None

    joined = "\n".join(warnings)
    assert "GHSA-xxxx-yyyy-zzzz" in joined
    assert "not-a-cve" in joined
    assert "CVE-2099-0101" in joined and "sin PURL" in joined
    assert "CVE-2099-0102" in joined and "PURL inválido" in joined
    assert "CVE-2099-0103" in joined and "sin PURL" in joined


def test_same_purl_in_two_targets_is_merged_and_targets_are_kept():
    purl = UBUNTU_PURL
    other_result = {
        "Target": "/app/vendor/openssl",
        "Class": "lang-pkgs",
        "Type": "gobinary",
        "Vulnerabilities": [
            _vuln("cve-2099-0100", purl=purl, severity="CRITICAL"),
        ],
    }
    raw = _raw(_report(vulns=[_vuln(severity="LOW")], extra_results=[other_result]))

    _, findings, _ = load_trivy_report(raw)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.cve == "CVE-2099-0100"
    assert finding.targets == ["image (ubuntu 22.04)", "/app/vendor/openssl"]
    # Se conserva la primera severidad no nula.
    assert finding.severity == "LOW"


def test_findings_without_purl_are_not_merged_by_package_when_types_differ():
    first = _report(
        vulns=[_vuln("CVE-2099-0104", with_identifier=False)],
        result_type="ubuntu",
    )
    second = {
        "Target": "app",
        "Class": "lang-pkgs",
        "Type": "gobinary",
        "Vulnerabilities": [_vuln("CVE-2099-0104", with_identifier=False)],
    }
    raw = _raw(
        _report(
            vulns=[_vuln("CVE-2099-0104", with_identifier=False)],
            extra_results=[second],
        )
    )

    _, findings, warnings = load_trivy_report(raw)

    assert len(findings) == 2
    assert len({f.key for f in findings}) == 2
    assert all(f.component.purl is None for f in findings)
    assert sum("sin PURL" in w for w in warnings) == 2
    assert first["Results"][0]["Type"] == "ubuntu"


def test_parse_errors():
    with pytest.raises(TrivyInputError, match="JSON inválido"):
        parse_trivy_json(b"{no es json")
    with pytest.raises(TrivyInputError, match="objeto JSON"):
        parse_trivy_json(b"[]")
    with pytest.raises(TrivyInputError, match="no parece un reporte de Trivy"):
        parse_trivy_json(b'{"foo": "bar"}')
    with pytest.raises(TrivyInputError, match="reporte de Trivy inválido"):
        parse_trivy_json(b'{"SchemaVersion": 2, "Results": "no-es-lista"}')
    with pytest.raises(TrivyInputError, match="reporte de Trivy inválido"):
        parse_trivy_json(
            b'{"SchemaVersion": 2, "Results": [{"Target": "t", '
            b'"Vulnerabilities": [{"PkgName": "sin-id"}]}]}'
        )


def test_report_with_schema_version_only_is_accepted():
    report = parse_trivy_json(b'{"SchemaVersion": 2}')

    assert report.results == []
    findings, warnings = extract_observed_findings(report)
    assert findings == []
    assert warnings == []


def test_utf8_bom_is_tolerated():
    raw = b"\xef\xbb\xbf" + _raw(_report(vulns=[_vuln()]))

    report, findings, warnings = load_trivy_report(raw)

    assert report.artifact_name == "demo:latest"
    assert len(findings) == 1
    assert warnings == []
