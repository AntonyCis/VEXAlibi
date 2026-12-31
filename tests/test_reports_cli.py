"""Pruebas de los reportes (tabla/JSON) y de la CLI Typer."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from conftest import NOW
from typer.testing import CliRunner

from vexalibi import __version__
from vexalibi.cli import app, default_cache_path
from vexalibi.models.audit import (
    AuditReport,
    AuditSummary,
    ComponentSummary,
    DeclarationSummary,
    Evidence,
    EvidenceKind,
    InputInfo,
    ReviewFinding,
)
from vexalibi.models.vex import ProviderId, VexStatus, Verdict
from vexalibi.reports.json_report import to_json
from vexalibi.reports.table import render_table
from vexalibi.service import audit_file

runner = CliRunner()
SRC_DIR = Path(__file__).resolve().parents[1] / "src"


def _combined(result) -> str:
    return (result.stdout or "") + (result.stderr or "")


def _minimal_report(*, items: list[ReviewFinding], warnings: list[str] | None = None) -> AuditReport:
    review_items = sum(
        1
        for item in items
        if item.verdict in (Verdict.SIN_RAZON, Verdict.DISPUTADA, Verdict.RETIRADA)
    )
    return AuditReport(
        tool_version=__version__,
        generated_at=NOW,
        input=InputInfo(sha256="0" * 64),
        summary=AuditSummary(
            findings=1,
            unique_cves=1,
            claims_evaluated=len(items),
            review_items=review_items,
            sin_razon=sum(1 for i in items if i.verdict is Verdict.SIN_RAZON),
            disputada=sum(1 for i in items if i.verdict is Verdict.DISPUTADA),
            respaldada=sum(1 for i in items if i.verdict is Verdict.RESPALDADA),
            retirada=sum(1 for i in items if i.verdict is Verdict.RETIRADA),
        ),
        items=items,
        provider_status=[],
        warnings=warnings or [],
    )


def test_render_table_escapes_markup_like_brackets_literally():
    item = ReviewFinding(
        id="rv-0123456789abcdef",
        verdict=Verdict.SIN_RAZON,
        rule_id="sin_razon",
        message="Red Hat declara not_affected sin explicación [revisar].",
        cve="CVE-2099-0100",
        provider=ProviderId.REDHAT,
        component=ComponentSummary(
            purl="pkg:rpm/redhat/openssh@8.7p1-38.el9?arch=x86_64",
            name="openssh",
            installed_version="8.7p1-38.el9",
        ),
        targets=["rhel9"],
        declaration=DeclarationSummary(
            claim_id="redhat:abc",
            provider=ProviderId.REDHAT,
            document_url="https://example.test/redhat.json",
            product_id="RHEL-9:openssh",
            status=VexStatus.NOT_AFFECTED,
        ),
        evidence=[
            Evidence(
                kind=EvidenceKind.FIELD_ABSENT,
                provider=ProviderId.REDHAT,
                field_path="/vulnerabilities/0/threats[category=impact]",
                message="No hay explicación de impacto [texto literal].",
            )
        ],
    )
    report = _minimal_report(
        items=[item],
        warnings=["Aviso con [corchetes] y /statements[0]."],
    )

    text = render_table(report)

    # Antes Rich interpretaba ``[/vulnerabilities/0]`` como etiqueta de cierre.
    assert "/vulnerabilities/0/threats[category=impact]" in text
    assert "No hay explicación de impacto [texto literal]." in text
    assert "- Aviso con [corchetes] y /statements[0]." in text
    assert "sin_razon" in text
    assert "•" in text
    # El marco es ASCII y el texto es representable en cp1252 (Windows).
    assert "┌" not in text and "━" not in text
    text.encode("cp1252")


def test_render_table_without_items():
    report = _minimal_report(items=[])

    text = render_table(report)

    assert text.startswith("No hay declaraciones not_affected que revisar.\n")
    assert "Resumen: 1 hallazgos, 1 CVE, 0 declaraciones evaluadas; 0 para revisar" in text
    assert "(sin_razon: 0, disputada: 0, retirada: 0); respaldada: 0." in text
    assert "Avisos:" not in text
    assert text.count("No hay declaraciones") == 1


def test_render_table_for_case2_prints_once_and_shows_counter_evidence(cached_report):
    report_path, cache_path = cached_report(
        "case2", [(ProviderId.REDHAT, "CVE-2099-0002"), (ProviderId.UBUNTU, "CVE-2099-0002")]
    )
    report = audit_file(report_path, cache_path=cache_path, offline=True, now=NOW)

    text = render_table(report)

    assert text.count("VEXAlibi — declaraciones not_affected para revisar") == 1
    assert text.count("Resumen: ") == 1
    assert "CVE-2099-0002" in text
    assert "Ubuntu" in text and "Red Hat" in text
    assert "disputada" in text
    assert "affected/fixed" in text
    assert "RHEL-9:openssh" in text
    assert "fixed" in text
    assert "Documentos:" in text
    # La tabla ajusta líneas; basta comprobar fragmentos estables de las URLs.
    assert "raw.githubusercontent.com/canonical/ubuntu-security-notices" in text
    assert "security.access.redhat.com/data/csaf/v2/vex/2099/" in text
    assert "Resumen: 2 hallazgos, 1 CVE, 1 declaraciones evaluadas; 1 para revisar" in text
    assert "(sin_razon: 0, disputada: 1, retirada: 0); respaldada: 0." in text
    text.encode("cp1252")


def test_render_table_shows_warnings_for_case5(cached_report):
    report_path, cache_path = cached_report(
        "case5", [(ProviderId.REDHAT, "CVE-2099-0005"), (ProviderId.UBUNTU, "CVE-2099-0005")]
    )
    report = audit_file(report_path, cache_path=cache_path, offline=True, now=NOW)

    text = render_table(report)

    assert "No hay declaraciones not_affected que revisar." in text
    assert "Resumen: 1 hallazgos, 1 CVE, 1 declaraciones evaluadas; 0 para revisar" in text
    assert "Avisos:" in text
    assert "- Comparación no concluyente para CVE-2099-0005" in text
    assert "Comparación no concluyente" in text


def test_to_json_is_utf8_friendly_and_roundtrips(cached_report):
    report_path, cache_path = cached_report(
        "case5", [(ProviderId.REDHAT, "CVE-2099-0005"), (ProviderId.UBUNTU, "CVE-2099-0005")]
    )
    report = audit_file(report_path, cache_path=cache_path, offline=True, now=NOW)

    text = to_json(report)

    assert text.endswith("\n")
    # ensure_ascii=False: los acentos se conservan legibles en el JSON.
    assert "Comparación no concluyente" in text
    payload = json.loads(text)
    assert payload["schema_version"] == "vexalibi.report.v0.2"
    assert payload["tool_version"] == __version__
    assert payload["generated_at"].startswith("2026-12-30T12:00:00")
    assert payload["summary"]["review_items"] == 0
    assert payload["items"] == []
    assert payload["warnings"] == report.warnings
    assert payload["input"]["artifact_name"] == "case5-rhel9-httpd"
    assert len(payload["provider_status"]) == 2


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def test_cli_version():
    result = runner.invoke(app, ["--version"])

    assert result.exit_code == 0
    assert result.stdout.strip() == f"vexalibi {__version__}"
    assert result.stderr == ""


def test_cli_audit_json_offline(cached_report):
    report_path, cache_path = cached_report(
        "case2", [(ProviderId.REDHAT, "CVE-2099-0002"), (ProviderId.UBUNTU, "CVE-2099-0002")]
    )

    result = runner.invoke(
        app,
        [
            "audit",
            str(report_path),
            "--format",
            "json",
            "--offline",
            "--cache",
            str(cache_path),
        ],
    )

    assert result.exit_code == 0, _combined(result)
    assert result.stderr == ""
    payload = json.loads(result.stdout)
    assert result.stdout.count('"schema_version"') == 1
    assert payload["summary"]["review_items"] == 1
    assert payload["summary"]["disputada"] == 1
    assert payload["summary"]["sin_razon"] == 0
    assert payload["items"][0]["verdict"] == "disputada"
    assert payload["items"][0]["provider"] == "ubuntu"
    assert payload["items"][0]["cve"] == "CVE-2099-0002"
    assert payload["input"]["path"] == str(report_path)


def test_cli_audit_table_default_format(cached_report):
    report_path, cache_path = cached_report(
        "case2", [(ProviderId.REDHAT, "CVE-2099-0002"), (ProviderId.UBUNTU, "CVE-2099-0002")]
    )

    result = runner.invoke(
        app,
        ["audit", str(report_path), "--cache", str(cache_path), "--offline"],
    )

    assert result.exit_code == 0, _combined(result)
    assert result.stderr == ""
    assert result.stdout.count("VEXAlibi — declaraciones not_affected para revisar") == 1
    assert result.stdout.count("Resumen: ") == 1
    assert "disputada" in result.stdout
    assert "CVE-2099-0002" in result.stdout


def test_cli_audit_table_sin_razon_case(cached_report):
    report_path, cache_path = cached_report(
        "case1", [(ProviderId.UBUNTU, "CVE-2099-0001")]
    )

    result = runner.invoke(
        app, ["audit", str(report_path), "-f", "table", "--offline", "--cache", str(cache_path)]
    )

    assert result.exit_code == 0, _combined(result)
    assert "sin_razon" in result.stdout
    assert "CVE-2099-0001" in result.stdout
    assert "openssh-server" in result.stdout
    assert "Resumen: 1 hallazgos, 1 CVE, 1 declaraciones evaluadas; 1 para revisar" in result.stdout
    assert "(sin_razon: 1, disputada: 0, retirada: 0); respaldada: 0." in result.stdout


def test_cli_writes_json_output_file(cached_report, tmp_path):
    report_path, cache_path = cached_report(
        "case2", [(ProviderId.REDHAT, "CVE-2099-0002"), (ProviderId.UBUNTU, "CVE-2099-0002")]
    )
    output_path = tmp_path / "salida" / "reporte.json"

    result = runner.invoke(
        app,
        [
            "audit",
            str(report_path),
            "-f",
            "json",
            "-o",
            str(output_path),
            "--offline",
            "--cache",
            str(cache_path),
        ],
    )

    assert result.exit_code == 0, _combined(result)
    assert result.stdout == ""
    assert "Reporte escrito en" in result.stderr
    assert str(output_path) in result.stderr
    payload = json.loads(output_path.read_text(encoding="utf-8"))
    assert payload["summary"]["disputada"] == 1
    assert payload["items"][0]["declaration"]["provider"] == "ubuntu"


def test_cli_writes_table_output_file(cached_report, tmp_path):
    report_path, cache_path = cached_report(
        "case4", [(ProviderId.REDHAT, "CVE-2099-0004"), (ProviderId.UBUNTU, "CVE-2099-0004")]
    )
    output_path = tmp_path / "reporte.txt"

    result = runner.invoke(
        app,
        ["audit", str(report_path), "-o", str(output_path), "--offline", "--cache", str(cache_path)],
    )

    assert result.exit_code == 0, _combined(result)
    assert result.stdout == ""
    text = output_path.read_text(encoding="utf-8")
    assert "respaldada" in text
    assert "Resumen: 2 hallazgos, 1 CVE, 2 declaraciones evaluadas; 0 para revisar" in text
    assert "(sin_razon: 0, disputada: 0, retirada: 0); respaldada: 2." in text
    assert "Reporte escrito en" in result.stderr


def test_cli_offline_and_refresh_are_mutually_exclusive(tmp_path):
    report_path = tmp_path / "report.json"
    report_path.write_text("{}", encoding="utf-8")

    result = runner.invoke(
        app, ["audit", str(report_path), "--offline", "--refresh"]
    )

    assert result.exit_code == 2
    assert result.stdout == ""
    assert "excluyentes" in result.stderr


def test_cli_invalid_trivy_report_exits_with_code_2(tmp_path):
    report_path = tmp_path / "roto.json"
    report_path.write_text("no es json", encoding="utf-8")

    result = runner.invoke(
        app,
        ["audit", str(report_path), "--offline", "--cache", str(tmp_path / "cache.sqlite3")],
    )

    assert result.exit_code == 2
    assert result.stdout == ""
    assert "Error en el reporte de Trivy" in result.stderr
    assert "JSON inválido" in result.stderr


def test_cli_nonexistent_report_is_rejected(tmp_path):
    missing = tmp_path / "no-existe.json"

    result = runner.invoke(app, ["audit", str(missing)])

    assert result.exit_code == 2
    assert result.stdout == ""
    assert f"Error: el reporte de Trivy no existe: {missing}" in result.stderr
    assert "\x1b[" not in result.stderr


def test_cli_directory_instead_of_report_is_rejected(tmp_path):
    directory = tmp_path / "carpeta"
    directory.mkdir()

    result = runner.invoke(app, ["audit", str(directory)])

    assert result.exit_code == 2
    assert result.stdout == ""
    assert f"Error: el reporte de Trivy no es un archivo: {directory}" in result.stderr


def test_cli_offline_with_empty_cache_reports_coverage_without_crashing(tmp_path):
    report_path = tmp_path / "report.json"
    report_path.write_text(
        json.dumps(
            {
                "SchemaVersion": 2,
                "ArtifactName": "vacio",
                "ArtifactType": "container_image",
                "Results": [
                    {
                        "Target": "img (ubuntu 22.04)",
                        "Class": "os-pkgs",
                        "Type": "ubuntu",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2099-0300",
                                "PkgName": "curl",
                                "InstalledVersion": "7.81.0-1ubuntu1.15",
                                "PkgIdentifier": {
                                    "PURL": "pkg:deb/ubuntu/curl@7.81.0-1ubuntu1.15?arch=amd64&distro=jammy"
                                },
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    cache_path = tmp_path / "cache" / "nueva.sqlite3"

    result = runner.invoke(
        app,
        ["audit", str(report_path), "-f", "json", "--offline", "--cache", str(cache_path)],
    )

    assert result.exit_code == 0, _combined(result)
    assert cache_path.exists()
    payload = json.loads(result.stdout)
    assert payload["items"] == []
    assert payload["summary"]["review_items"] == 0
    assert {s["status"] for s in payload["provider_status"]} == {"not_found"}
    assert any("Cobertura" in w and "CVE-2099-0300" in w for w in payload["warnings"])


def test_default_cache_path_env_override(monkeypatch, tmp_path):
    override = tmp_path / "mi-cache.sqlite3"
    monkeypatch.setenv("VEXALIBI_CACHE_DB", str(override))

    assert default_cache_path() == override


def test_default_cache_path_platform_location(monkeypatch):
    monkeypatch.delenv("VEXALIBI_CACHE_DB", raising=False)
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    else:
        base = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache"))

    assert default_cache_path() == base / "vexalibi" / "cache.sqlite3"


def test_python_dash_m_vexalibi_runs():
    env = os.environ.copy()
    existing = env.get("PYTHONPATH")
    env["PYTHONPATH"] = str(SRC_DIR) + (os.pathsep + existing if existing else "")

    completed = subprocess.run(
        [sys.executable, "-m", "vexalibi", "--version"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        timeout=60,
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip() == f"vexalibi {__version__}"
