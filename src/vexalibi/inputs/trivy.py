"""Adaptador de entrada para reportes JSON de Trivy."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from pydantic import ValidationError

from vexalibi.matching import parse_purl
from vexalibi.models.findings import Component, FindingOrigin, ObservedFinding
from vexalibi.models.trivy import (
    TrivyModifiedFinding,
    TrivyReport,
    TrivyResult,
    TrivyVulnerability,
)

CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


class TrivyInputError(ValueError):
    """El archivo no es un reporte JSON de Trivy utilizable."""


def _stable_key(parts: list[str]) -> str:
    digest = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:16]
    return f"f-{digest}"


def _component(vulnerability: TrivyVulnerability) -> Component:
    raw_purl = (
        vulnerability.pkg_identifier.purl
        if vulnerability.pkg_identifier is not None
        else None
    )
    raw_purl = raw_purl.strip() if isinstance(raw_purl, str) and raw_purl.strip() else None
    parsed = parse_purl(raw_purl)
    if parsed is None:
        return Component(
            purl=raw_purl,
            pkg_name=vulnerability.pkg_name,
            installed_version=vulnerability.installed_version,
        )
    return Component(
        purl=parsed.canonical,
        pkg_type=parsed.type,
        namespace=parsed.namespace or None,
        name=parsed.name,
        version=parsed.version,
        qualifiers=parsed.qualifiers,
        pkg_name=vulnerability.pkg_name,
        installed_version=vulnerability.installed_version,
    )


def parse_trivy_json(raw: bytes) -> TrivyReport:
    """Parsea y valida un reporte JSON de Trivy."""

    try:
        data: Any = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TrivyInputError(f"JSON inválido: {exc}") from exc
    if not isinstance(data, dict):
        raise TrivyInputError("el reporte debe ser un objeto JSON")
    if "Results" not in data and "SchemaVersion" not in data:
        raise TrivyInputError("el JSON no parece un reporte de Trivy (faltan Results/SchemaVersion)")
    try:
        return TrivyReport.model_validate(data)
    except ValidationError as exc:
        raise TrivyInputError(f"reporte de Trivy inválido: {exc}") from exc


def _extract_from_vulnerability(
    vulnerability: TrivyVulnerability,
    *,
    target: str,
    result_type: str | None,
    origin: FindingOrigin,
    findings: dict[str, ObservedFinding],
    warnings: list[str],
) -> None:
    cve = vulnerability.vulnerability_id.strip().upper()
    if not CVE_PATTERN.match(cve):
        warnings.append(
            f"Hallazgo omitido: {vulnerability.vulnerability_id!r} no tiene formato CVE."
        )
        return

    component = _component(vulnerability)
    if component.purl and not component.has_parsed_purl:
        warnings.append(
            f"PURL inválido para {cve} ({vulnerability.pkg_name}): {component.purl!r}; "
            "el hallazgo no podrá cubrirse por producto."
        )
    if component.purl is None:
        warnings.append(
            f"Hallazgo sin PURL para {cve} ({vulnerability.pkg_name} {vulnerability.installed_version}); "
            "el hallazgo no podrá cubrirse por producto."
        )

    if component.purl:
        key_parts = [cve, component.purl]
    else:
        key_parts = [
            cve,
            "sin-purl",
            result_type or "",
            vulnerability.pkg_name,
            vulnerability.installed_version,
        ]
    key = _stable_key(key_parts)

    existing = findings.get(key)
    if existing is None:
        findings[key] = ObservedFinding(
            key=key,
            cve=cve,
            component=component,
            targets=[target],
            severity=vulnerability.severity,
            origins=[origin],
        )
        return

    if target not in existing.targets:
        existing.targets.append(target)
    if origin not in existing.origins:
        existing.origins.append(origin)
    if existing.severity is None and vulnerability.severity is not None:
        existing.severity = vulnerability.severity


def extract_observed_findings(
    report: TrivyReport,
) -> tuple[list[ObservedFinding], list[str]]:
    """Extrae y deduplica hallazgos de Vulnerabilities y ExperimentalModifiedFindings."""

    findings: dict[str, ObservedFinding] = {}
    warnings: list[str] = []

    for result in report.results:
        for vulnerability in result.vulnerabilities:
            _extract_from_vulnerability(
                vulnerability,
                target=result.target,
                result_type=result.type,
                origin=FindingOrigin.VULNERABILITY,
                findings=findings,
                warnings=warnings,
            )

        for modified in result.modified_findings:
            if modified.type != "vulnerability":
                continue
            nested = _nested_vulnerability(modified)
            if nested is None:
                warnings.append(
                    f"ExperimentalModifiedFindings con Type='vulnerability' sin un Finding "
                    f"de vulnerabilidad válido en {result.target!r}; se omite."
                )
                continue
            _extract_from_vulnerability(
                nested,
                target=result.target,
                result_type=result.type,
                origin=FindingOrigin.MODIFIED_FINDING,
                findings=findings,
                warnings=warnings,
            )

    ordered = sorted(findings.values(), key=lambda f: (f.cve, f.key))
    return ordered, warnings


def _nested_vulnerability(modified: TrivyModifiedFinding) -> TrivyVulnerability | None:
    finding = modified.finding
    if not isinstance(finding, dict):
        return None
    try:
        return TrivyVulnerability.model_validate(finding)
    except ValidationError:
        return None


def load_trivy_report(raw: bytes) -> tuple[TrivyReport, list[ObservedFinding], list[str]]:
    """Combina parseo del reporte y extracción de hallazgos."""

    report = parse_trivy_json(raw)
    findings, warnings = extract_observed_findings(report)
    return report, findings, warnings


def unique_cves(findings: list[ObservedFinding]) -> list[str]:
    return sorted({finding.cve for finding in findings})


def result_summary(report: TrivyReport) -> dict[str, Any]:
    """Utilidad de diagnóstico para pruebas y depuración."""

    return {
        "artifact_name": report.artifact_name,
        "artifact_type": report.artifact_type,
        "results": len(report.results),
    }


__all__ = [
    "CVE_PATTERN",
    "TrivyInputError",
    "TrivyModifiedFinding",
    "TrivyReport",
    "TrivyResult",
    "extract_observed_findings",
    "load_trivy_report",
    "parse_trivy_json",
    "unique_cves",
]
