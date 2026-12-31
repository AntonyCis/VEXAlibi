"""Renderizado de la tabla de terminal con Rich."""

from __future__ import annotations

import io

from rich.box import ASCII
from rich.console import Console
from rich.table import Table
from rich.text import Text

from vexalibi.models.audit import AuditReport, EvidenceKind, ReviewFinding
from vexalibi.models.vex import PROVIDER_LABELS, Verdict


def _evidence_lines(item: ReviewFinding) -> str:
    lines: list[str] = [item.message]
    for evidence in item.evidence:
        prefix = "• "
        if evidence.kind == EvidenceKind.FIELD_ABSENT:
            detail = evidence.message or "campo ausente"
            if evidence.field_path:
                detail = f"{detail} [{evidence.field_path}]"
        elif evidence.kind == EvidenceKind.COMPARISON:
            detail = evidence.message or "comparación entre proveedores"
        elif evidence.kind == EvidenceKind.FIELD_PRESENT:
            detail = evidence.message or "campo presente"
            if evidence.value is not None:
                detail = f"{detail} Valor: {evidence.value!r}."
            if evidence.field_path:
                detail = f"{detail} [{evidence.field_path}]"
        elif evidence.kind == EvidenceKind.RETIREMENT:
            detail = evidence.message or "declaración retirada"
            if evidence.value is not None:
                detail = f"{detail} Valor: {evidence.value!r}."
        else:
            detail = evidence.message or ""
        if detail:
            lines.append(prefix + detail)

    document_urls: list[str] = []
    for candidate in (
        [item.declaration.document_url]
        + [claim.document_url for claim in item.counter_claims]
        + [claim.document_url for claim in item.supporting_claims]
        + [evidence.document_url for evidence in item.evidence]
    ):
        if candidate and candidate not in document_urls:
            document_urls.append(candidate)
    if document_urls:
        lines.append("Documentos: " + " ; ".join(document_urls))
    return "\n".join(lines)


def _package_text(item: ReviewFinding) -> str:
    component = item.component
    purl = component.purl or "sin PURL"
    return f"{component.name} {component.installed_version}\n{purl}"


def render_table(report: AuditReport) -> str:
    # ``markup=False``: todo el texto es literal (rutas JSON como
    # ``/threats[category=impact]`` o corchetes en avisos no deben interpretarse
    # como etiquetas de Rich). Los estilos se aplican con objetos ``Text``.
    console = Console(
        record=True,
        file=io.StringIO(),
        width=180,
        force_terminal=False,
        color_system=None,
        legacy_windows=False,
        markup=False,
    )

    if report.items:
        # Marco ASCII: sobrevive a consolas/redirecciones Windows en cp1252.
        table = Table(
            title="VEXAlibi — declaraciones not_affected para revisar",
            box=ASCII,
            header_style="bold",
            show_lines=True,
            expand=True,
        )
        table.add_column("CVE", no_wrap=True, ratio=1)
        table.add_column("Proveedor", no_wrap=True, ratio=1)
        table.add_column("Paquete", ratio=2)
        table.add_column("Veredicto", no_wrap=True, ratio=1)
        table.add_column("Motivo y evidencia", ratio=6)

        verdict_styles = {
            Verdict.DISPUTADA: "bold red",
            Verdict.SIN_RAZON: "bold yellow",
            Verdict.RESPALDADA: "bold green",
            Verdict.RETIRADA: "bold magenta",
        }
        for item in report.items:
            verdict_style = verdict_styles.get(item.verdict, "bold yellow")
            table.add_row(
                item.cve,
                PROVIDER_LABELS[item.provider],
                _package_text(item),
                Text(item.verdict.value, style=verdict_style),
                _evidence_lines(item),
            )
        console.print(table)
    else:
        console.print("No hay declaraciones not_affected que revisar.")

    summary = report.summary
    console.print(
        f"Resumen: {summary.findings} hallazgos, {summary.unique_cves} CVE, "
        f"{summary.claims_evaluated} declaraciones evaluadas; "
        f"{summary.review_items} para revisar "
        f"(sin_razon: {summary.sin_razon}, disputada: {summary.disputada}, "
        f"retirada: {summary.retirada}); respaldada: {summary.respaldada}."
    )

    if report.warnings:
        console.print("\nAvisos:")
        for warning in report.warnings:
            console.print(f"- {warning}")

    text = console.export_text(clear=False)
    return text if text.endswith("\n") else text + "\n"
