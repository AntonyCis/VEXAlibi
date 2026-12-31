"""Interfaz de línea de comandos de VEXAlibi (Typer)."""

from __future__ import annotations

import os
import sqlite3
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Optional

import typer

from vexalibi import __version__
from vexalibi.inputs.trivy import TrivyInputError
from vexalibi.reports.json_report import to_json
from vexalibi.reports.table import render_table
from vexalibi.service import audit_file

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Audita declaraciones VEX not_affected de un reporte JSON de Trivy.",
)


class OutputFormat(StrEnum):
    TABLE = "table"
    JSON = "json"


def default_cache_path() -> Path:
    """Ruta de caché específica de la plataforma."""

    override = os.environ.get("VEXALIBI_CACHE_DB")
    if override:
        return Path(override).expanduser()
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    else:
        base = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache"))
    return base / "vexalibi" / "cache.sqlite3"


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"vexalibi {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        Optional[bool],
        typer.Option(
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Muestra la versión y sale.",
        ),
    ] = None,
) -> None:
    """Punto de entrada de VEXAlibi."""


def _emit(text: str, output: Path | None) -> None:
    if not text.endswith("\n"):
        text += "\n"
    if output is None:
        typer.echo(text, nl=False)
        return
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(text, encoding="utf-8")
    typer.echo(f"Reporte escrito en {output}", err=True)


@app.command()
def audit(
    report: Annotated[
        Path,
        typer.Argument(
            help="Reporte JSON de Trivy (crudo o con --show-suppressed).",
        ),
    ],
    output_format: Annotated[
        OutputFormat,
        typer.Option(
            "--format",
            "-f",
            case_sensitive=False,
            help="Formato de salida: table o json.",
        ),
    ] = OutputFormat.TABLE,
    output: Annotated[
        Optional[Path],
        typer.Option("--output", "-o", help="Archivo donde escribir el reporte."),
    ] = None,
    cache: Annotated[
        Optional[Path],
        typer.Option("--cache", help="Ruta de la base SQLite de caché."),
    ] = None,
    offline: Annotated[
        bool,
        typer.Option("--offline", help="Usar solo documentos ya presentes en la caché."),
    ] = False,
    refresh: Annotated[
        bool,
        typer.Option(
            "--refresh",
            help="Revalidar los documentos con los proveedores aunque la caché esté fresca.",
        ),
    ] = False,
) -> None:
    """Lee un reporte de Trivy y señala declaraciones not_affected a revisar."""

    if offline and refresh:
        typer.echo("Error: --offline y --refresh son excluyentes.", err=True)
        raise typer.Exit(code=2)

    # Validación propia en lugar de ``exists=True``/``dir_okay=False`` de Typer:
    # el panel de error de Click parte las rutas largas en varias líneas, lo que
    # vuelve ilegible el mensaje (y frágil cualquier comprobación sobre él).
    if not report.exists():
        typer.echo(f"Error: el reporte de Trivy no existe: {report}", err=True)
        raise typer.Exit(code=2)
    if not report.is_file():
        typer.echo(f"Error: el reporte de Trivy no es un archivo: {report}", err=True)
        raise typer.Exit(code=2)

    cache_path = cache if cache is not None else default_cache_path()
    try:
        result = audit_file(
            report,
            cache_path=cache_path,
            offline=offline,
            refresh=refresh,
        )
    except TrivyInputError as exc:
        typer.echo(f"Error en el reporte de Trivy: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    except (OSError, sqlite3.Error) as exc:
        typer.echo(f"Error de E/S o de caché: {exc}", err=True)
        raise typer.Exit(code=2) from exc

    text = to_json(result) if output_format == OutputFormat.JSON else render_table(result)
    _emit(text, output)


if __name__ == "__main__":
    app()
