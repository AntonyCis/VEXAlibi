"""Fixtures comunes de VEXAlibi.

Los casos de aceptación precargan la caché SQLite con los documentos de los
fixtures y ejecutan la auditoría en modo offline: ninguna prueba de aceptación
toca la red.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path

import pytest

from vexalibi.cache import SQLiteCache
from vexalibi.models.audit import AuditReport
from vexalibi.models.vex import ProviderId
from vexalibi.providers.redhat import RedHatCSAFProvider
from vexalibi.providers.ubuntu import UbuntuOpenVEXProvider
from vexalibi.service import audit_file

FIXTURES = Path(__file__).parent / "fixtures"
NOW = datetime(2026, 12, 30, 12, 0, 0, tzinfo=timezone.utc)
FETCHED_AT = datetime(2026, 12, 29, 12, 0, 0, tzinfo=timezone.utc)


def provider_dir(provider: ProviderId) -> str:
    return "redhat" if provider == ProviderId.REDHAT else "ubuntu"


def provider_object(provider: ProviderId) -> RedHatCSAFProvider | UbuntuOpenVEXProvider:
    if provider == ProviderId.REDHAT:
        return RedHatCSAFProvider()
    return UbuntuOpenVEXProvider()


def fixture_bytes(provider: ProviderId, cve: str) -> bytes:
    path = FIXTURES / provider_dir(provider) / f"{cve}.json"
    return path.read_bytes()


def preload_document(cache_path: str | Path, provider: ProviderId, cve: str) -> bytes:
    """Inserta un documento de fixture en la caché como si se hubiera descargado."""

    raw = fixture_bytes(provider, cve)
    provider_obj = provider_object(provider)
    with SQLiteCache(cache_path) as cache:
        cache.put(
            provider,
            cve,
            url=provider_obj.document_url(cve),
            http_status=200,
            body=raw,
            content_type="application/json",
            fetched_at=FETCHED_AT,
        )
    return raw


def report_fixture_path(case: str) -> Path:
    return FIXTURES / "trivy" / f"{case}.json"


def report_fixture_data(case: str) -> dict:
    return json.loads(report_fixture_path(case).read_text(encoding="utf-8"))


@pytest.fixture
def run_case(tmp_path: Path):
    """Ejecuta un caso de aceptación con caché precargada y modo offline."""

    def _run(case: str, docs: Iterable[tuple[ProviderId, str]]) -> AuditReport:
        cache_path = tmp_path / f"{case}.sqlite3"
        for provider, cve in docs:
            preload_document(cache_path, provider, cve)
        return audit_file(
            report_fixture_path(case),
            cache_path=cache_path,
            offline=True,
            now=NOW,
        )

    return _run


@pytest.fixture
def cached_report(tmp_path: Path):
    """Devuelve (ruta_reporte, ruta_caché) de un caso con documentos precargados."""

    def _build(case: str, docs: Iterable[tuple[ProviderId, str]]) -> tuple[Path, Path]:
        cache_path = tmp_path / f"{case}.sqlite3"
        for provider, cve in docs:
            preload_document(cache_path, provider, cve)
        return report_fixture_path(case), cache_path

    return _build
