"""Pruebas de la caché SQLite y de la descarga/revalidación de proveedores."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from conftest import FETCHED_AT, NOW, fixture_bytes

from vexalibi.cache import SQLiteCache
from vexalibi.models.audit import FetchStatus
from vexalibi.models.vex import ProviderId
from vexalibi.providers.base import DEFAULT_CACHE_TTL_SECONDS
from vexalibi.providers.redhat import RedHatCSAFProvider
from vexalibi.providers.ubuntu import UbuntuOpenVEXProvider

UBUNTU_CVE = "CVE-2099-0001"
REDHAT_CVE = "CVE-2099-0004"


def _client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def _ubuntu_raw() -> bytes:
    return fixture_bytes(ProviderId.UBUNTU, UBUNTU_CVE)


def _put_ubuntu(cache: SQLiteCache, *, body: bytes | None = None, fetched_at: datetime = FETCHED_AT, etag: str | None = '"v1"', last_modified: str | None = "Mon, 21 Dec 2026 00:00:00 GMT", http_status: int = 200):
    provider = UbuntuOpenVEXProvider()
    return cache.put(
        ProviderId.UBUNTU,
        UBUNTU_CVE,
        url=provider.document_url(UBUNTU_CVE),
        http_status=http_status,
        body=body if body is not None else _ubuntu_raw(),
        etag=etag,
        last_modified=last_modified,
        content_type="application/json",
        fetched_at=fetched_at,
    )


# ---------------------------------------------------------------------------
# Caché SQLite
# ---------------------------------------------------------------------------


def test_cache_roundtrip_persists_all_columns(tmp_path):
    db_path = tmp_path / "cache.sqlite3"
    body = b'{"hello": "world"}'
    url = "https://example.test/vex.json"

    with SQLiteCache(db_path) as cache:
        assert cache.get(ProviderId.UBUNTU, UBUNTU_CVE) is None
        stored = cache.put(
            ProviderId.UBUNTU,
            UBUNTU_CVE,
            url=url,
            http_status=200,
            body=body,
            etag='"abc"',
            last_modified="Mon, 01 Jan 2026 00:00:00 GMT",
            content_type="application/json",
            fetched_at=datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc),
        )
        assert stored.content_sha256 == hashlib.sha256(body).hexdigest()
        loaded = cache.get(ProviderId.UBUNTU, UBUNTU_CVE)
        assert loaded == stored
        # La clave es (provider, cve): otro proveedor no colisiona.
        assert cache.get(ProviderId.REDHAT, UBUNTU_CVE) is None
        assert cache.get(ProviderId.UBUNTU, "CVE-2099-9999") is None

    with SQLiteCache(db_path) as reopened:
        loaded = reopened.get(ProviderId.UBUNTU, UBUNTU_CVE)
        assert loaded is not None
        assert loaded.provider is ProviderId.UBUNTU
        assert loaded.cve == UBUNTU_CVE
        assert loaded.url == url
        assert loaded.etag == '"abc"'
        assert loaded.last_modified == "Mon, 01 Jan 2026 00:00:00 GMT"
        assert loaded.fetched_at == datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
        assert loaded.http_status == 200
        assert loaded.content_type == "application/json"
        assert loaded.content_sha256 == hashlib.sha256(body).hexdigest()
        assert loaded.body == body

    connection = sqlite3.connect(db_path)
    try:
        columns = [
            (row[1], row[5])
            for row in connection.execute("PRAGMA table_info(provider_documents)")
        ]
    finally:
        connection.close()
    assert [name for name, _ in columns] == [
        "provider",
        "cve",
        "url",
        "etag",
        "last_modified",
        "fetched_at",
        "http_status",
        "content_type",
        "content_sha256",
        "body",
    ]
    # Clave primaria compuesta (provider, cve), en ese orden.
    assert sorted(name for name, pk in columns if pk) == ["cve", "provider"]
    assert [name for name, pk in columns if pk] == ["provider", "cve"]


def test_cache_creates_parent_directories_and_supports_memory(tmp_path):
    nested = tmp_path / "a" / "b" / "cache.sqlite3"
    with SQLiteCache(nested) as cache:
        _put_ubuntu(cache)
        assert cache.get(ProviderId.UBUNTU, UBUNTU_CVE) is not None
    assert nested.exists()

    with SQLiteCache(":memory:") as memory:
        _put_ubuntu(memory)
        record = memory.get(ProviderId.UBUNTU, UBUNTU_CVE)
        assert record is not None and record.body == _ubuntu_raw()


def test_cache_upsert_replaces_document_per_provider_and_cve(tmp_path):
    db_path = tmp_path / "cache.sqlite3"
    t0 = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
    t1 = datetime(2026, 1, 2, 12, 0, tzinfo=timezone.utc)
    t2 = datetime(2026, 1, 3, 12, 0, tzinfo=timezone.utc)

    with SQLiteCache(db_path) as cache:
        cache.put(
            ProviderId.UBUNTU,
            UBUNTU_CVE,
            url="https://example.test/v1.json",
            http_status=200,
            body=b"one",
            etag='"e1"',
            fetched_at=t0,
        )
        cache.put(
            ProviderId.UBUNTU,
            UBUNTU_CVE,
            url="https://example.test/v2.json",
            http_status=200,
            body=b"two",
            etag='"e2"',
            fetched_at=t1,
        )
        cache.put(
            ProviderId.REDHAT,
            UBUNTU_CVE,
            url="https://example.test/redhat.json",
            http_status=200,
            body=b"redhat",
            fetched_at=t1,
        )
        updated = cache.get(ProviderId.UBUNTU, UBUNTU_CVE)
        assert updated is not None
        assert updated.url == "https://example.test/v2.json"
        assert updated.body == b"two"
        assert updated.etag == '"e2"'
        assert updated.fetched_at == t1
        assert updated.content_sha256 == hashlib.sha256(b"two").hexdigest()
        assert updated.last_modified is None
        assert updated.content_type is None

        cache.touch(ProviderId.UBUNTU, UBUNTU_CVE, fetched_at=t2)
        touched = cache.get(ProviderId.UBUNTU, UBUNTU_CVE)
        assert touched is not None
        assert touched.fetched_at == t2
        assert touched.body == b"two"
        assert touched.etag == '"e2"'
        assert touched.url == "https://example.test/v2.json"

        # Tocar una clave inexistente no crea filas ni falla.
        cache.touch(ProviderId.REDHAT, "CVE-2099-9999", fetched_at=t2)

    connection = sqlite3.connect(db_path)
    try:
        count = connection.execute("SELECT COUNT(*) FROM provider_documents").fetchone()[0]
        keys = sorted(
            connection.execute("SELECT provider, cve FROM provider_documents").fetchall()
        )
    finally:
        connection.close()
    assert count == 2
    assert keys == [("redhat", UBUNTU_CVE), ("ubuntu", UBUNTU_CVE)]


def test_cache_normalizes_naive_and_non_utc_datetimes(tmp_path):
    naive = datetime(2026, 5, 1, 10, 30)
    offset = timezone(timedelta(hours=2))
    aware = datetime(2026, 5, 1, 12, 30, tzinfo=offset)

    with SQLiteCache(tmp_path / "cache.sqlite3") as cache:
        stored = cache.put(
            ProviderId.UBUNTU,
            "CVE-2099-0001",
            url="https://example.test/a.json",
            http_status=200,
            body=b"a",
            fetched_at=naive,
        )
        assert stored.fetched_at == datetime(2026, 5, 1, 10, 30, tzinfo=timezone.utc)
        assert stored.fetched_at.tzinfo is timezone.utc

        loaded = cache.get(ProviderId.UBUNTU, "CVE-2099-0001")
        assert loaded is not None
        assert loaded.fetched_at == datetime(2026, 5, 1, 10, 30, tzinfo=timezone.utc)

        cache.put(
            ProviderId.REDHAT,
            "CVE-2099-0001",
            url="https://example.test/b.json",
            http_status=200,
            body=b"b",
            fetched_at=aware,
        )
        other = cache.get(ProviderId.REDHAT, "CVE-2099-0001")
        assert other is not None
        assert other.fetched_at == datetime(2026, 5, 1, 10, 30, tzinfo=timezone.utc)


# ---------------------------------------------------------------------------
# Descarga y revalidación HTTP
# ---------------------------------------------------------------------------


def test_fetch_downloads_parses_and_caches_document(tmp_path):
    provider = UbuntuOpenVEXProvider()
    raw = _ubuntu_raw()
    url = provider.document_url(UBUNTU_CVE)
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        assert str(request.url) == url
        assert "if-none-match" not in request.headers
        return httpx.Response(
            200,
            content=raw,
            headers={
                "content-type": "application/json",
                "etag": '"v1"',
                "last-modified": "Mon, 21 Dec 2026 00:00:00 GMT",
            },
        )

    with SQLiteCache(tmp_path / "cache.sqlite3") as cache, _client(handler) as client:
        outcome = provider.fetch(UBUNTU_CVE, cache=cache, client=client, now=NOW)

        assert outcome.status is FetchStatus.OK
        assert outcome.provider is ProviderId.UBUNTU
        assert outcome.cve == UBUNTU_CVE
        assert outcome.message == "descargado"
        assert outcome.warning is None
        assert outcome.document_url == url
        document = outcome.document
        assert document is not None
        assert len(document.claims) == 2
        assert document.content_sha256 == hashlib.sha256(raw).hexdigest()
        assert document.retrieved_at == NOW

        record = cache.get(ProviderId.UBUNTU, UBUNTU_CVE)
        assert record is not None
        assert record.provider is ProviderId.UBUNTU
        assert record.cve == UBUNTU_CVE
        assert record.url == url
        assert record.etag == '"v1"'
        assert record.last_modified == "Mon, 21 Dec 2026 00:00:00 GMT"
        assert record.fetched_at == NOW
        assert record.http_status == 200
        assert record.content_type == "application/json"
        assert record.content_sha256 == hashlib.sha256(raw).hexdigest()
        assert record.body == raw
        assert len(requests) == 1
        assert cache.get(ProviderId.REDHAT, UBUNTU_CVE) is None

        # Con caché fresca no se llama al cliente HTTP.
        again = provider.fetch(
            UBUNTU_CVE,
            cache=cache,
            client=client,
            now=NOW + timedelta(hours=1),
        )
        assert again.status is FetchStatus.OK
        assert again.message == "desde caché"
        assert again.warning is None
        assert again.document is not None
        assert [c.claim_id for c in again.document.claims] == [
            c.claim_id for c in document.claims
        ]
        assert len(requests) == 1


def test_refresh_revalidates_with_validators_and_touches_cache_on_304(tmp_path):
    provider = UbuntuOpenVEXProvider()
    raw = _ubuntu_raw()
    later = NOW + timedelta(days=2)
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if len(requests) == 1:
            return httpx.Response(
                200,
                content=raw,
                headers={
                    "etag": '"v1"',
                    "last-modified": "Mon, 21 Dec 2026 00:00:00 GMT",
                },
            )
        assert request.headers.get("if-none-match") == '"v1"'
        assert (
            request.headers.get("if-modified-since")
            == "Mon, 21 Dec 2026 00:00:00 GMT"
        )
        return httpx.Response(304)

    with SQLiteCache(tmp_path / "cache.sqlite3") as cache, _client(handler) as client:
        first = provider.fetch(UBUNTU_CVE, cache=cache, client=client, now=NOW)
        assert first.status is FetchStatus.OK
        assert len(requests) == 1

        refreshed = provider.fetch(
            UBUNTU_CVE,
            cache=cache,
            client=client,
            refresh=True,
            now=later,
        )

        assert refreshed.status is FetchStatus.OK
        assert refreshed.message == "sin cambios (HTTP 304)"
        assert refreshed.warning is None
        assert refreshed.document is not None
        assert len(refreshed.document.claims) == 2
        assert len(requests) == 2

        record = cache.get(ProviderId.UBUNTU, UBUNTU_CVE)
        assert record is not None
        assert record.fetched_at == later
        assert record.body == raw
        assert record.etag == '"v1"'
        assert record.last_modified == "Mon, 21 Dec 2026 00:00:00 GMT"


def test_stale_cache_revalidates_and_replaces_document_on_200(tmp_path):
    provider = UbuntuOpenVEXProvider()
    old_raw = _ubuntu_raw()
    payload = json.loads(old_raw)
    payload["statements"][0]["impact_statement"] = "Updated explanation."
    new_raw = json.dumps(payload).encode("utf-8")
    later = NOW + timedelta(seconds=DEFAULT_CACHE_TTL_SECONDS + 1)
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if len(requests) == 1:
            return httpx.Response(200, content=old_raw, headers={"etag": '"v1"'})
        assert request.headers.get("if-none-match") == '"v1"'
        # Sin Last-Modified previo no se envía If-Modified-Since.
        assert "if-modified-since" not in request.headers
        return httpx.Response(200, content=new_raw, headers={"etag": '"v2"'})

    with SQLiteCache(tmp_path / "cache.sqlite3") as cache, _client(handler) as client:
        first = provider.fetch(UBUNTU_CVE, cache=cache, client=client, now=NOW)
        assert first.status is FetchStatus.OK
        assert first.document is not None
        assert first.document.claims[0].impact_statements == []

        refreshed = provider.fetch(UBUNTU_CVE, cache=cache, client=client, now=later)

        assert refreshed.status is FetchStatus.OK
        assert refreshed.message == "descargado"
        assert refreshed.document is not None
        assert refreshed.document.claims[0].impact_statements == [
            "Updated explanation."
        ]
        # La copia previa queda disponible para detectar declaraciones retiradas.
        assert refreshed.previous_document is not None
        assert refreshed.previous_document.claims[0].impact_statements == []
        assert refreshed.previous_document.content_sha256 == hashlib.sha256(
            old_raw
        ).hexdigest()
        assert len(requests) == 2
        record = cache.get(ProviderId.UBUNTU, UBUNTU_CVE)
        assert record is not None
        assert record.body == new_raw
        assert record.etag == '"v2"'
        assert record.last_modified is None
        assert record.fetched_at == later
        assert record.content_sha256 == hashlib.sha256(new_raw).hexdigest()


def test_fresh_cache_is_used_without_http_client(tmp_path):
    provider = UbuntuOpenVEXProvider()

    with SQLiteCache(tmp_path / "cache.sqlite3") as cache:
        _put_ubuntu(cache, fetched_at=NOW)

        outcome = provider.fetch(
            UBUNTU_CVE,
            cache=cache,
            client=None,
            now=NOW + timedelta(hours=1),
        )

    assert outcome.status is FetchStatus.OK
    assert outcome.message == "desde caché"
    assert outcome.warning is None
    assert outcome.document is not None
    assert len(outcome.document.claims) == 2


def test_stale_cache_without_http_client_warns_and_uses_cached_copy(tmp_path):
    provider = UbuntuOpenVEXProvider()
    later = NOW + timedelta(days=2)

    with SQLiteCache(tmp_path / "cache.sqlite3") as cache:
        _put_ubuntu(cache, fetched_at=NOW)

        outcome = provider.fetch(UBUNTU_CVE, cache=cache, client=None, now=later)

        record = cache.get(ProviderId.UBUNTU, UBUNTU_CVE)
        assert record is not None
        assert record.fetched_at == NOW

    assert outcome.status is FetchStatus.OK
    assert outcome.message == "sin cliente HTTP; se usó la copia en caché"
    assert outcome.document is not None
    assert len(outcome.document.claims) == 2
    assert outcome.warning is not None
    assert "Ubuntu" in outcome.warning
    assert UBUNTU_CVE in outcome.warning
    assert "no hay cliente HTTP" in outcome.warning
    assert "caché" in outcome.warning


def test_missing_cache_without_http_client_is_an_error(tmp_path):
    provider = UbuntuOpenVEXProvider()
    url = provider.document_url(UBUNTU_CVE)

    with SQLiteCache(tmp_path / "cache.sqlite3") as cache:
        outcome = provider.fetch(
            UBUNTU_CVE, cache=cache, client=None, offline=False, now=NOW
        )

    assert outcome.status is FetchStatus.ERROR
    assert outcome.message == "no hay cliente HTTP disponible"
    assert outcome.document_url == url
    assert outcome.document is None
    assert outcome.warning is None


def test_network_error_falls_back_to_stale_cache(tmp_path):
    provider = UbuntuOpenVEXProvider()
    later = NOW + timedelta(days=2)
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        raise httpx.ConnectError("connection refused", request=request)

    with SQLiteCache(tmp_path / "cache.sqlite3") as cache:
        _put_ubuntu(cache, fetched_at=NOW)
        with _client(handler) as client:
            outcome = provider.fetch(UBUNTU_CVE, cache=cache, client=client, now=later)
        record = cache.get(ProviderId.UBUNTU, UBUNTU_CVE)

    assert len(seen) == 1
    assert outcome.status is FetchStatus.OK
    assert outcome.message == "se usó la copia en caché tras un fallo de actualización"
    assert outcome.document is not None
    assert len(outcome.document.claims) == 2
    assert outcome.warning is not None
    assert "error de red" in outcome.warning
    assert "connection refused" in outcome.warning
    assert "se usó la copia en caché" in outcome.warning
    assert record is not None and record.fetched_at == NOW


def test_network_error_without_cache_returns_error(tmp_path):
    provider = UbuntuOpenVEXProvider()
    url = provider.document_url(UBUNTU_CVE)

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("timed out", request=request)

    with SQLiteCache(tmp_path / "cache.sqlite3") as cache, _client(handler) as client:
        outcome = provider.fetch(UBUNTU_CVE, cache=cache, client=client, now=NOW)

        assert cache.get(ProviderId.UBUNTU, UBUNTU_CVE) is None

    assert outcome.status is FetchStatus.ERROR
    assert outcome.document_url == url
    assert outcome.document is None
    assert outcome.message is not None
    assert "error de red al consultar" in outcome.message
    assert url in outcome.message
    assert "timed out" in outcome.message


def test_http_error_falls_back_to_stale_cache(tmp_path):
    provider = UbuntuOpenVEXProvider()
    later = NOW + timedelta(days=2)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="internal error")

    with SQLiteCache(tmp_path / "cache.sqlite3") as cache:
        _put_ubuntu(cache, fetched_at=NOW)
        with _client(handler) as client:
            outcome = provider.fetch(UBUNTU_CVE, cache=cache, client=client, now=later)
        record = cache.get(ProviderId.UBUNTU, UBUNTU_CVE)

    assert outcome.status is FetchStatus.OK
    assert outcome.message == "se usó la copia en caché tras un fallo de actualización"
    assert outcome.document is not None
    assert outcome.warning is not None
    assert "HTTP 500" in outcome.warning
    assert "Ubuntu" in outcome.warning
    assert "se usó la copia en caché" in outcome.warning
    assert record is not None and record.fetched_at == NOW


def test_http_error_without_cache_returns_error(tmp_path):
    provider = UbuntuOpenVEXProvider()
    url = provider.document_url(UBUNTU_CVE)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="unavailable")

    with SQLiteCache(tmp_path / "cache.sqlite3") as cache, _client(handler) as client:
        outcome = provider.fetch(UBUNTU_CVE, cache=cache, client=client, now=NOW)

        assert cache.get(ProviderId.UBUNTU, UBUNTU_CVE) is None

    assert outcome.status is FetchStatus.ERROR
    assert outcome.document_url == url
    assert outcome.document is None
    assert outcome.message == f"HTTP 503 al consultar {url}"
    assert outcome.warning is None


def test_unchanged_200_download_has_no_previous_document(tmp_path):
    provider = UbuntuOpenVEXProvider()
    raw = _ubuntu_raw()
    later = NOW + timedelta(days=2)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=raw, headers={"etag": '"same"'})

    with SQLiteCache(tmp_path / "cache.sqlite3") as cache:
        _put_ubuntu(cache, body=raw, fetched_at=NOW)
        with _client(handler) as client:
            outcome = provider.fetch(UBUNTU_CVE, cache=cache, client=client, now=later)

    assert outcome.status is FetchStatus.OK
    assert outcome.document is not None
    assert outcome.previous_document is None


def test_http_404_after_cached_200_returns_previous_and_invalidates_cache(tmp_path):
    provider = UbuntuOpenVEXProvider()
    later = NOW + timedelta(days=2)
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(404, text="not found")

    with SQLiteCache(tmp_path / "cache.sqlite3") as cache, _client(handler) as client:
        _put_ubuntu(cache, fetched_at=NOW)
        first = provider.fetch(UBUNTU_CVE, cache=cache, client=client, now=later)
        assert cache.get(ProviderId.UBUNTU, UBUNTU_CVE) is None

        second = provider.fetch(UBUNTU_CVE, cache=cache, client=client, now=later)

    assert calls == 2
    assert first.status is FetchStatus.NOT_FOUND
    assert first.document is None
    assert first.message == "documento no publicado (HTTP 404)"
    assert first.warning is None
    assert first.previous_document is not None
    assert len(first.previous_document.claims) == 2

    assert second.status is FetchStatus.NOT_FOUND
    assert second.document is None
    assert second.previous_document is None


def test_cache_delete_removes_only_requested_entry(tmp_path):
    with SQLiteCache(tmp_path / "cache.sqlite3") as cache:
        _put_ubuntu(cache)
        cache.put(
            ProviderId.REDHAT,
            UBUNTU_CVE,
            url="https://example.test/redhat.json",
            http_status=200,
            body=b"{}",
            fetched_at=FETCHED_AT,
        )

        cache.delete(ProviderId.UBUNTU, UBUNTU_CVE)

        assert cache.get(ProviderId.UBUNTU, UBUNTU_CVE) is None
        assert cache.get(ProviderId.REDHAT, UBUNTU_CVE) is not None
        # Borrar una clave inexistente no falla.
        cache.delete(ProviderId.UBUNTU, "CVE-2099-9999")


def test_http_404_returns_not_found_and_is_not_cached(tmp_path):
    provider = UbuntuOpenVEXProvider()
    url = provider.document_url(UBUNTU_CVE)
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(404, text="not found")

    with SQLiteCache(tmp_path / "cache.sqlite3") as cache, _client(handler) as client:
        outcome = provider.fetch(UBUNTU_CVE, cache=cache, client=client, now=NOW)

        assert cache.get(ProviderId.UBUNTU, UBUNTU_CVE) is None

    assert calls == 1
    assert outcome.status is FetchStatus.NOT_FOUND
    assert outcome.message == "documento no publicado (HTTP 404)"
    assert outcome.document_url == url
    assert outcome.document is None
    assert outcome.warning is None


def test_invalid_downloaded_document_is_not_cached(tmp_path):
    provider = UbuntuOpenVEXProvider()
    url = provider.document_url(UBUNTU_CVE)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"{no es json", headers={"etag": '"bad"'})

    with SQLiteCache(tmp_path / "cache.sqlite3") as cache, _client(handler) as client:
        outcome = provider.fetch(UBUNTU_CVE, cache=cache, client=client, now=NOW)

        assert cache.get(ProviderId.UBUNTU, UBUNTU_CVE) is None

    assert outcome.status is FetchStatus.ERROR
    assert outcome.document_url == url
    assert outcome.document is None
    assert outcome.message is not None
    assert "documento inválido" in outcome.message
    assert "JSON OpenVEX inválido" in outcome.message
    assert outcome.warning is None


def test_invalid_download_falls_back_to_stale_valid_cache(tmp_path):
    provider = UbuntuOpenVEXProvider()
    raw = _ubuntu_raw()
    later = NOW + timedelta(days=2)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"{no es json")

    with SQLiteCache(tmp_path / "cache.sqlite3") as cache:
        _put_ubuntu(cache, body=raw, fetched_at=NOW)
        with _client(handler) as client:
            outcome = provider.fetch(UBUNTU_CVE, cache=cache, client=client, now=later)
        record = cache.get(ProviderId.UBUNTU, UBUNTU_CVE)

    assert outcome.status is FetchStatus.OK
    assert outcome.message == "se usó la copia en caché tras un fallo de actualización"
    assert outcome.document is not None
    assert len(outcome.document.claims) == 2
    assert outcome.warning is not None
    assert "documento inválido" in outcome.warning
    assert "se usó la copia en caché" in outcome.warning
    assert record is not None
    assert record.body == raw
    assert record.fetched_at == NOW


def test_offline_uses_cached_document_without_calling_network(tmp_path):
    provider = UbuntuOpenVEXProvider()

    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("el modo offline no debe llamar a la red")

    with SQLiteCache(tmp_path / "cache.sqlite3") as cache:
        _put_ubuntu(cache, fetched_at=FETCHED_AT)
        with _client(handler) as client:
            outcome = provider.fetch(
                UBUNTU_CVE, cache=cache, client=client, offline=True, now=NOW
            )

    assert outcome.status is FetchStatus.OK
    assert outcome.message == "desde caché (offline)"
    assert outcome.warning is None
    assert outcome.document is not None
    assert len(outcome.document.claims) == 2


def test_offline_without_cache_returns_not_found(tmp_path):
    provider = UbuntuOpenVEXProvider()
    url = provider.document_url(UBUNTU_CVE)

    with SQLiteCache(tmp_path / "cache.sqlite3") as cache:
        outcome = provider.fetch(UBUNTU_CVE, cache=cache, offline=True, now=NOW)

    assert outcome.status is FetchStatus.NOT_FOUND
    assert outcome.message == "sin documento en caché (modo offline)"
    assert outcome.document_url == url
    assert outcome.document is None


def test_offline_ignores_cached_non_200_status(tmp_path):
    provider = UbuntuOpenVEXProvider()

    with SQLiteCache(tmp_path / "cache.sqlite3") as cache:
        _put_ubuntu(cache, http_status=500, body=b"error")
        outcome = provider.fetch(UBUNTU_CVE, cache=cache, offline=True, now=NOW)

    assert outcome.status is FetchStatus.NOT_FOUND
    assert outcome.message == "sin documento en caché (modo offline)"


def test_offline_with_invalid_cached_document_returns_error(tmp_path):
    provider = UbuntuOpenVEXProvider()
    url = provider.document_url(UBUNTU_CVE)

    with SQLiteCache(tmp_path / "cache.sqlite3") as cache:
        _put_ubuntu(cache, body=b"{no es json")
        outcome = provider.fetch(UBUNTU_CVE, cache=cache, offline=True, now=NOW)

    assert outcome.status is FetchStatus.ERROR
    assert outcome.document_url == url
    assert outcome.document is None
    assert outcome.message is not None
    assert "documento en caché inválido" in outcome.message


def test_redhat_provider_fetch_and_cache_with_mock_transport(tmp_path):
    provider = RedHatCSAFProvider()
    raw = fixture_bytes(ProviderId.REDHAT, REDHAT_CVE)
    url = provider.document_url(REDHAT_CVE)
    seen_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        return httpx.Response(200, content=raw, headers={"etag": '"rh-v1"'})

    with SQLiteCache(tmp_path / "cache.sqlite3") as cache, _client(handler) as client:
        outcome = provider.fetch(REDHAT_CVE, cache=cache, client=client, now=NOW)

        record = cache.get(ProviderId.REDHAT, REDHAT_CVE)
        assert cache.get(ProviderId.UBUNTU, REDHAT_CVE) is None

    assert seen_urls == [url]
    assert outcome.status is FetchStatus.OK
    assert outcome.document is not None
    assert outcome.document.provider is ProviderId.REDHAT
    assert len(outcome.document.claims) == 1
    assert outcome.document.claims[0].status.value == "not_affected"
    assert record is not None
    assert record.etag == '"rh-v1"'
    assert record.body == raw
    assert record.url == url


def _put_redhat(cache: SQLiteCache, cve: str, raw: bytes, *, fetched_at: datetime) -> None:
    provider = RedHatCSAFProvider()
    cache.put(
        ProviderId.REDHAT,
        cve,
        url=provider.document_url(cve),
        http_status=200,
        body=raw,
        content_type="application/json",
        fetched_at=fetched_at,
    )


def test_redhat_404_after_cache_uses_deletions_csv_evidence(tmp_path):
    provider = RedHatCSAFProvider()
    cve = "CVE-2099-0009"
    raw = fixture_bytes(ProviderId.REDHAT, cve)
    doc_url = provider.document_url(cve)
    deletions_url = provider.deletions_url()
    feed = (
        b'"2099/cve-2099-0011.json","2026-12-30T18:00:00+00:00"\n'
        b'"2099/cve-2099-0009.json","2026-12-30T17:12:06+00:00"\n'
    )
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if str(request.url) == deletions_url:
            return httpx.Response(200, content=feed, headers={"content-type": "text/csv"})
        assert str(request.url) == doc_url
        return httpx.Response(404)

    with SQLiteCache(tmp_path / "cache.sqlite3") as cache, _client(handler) as client:
        _put_redhat(cache, cve, raw, fetched_at=NOW - timedelta(days=2))
        outcome = provider.fetch(cve, cache=cache, client=client, now=NOW)

        assert cache.get(ProviderId.REDHAT, cve) is None

    assert seen == [doc_url, deletions_url]
    assert outcome.status is FetchStatus.NOT_FOUND
    assert outcome.previous_document is not None
    assert outcome.unavailable_value == "deleted"
    assert outcome.unavailable_detail == "2026-12-30T17:12:06+00:00"


def test_redhat_404_feed_failure_falls_back_to_http_404(tmp_path):
    provider = RedHatCSAFProvider()
    cve = "CVE-2099-0009"
    raw = fixture_bytes(ProviderId.REDHAT, cve)

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == provider.deletions_url():
            return httpx.Response(503)
        return httpx.Response(404)

    with SQLiteCache(tmp_path / "cache.sqlite3") as cache, _client(handler) as client:
        _put_redhat(cache, cve, raw, fetched_at=NOW - timedelta(days=2))
        outcome = provider.fetch(cve, cache=cache, client=client, now=NOW)

    assert outcome.status is FetchStatus.NOT_FOUND
    assert outcome.previous_document is not None
    assert outcome.unavailable_value == "http_404"
    assert outcome.unavailable_detail is None


def test_redhat_404_missing_from_deletions_csv_falls_back_to_http_404(tmp_path):
    provider = RedHatCSAFProvider()
    cve = "CVE-2099-0009"
    raw = fixture_bytes(ProviderId.REDHAT, cve)

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == provider.deletions_url():
            return httpx.Response(
                200,
                content=b'"2099/cve-2099-0011.json","2026-12-30T18:00:00+00:00"\n',
            )
        return httpx.Response(404)

    with SQLiteCache(tmp_path / "cache.sqlite3") as cache, _client(handler) as client:
        _put_redhat(cache, cve, raw, fetched_at=NOW - timedelta(days=2))
        outcome = provider.fetch(cve, cache=cache, client=client, now=NOW)

    assert outcome.status is FetchStatus.NOT_FOUND
    assert outcome.unavailable_value == "http_404"
    assert outcome.unavailable_detail is None


def test_redhat_deletions_feed_is_reused_within_provider_instance(tmp_path):
    provider = RedHatCSAFProvider()
    feed = (
        b'"2099/cve-2099-0009.json","2026-12-30T17:12:06+00:00"\n'
        b'"2099/cve-2099-0011.json","2026-12-30T18:00:00+00:00"\n'
    )
    feed_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal feed_calls
        if str(request.url) == provider.deletions_url():
            feed_calls += 1
            return httpx.Response(200, content=feed)
        return httpx.Response(404)

    base_raw = fixture_bytes(ProviderId.REDHAT, "CVE-2099-0009")
    second_raw = base_raw.replace(b"CVE-2099-0009", b"CVE-2099-0011")

    with SQLiteCache(tmp_path / "cache.sqlite3") as cache, _client(handler) as client:
        _put_redhat(
            cache,
            "CVE-2099-0009",
            base_raw,
            fetched_at=NOW - timedelta(days=2),
        )
        _put_redhat(
            cache,
            "CVE-2099-0011",
            second_raw,
            fetched_at=NOW - timedelta(days=2),
        )
        first = provider.fetch(
            "CVE-2099-0009", cache=cache, client=client, now=NOW
        )
        second = provider.fetch(
            "CVE-2099-0011", cache=cache, client=client, now=NOW
        )

    assert feed_calls == 1
    assert first.unavailable_value == "deleted"
    assert first.unavailable_detail == "2026-12-30T17:12:06+00:00"
    assert second.unavailable_value == "deleted"
    assert second.unavailable_detail == "2026-12-30T18:00:00+00:00"


def test_redhat_404_without_previous_cache_does_not_fetch_deletions_csv(tmp_path):
    provider = RedHatCSAFProvider()
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(404)

    with SQLiteCache(tmp_path / "cache.sqlite3") as cache, _client(handler) as client:
        outcome = provider.fetch(
            "CVE-2099-0009", cache=cache, client=client, now=NOW
        )

    assert seen == [provider.document_url("CVE-2099-0009")]
    assert outcome.status is FetchStatus.NOT_FOUND
    assert outcome.previous_document is None
    assert outcome.unavailable_value == "http_404"


def test_redhat_csaf_withdrawn_returns_withdrawn_and_invalidates_cache(tmp_path):
    provider = RedHatCSAFProvider()
    cve = "CVE-2099-0010"
    old_raw = fixture_bytes(ProviderId.REDHAT, cve)
    withdrawn_raw = fixture_bytes(ProviderId.REDHAT, "CVE-2099-0010-withdrawn")
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(
            200,
            content=withdrawn_raw,
            headers={"content-type": "application/json"},
        )

    with SQLiteCache(tmp_path / "cache.sqlite3") as cache, _client(handler) as client:
        _put_redhat(cache, cve, old_raw, fetched_at=NOW - timedelta(days=2))
        outcome = provider.fetch(cve, cache=cache, client=client, now=NOW)

        assert cache.get(ProviderId.REDHAT, cve) is None

    assert seen == [provider.document_url(cve)]
    assert outcome.status is FetchStatus.WITHDRAWN
    assert outcome.document is None
    assert outcome.message == "documento retirado (csaf_withdrawn)"
    assert outcome.previous_document is not None
    assert len(outcome.previous_document.claims) == 1
    assert outcome.unavailable_value == "withdrawn"
    assert outcome.unavailable_detail is not None
    assert "withdrawn" in outcome.unavailable_detail


def test_redhat_csaf_withdrawn_without_previous_cache_is_withdrawn(tmp_path):
    provider = RedHatCSAFProvider()
    cve = "CVE-2099-0010"
    withdrawn_raw = fixture_bytes(ProviderId.REDHAT, "CVE-2099-0010-withdrawn")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=withdrawn_raw)

    with SQLiteCache(tmp_path / "cache.sqlite3") as cache, _client(handler) as client:
        outcome = provider.fetch(cve, cache=cache, client=client, now=NOW)

        assert cache.get(ProviderId.REDHAT, cve) is None

    assert outcome.status is FetchStatus.WITHDRAWN
    assert outcome.previous_document is None
    assert outcome.unavailable_value == "withdrawn"
