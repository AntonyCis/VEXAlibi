"""Caché SQLite de documentos VEX crudos y validadores HTTP."""

from __future__ import annotations

import hashlib
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from vexalibi.models.vex import ProviderId


@dataclass(frozen=True)
class CacheRecord:
    provider: ProviderId
    cve: str
    url: str
    etag: str | None
    last_modified: str | None
    fetched_at: datetime
    http_status: int
    content_type: str | None
    content_sha256: str
    body: bytes


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


class SQLiteCache:
    """Almacén de documentos VEX por (proveedor, CVE).

    No almacena veredictos: las reglas siempre se recalculan desde los
    documentos.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).expanduser().resolve().parent.mkdir(
                parents=True, exist_ok=True
            )
        self._conn = sqlite3.connect(self.path)
        self._conn.row_factory = sqlite3.Row
        self._setup()

    def _setup(self) -> None:
        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS provider_documents (
                    provider TEXT NOT NULL,
                    cve TEXT NOT NULL,
                    url TEXT NOT NULL,
                    etag TEXT,
                    last_modified TEXT,
                    fetched_at TEXT NOT NULL,
                    http_status INTEGER NOT NULL,
                    content_type TEXT,
                    content_sha256 TEXT NOT NULL,
                    body BLOB NOT NULL,
                    PRIMARY KEY (provider, cve)
                )
                """
            )

    def __enter__(self) -> SQLiteCache:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def close(self) -> None:
        self._conn.close()

    def get(self, provider: ProviderId, cve: str) -> CacheRecord | None:
        row = self._conn.execute(
            "SELECT * FROM provider_documents WHERE provider = ? AND cve = ?",
            (str(provider), cve),
        ).fetchone()
        if row is None:
            return None
        return CacheRecord(
            provider=ProviderId(row["provider"]),
            cve=row["cve"],
            url=row["url"],
            etag=row["etag"],
            last_modified=row["last_modified"],
            fetched_at=_as_utc(datetime.fromisoformat(row["fetched_at"])),
            http_status=int(row["http_status"]),
            content_type=row["content_type"],
            content_sha256=row["content_sha256"],
            body=bytes(row["body"]),
        )

    def put(
        self,
        provider: ProviderId,
        cve: str,
        *,
        url: str,
        http_status: int,
        body: bytes,
        etag: str | None = None,
        last_modified: str | None = None,
        content_type: str | None = None,
        fetched_at: datetime | None = None,
    ) -> CacheRecord:
        when = _as_utc(fetched_at or datetime.now(timezone.utc))
        digest = hashlib.sha256(body).hexdigest()
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO provider_documents
                    (provider, cve, url, etag, last_modified, fetched_at,
                     http_status, content_type, content_sha256, body)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(provider, cve) DO UPDATE SET
                    url = excluded.url,
                    etag = excluded.etag,
                    last_modified = excluded.last_modified,
                    fetched_at = excluded.fetched_at,
                    http_status = excluded.http_status,
                    content_type = excluded.content_type,
                    content_sha256 = excluded.content_sha256,
                    body = excluded.body
                """,
                (
                    str(provider),
                    cve,
                    url,
                    etag,
                    last_modified,
                    when.isoformat(),
                    http_status,
                    content_type,
                    digest,
                    sqlite3.Binary(body),
                ),
            )
        return CacheRecord(
            provider=provider,
            cve=cve,
            url=url,
            etag=etag,
            last_modified=last_modified,
            fetched_at=when,
            http_status=http_status,
            content_type=content_type,
            content_sha256=digest,
            body=body,
        )

    def touch(
        self, provider: ProviderId, cve: str, *, fetched_at: datetime | None = None
    ) -> None:
        when = _as_utc(fetched_at or datetime.now(timezone.utc))
        with self._conn:
            self._conn.execute(
                "UPDATE provider_documents SET fetched_at = ? "
                "WHERE provider = ? AND cve = ?",
                (when.isoformat(), str(provider), cve),
            )

    def delete(self, provider: ProviderId, cve: str) -> None:
        """Elimina la entrada de caché de un documento (p. ej. tras un 404)."""

        with self._conn:
            self._conn.execute(
                "DELETE FROM provider_documents WHERE provider = ? AND cve = ?",
                (str(provider), cve),
            )
