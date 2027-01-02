"""Interfaz base de proveedores VEX: descarga, caché y parseo."""

from __future__ import annotations

import hashlib
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone

import httpx

from vexalibi.cache import CacheRecord, SQLiteCache
from vexalibi.models.audit import FetchStatus
from vexalibi.models.vex import ProviderDocument, ProviderId, VexFormat

DEFAULT_CACHE_TTL_SECONDS = 24 * 60 * 60


class ProviderParseError(ValueError):
    """El documento descargado no cumple el formato esperado."""


@dataclass(frozen=True)
class FetchOutcome:
    provider: ProviderId
    cve: str
    status: FetchStatus
    document: ProviderDocument | None = None
    document_url: str | None = None
    message: str | None = None
    warning: str | None = None
    # Copia previa en caché cuando la descarga cambió el contenido (HTTP 200)
    # o cuando el documento dejó de publicarse (HTTP 404/retirado). No sustituye
    # al documento vigente: se usa para detectar declaraciones retiradas.
    previous_document: ProviderDocument | None = None
    # Valor y detalle para la evidencia de retirada cuando el documento ya no
    # está disponible: ``http_404``, ``deleted`` (deletions.csv) o ``withdrawn``
    # (perfil CSAF 2.1 csaf_withdrawn).
    unavailable_value: str | None = None
    unavailable_detail: str | None = None


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def make_claim_id(
    *,
    provider: ProviderId,
    content_sha256: str,
    cve: str,
    product_id: str,
    status: str,
    raw_pointer: str,
) -> str:
    raw = "|".join(
        (str(provider), content_sha256, cve, product_id, status, raw_pointer)
    )
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    return f"{provider}:{digest}"


class VexProvider(ABC):
    """Proveedor de un catálogo VEX concreto.

    La descarga y la caché son comunes; cada subclase define la URL oficial y
    el parser de su formato.
    """

    provider_id: ProviderId
    vex_format: VexFormat
    display_name: str

    @abstractmethod
    def document_url(self, cve: str) -> str:
        """URL oficial del documento para el CVE."""

    @abstractmethod
    def parse_document(
        self,
        *,
        cve: str,
        url: str,
        raw: bytes,
        retrieved_at: datetime,
        content_sha256: str,
    ) -> ProviderDocument:
        """Convierte el JSON crudo en declaraciones normalizadas."""

    def _not_found_evidence(
        self,
        cve: str,
        *,
        client: httpx.Client,
        now: datetime,
    ) -> tuple[str | None, str | None]:
        """Clasifica un HTTP 404 cuando existe una copia previa válida.

        Devuelve ``(valor, detalle)`` para la evidencia de retirada, o
        ``(None, None)`` para conservar el valor genérico ``http_404``.
        """

        return None, None

    def fetch(
        self,
        cve: str,
        *,
        cache: SQLiteCache,
        client: httpx.Client | None = None,
        offline: bool = False,
        refresh: bool = False,
        ttl_seconds: int = DEFAULT_CACHE_TTL_SECONDS,
        now: datetime | None = None,
    ) -> FetchOutcome:
        """Obtiene el documento desde caché o desde el catálogo oficial."""

        url = self.document_url(cve)
        current = now or _utcnow()
        entry = cache.get(self.provider_id, cve)

        if offline:
            if entry is None or entry.http_status != 200:
                return FetchOutcome(
                    provider=self.provider_id,
                    cve=cve,
                    status=FetchStatus.NOT_FOUND,
                    document_url=url,
                    message="sin documento en caché (modo offline)",
                )
            return self._outcome_from_entry(entry, message="desde caché (offline)")

        is_fresh = (
            entry is not None
            and entry.http_status == 200
            and (current - entry.fetched_at).total_seconds() < ttl_seconds
        )
        if is_fresh and not refresh:
            return self._outcome_from_entry(entry, message="desde caché")

        headers: dict[str, str] = {}
        if entry is not None and entry.http_status == 200:
            if entry.etag:
                headers["If-None-Match"] = entry.etag
            if entry.last_modified:
                headers["If-Modified-Since"] = entry.last_modified

        if client is None:
            if entry is not None and entry.http_status == 200:
                return self._outcome_from_entry(
                    entry,
                    message="sin cliente HTTP; se usó la copia en caché",
                    warning=(
                        f"{self.display_name}: no hay cliente HTTP disponible para "
                        f"{cve}; se usó la copia en caché."
                    ),
                )
            return FetchOutcome(
                provider=self.provider_id,
                cve=cve,
                status=FetchStatus.ERROR,
                document_url=url,
                message="no hay cliente HTTP disponible",
            )

        try:
            response = client.get(url, headers=headers)
        except httpx.HTTPError as exc:
            return self._fallback_or_error(
                entry,
                cve=cve,
                url=url,
                reason=f"error de red al consultar {url}: {exc}",
            )

        if response.status_code == 304 and entry is not None:
            cache.touch(self.provider_id, cve, fetched_at=current)
            touched = cache.get(self.provider_id, cve) or entry
            return self._outcome_from_entry(touched, message="sin cambios (HTTP 304)")

        if response.status_code == 404:
            previous_document: ProviderDocument | None = None
            unavailable_value = "http_404"
            unavailable_detail: str | None = None
            if entry is not None and entry.http_status == 200:
                previous_document = self._previous_document_from_entry(entry)
                if previous_document is not None:
                    override_value, override_detail = self._not_found_evidence(
                        cve, client=client, now=current
                    )
                    if override_value is not None:
                        unavailable_value = override_value
                        unavailable_detail = override_detail
                # Un documento retirado no debe seguir sirviéndose desde caché
                # en ejecuciones posteriores.
                cache.delete(self.provider_id, cve)
            elif entry is not None:
                cache.delete(self.provider_id, cve)
            return FetchOutcome(
                provider=self.provider_id,
                cve=cve,
                status=FetchStatus.NOT_FOUND,
                document_url=url,
                message="documento no publicado (HTTP 404)",
                previous_document=previous_document,
                unavailable_value=unavailable_value,
                unavailable_detail=unavailable_detail,
            )

        if response.status_code >= 400:
            return self._fallback_or_error(
                entry,
                cve=cve,
                url=url,
                reason=f"HTTP {response.status_code} al consultar {url}",
            )

        body = response.content
        digest = hashlib.sha256(body).hexdigest()
        try:
            document = self.parse_document(
                cve=cve,
                url=url,
                raw=body,
                retrieved_at=current,
                content_sha256=digest,
            )
        except ProviderParseError as exc:
            return self._fallback_or_error(
                entry,
                cve=cve,
                url=url,
                reason=f"documento inválido para {cve} en {url}: {exc}",
            )

        if document.withdrawn:
            previous_document = None
            if entry is not None and entry.http_status == 200:
                previous_document = self._previous_document_from_entry(entry)
            # Un documento retirado no se cachea ni debe seguir sirviéndose
            # desde una copia anterior.
            if entry is not None:
                cache.delete(self.provider_id, cve)
            return FetchOutcome(
                provider=self.provider_id,
                cve=cve,
                status=FetchStatus.WITHDRAWN,
                document_url=url,
                message="documento retirado (csaf_withdrawn)",
                previous_document=previous_document,
                unavailable_value="withdrawn",
                unavailable_detail=document.withdrawal_reason,
            )

        previous_document: ProviderDocument | None = None
        if (
            entry is not None
            and entry.http_status == 200
            and entry.content_sha256 != digest
        ):
            previous_document = self._previous_document_from_entry(entry)

        cache.put(
            self.provider_id,
            cve,
            url=url,
            http_status=response.status_code,
            body=body,
            etag=response.headers.get("etag"),
            last_modified=response.headers.get("last-modified"),
            content_type=response.headers.get("content-type"),
            fetched_at=current,
        )
        return FetchOutcome(
            provider=self.provider_id,
            cve=cve,
            status=FetchStatus.OK,
            document=document,
            document_url=url,
            message="descargado",
            previous_document=previous_document,
        )

    def _previous_document_from_entry(
        self, entry: CacheRecord
    ) -> ProviderDocument | None:
        """Parsea la copia previa de la caché para comparar versiones.

        Si la copia previa no se puede parsear no hay documento con el que
        comparar; la descarga actual sigue siendo válida.
        """

        try:
            return self.parse_document(
                cve=entry.cve,
                url=entry.url,
                raw=entry.body,
                retrieved_at=entry.fetched_at,
                content_sha256=entry.content_sha256,
            )
        except ProviderParseError:
            return None

    def _outcome_from_entry(
        self,
        entry: CacheRecord,
        *,
        message: str | None,
        warning: str | None = None,
    ) -> FetchOutcome:
        try:
            document = self.parse_document(
                cve=entry.cve,
                url=entry.url,
                raw=entry.body,
                retrieved_at=entry.fetched_at,
                content_sha256=entry.content_sha256,
            )
        except ProviderParseError as exc:
            return FetchOutcome(
                provider=self.provider_id,
                cve=entry.cve,
                status=FetchStatus.ERROR,
                document_url=entry.url,
                message=f"documento en caché inválido: {exc}",
            )
        return FetchOutcome(
            provider=self.provider_id,
            cve=entry.cve,
            status=FetchStatus.OK,
            document=document,
            document_url=entry.url,
            message=message,
            warning=warning,
        )

    def _fallback_or_error(
        self,
        entry: CacheRecord | None,
        *,
        cve: str,
        url: str,
        reason: str,
    ) -> FetchOutcome:
        if entry is not None and entry.http_status == 200:
            return self._outcome_from_entry(
                entry,
                message="se usó la copia en caché tras un fallo de actualización",
                warning=(
                    f"{self.display_name}: {reason}; se usó la copia en caché."
                ),
            )
        return FetchOutcome(
            provider=self.provider_id,
            cve=cve,
            status=FetchStatus.ERROR,
            document_url=url,
            message=reason,
        )
