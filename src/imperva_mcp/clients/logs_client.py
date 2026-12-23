"""Cliente de descarga de logs de Imperva (SIEM Logs, método "Imperva API"). Solo lectura.

Contrato: descargador oficial `imperva/incapsula-logs-downloader` (GET <URL>logs.index y
GET <URL><archivo>.log con autenticación básica). Validado con la cuenta real (2026-12-23).
"""

import asyncio
import re
import ssl
from collections.abc import Awaitable, Callable
from urllib.parse import urlparse

import httpx
import truststore

from imperva_mcp.config import Settings
from imperva_mcp.exceptions import (
    AccessDeniedError,
    ApiError,
    ApiTimeoutError,
    NotConfiguredError,
    OperationNotAllowedError,
    RateLimitedError,
)

_HOST = re.compile(r"^logs\d*\.incapsula\.com$")
_PATH = re.compile(r"^/\d+_\d+/?$")
LOG_NAME = re.compile(r"^\d+_\d+\.log$")
_MAX_BACKOFF = 30.0


class LogsClient:
    def __init__(
        self,
        settings: Settings,
        transport: httpx.AsyncBaseTransport | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        if not (settings.logs_url and settings.logs_api_id and settings.logs_api_key):
            raise NotConfiguredError("Faltan IMPERVA_LOGS_URL, IMPERVA_LOGS_API_ID o IMPERVA_LOGS_API_KEY")
        url = urlparse(settings.logs_url)
        if url.scheme != "https" or not _HOST.match(url.hostname or "") or not _PATH.match(url.path):
            raise OperationNotAllowedError("IMPERVA_LOGS_URL debe ser https://logsN.incapsula.com/<id>_<id>/")
        self._settings = settings
        self._sleep = sleep
        self._sem = asyncio.Semaphore(settings.max_concurrent_requests)
        self._http = httpx.AsyncClient(
            base_url=settings.logs_url.rstrip("/") + "/",
            auth=(settings.logs_api_id, settings.logs_api_key.get_secret_value()),
            timeout=settings.timeout_seconds,
            follow_redirects=False,
            # Almacén de certificados del sistema: en redes con inspección TLS corporativa el
            # almacén de Python no basta. La verificación sigue activa.
            verify=truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT),
            transport=transport,
        )

    async def aclose(self) -> None:
        await self._http.aclose()

    async def get_index(self) -> list[str]:
        text = (await self._get("logs.index")).decode("utf-8", "replace")
        return [n for n in (x.strip() for x in text.splitlines()) if LOG_NAME.match(n)]

    async def get_file(self, name: str) -> bytes:
        if not LOG_NAME.match(name):
            raise OperationNotAllowedError("Nombre de archivo de log no permitido")
        return await self._get(name)

    async def _get(self, path: str) -> bytes:
        retries = self._settings.max_retries
        for attempt in range(retries + 1):
            last = attempt == retries
            try:
                async with self._sem:
                    resp = await self._http.get(path)
            except httpx.TimeoutException as exc:
                if last:
                    raise ApiTimeoutError("Tiempo de espera agotado (logs)") from exc
                await self._sleep(min(2.0**attempt, _MAX_BACKOFF))
                continue
            except httpx.HTTPError as exc:
                raise ApiError(f"Error de red (logs): {type(exc).__name__}") from exc
            code = resp.status_code
            if code == 429 or code >= 500:
                if last:
                    if code == 429:
                        raise RateLimitedError("Límite de tasa del servidor de logs (HTTP 429)")
                    raise ApiError(f"Error del servidor de logs (HTTP {code})")
                await self._sleep(min(2.0**attempt, _MAX_BACKOFF))
                continue
            if code in (401, 403):
                raise AccessDeniedError(f"Acceso denegado al servidor de logs (HTTP {code})")
            if code == 404:
                raise ApiError("Archivo de log no encontrado (HTTP 404)")
            if code != 200:
                raise ApiError(f"Respuesta HTTP {code} del servidor de logs")
            return resp.content
        raise ApiError("Reintentos agotados (logs)")  # pragma: no cover
