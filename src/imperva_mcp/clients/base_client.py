"""Cliente HTTP base: solo lectura (allowlist), TLS verificado, reintentos y límites."""

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urlparse

import httpx

from imperva_mcp.config import Settings
from imperva_mcp.core.rate_limiter import RateLimiter
from imperva_mcp.exceptions import (
    AccessDeniedError,
    ApiError,
    ApiTimeoutError,
    OperationNotAllowedError,
    RateLimitedError,
)
from imperva_mcp.security.credentials import get_credentials
from imperva_mcp.security.sanitization import clean_text

ALLOWED_HOSTS = frozenset({"my.imperva.com", "api.imperva.com"})
# Consultas de solo lectura. Imperva usa POST para estas lecturas (ver docs/api_inventory.md).
ALLOWED_OPERATIONS = frozenset({("POST", "/api/visits/v1"), ("POST", "/api/stats/v1")})
_MAX_BACKOFF = 30.0


class BaseClient:
    def __init__(
        self,
        settings: Settings,
        transport: httpx.AsyncBaseTransport | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        parsed = urlparse(settings.base_url)
        if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
            raise OperationNotAllowedError("base_url debe ser https y un host oficial de Imperva")
        api_id, api_key = get_credentials(settings)  # lanza NotConfiguredError si faltan
        self._settings = settings
        self._sleep = sleep
        self._limiter = RateLimiter(settings.max_requests_per_minute, sleep=sleep)
        self._sem = asyncio.Semaphore(settings.max_concurrent_requests)
        self._http = httpx.AsyncClient(
            base_url=settings.base_url,
            headers={"x-API-Id": api_id, "x-API-Key": api_key},
            timeout=settings.timeout_seconds,
            follow_redirects=False,
            transport=transport,
        )

    async def aclose(self) -> None:
        await self._http.aclose()

    async def request(self, method: str, path: str, params: dict[str, Any]) -> dict[str, Any]:
        if (method.upper(), path) not in ALLOWED_OPERATIONS:
            raise OperationNotAllowedError(f"Operación no permitida: {method} {path}")
        clean = {k: v for k, v in params.items() if v is not None}
        retries = self._settings.max_retries
        for attempt in range(retries + 1):
            last = attempt == retries
            try:
                async with self._sem:
                    await self._limiter.acquire()
                    resp = await self._http.request(method, path, params=clean)
            except httpx.TimeoutException as exc:
                if last:
                    raise ApiTimeoutError("Tiempo de espera agotado") from exc
                await self._sleep(min(2.0**attempt, _MAX_BACKOFF))
                continue
            except httpx.HTTPError as exc:
                # No se incluye el mensaje original: podría contener la URL completa.
                raise ApiError(f"Error de red: {type(exc).__name__}") from exc
            if resp.status_code == 429 or resp.status_code >= 500:
                if last:
                    if resp.status_code == 429:
                        raise RateLimitedError("Límite de tasa de Imperva (HTTP 429)")
                    raise ApiError(f"Error del servidor (HTTP {resp.status_code})")
                await self._sleep(self._delay(resp, attempt))
                continue
            return self._parse(resp)
        raise ApiError("Reintentos agotados")  # pragma: no cover

    @staticmethod
    def _delay(resp: httpx.Response, attempt: int) -> float:
        retry_after = resp.headers.get("Retry-After", "")
        base = float(retry_after) if retry_after.isdigit() else 2.0**attempt
        return min(base, _MAX_BACKOFF)

    @staticmethod
    def _parse(resp: httpx.Response) -> dict[str, Any]:
        code = resp.status_code
        if code in (401, 403):
            raise AccessDeniedError(f"Acceso denegado (HTTP {code})")
        if code >= 400:
            raise ApiError(f"Respuesta HTTP {code}")
        try:
            data = resp.json()
        except ValueError as exc:
            raise ApiError("Respuesta no es JSON válido") from exc
        if not isinstance(data, dict):
            raise ApiError("Esquema inesperado: se esperaba un objeto JSON")
        res = data.get("res")
        # Imperva informa errores de negocio con HTTP 200 y `res` distinto de 0.
        if res not in (0, None):
            msg = clean_text(data.get("res_message"), 120)
            raise ApiError(f"Imperva devolvió res={res}: {msg}")
        return data
