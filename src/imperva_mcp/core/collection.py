"""Recolección de eventos WAF por IP y ventana. Devuelve evidencia y estado por fuente."""

import asyncio
import ipaddress
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

from imperva_mcp.context import AppContext
from imperva_mcp.core.capabilities import MODULES, is_supported
from imperva_mcp.core.deduplication import deduplicate
from imperva_mcp.core.log_search import LogSearch, search_logs
from imperva_mcp.core.normalizer import normalize_visit
from imperva_mcp.exceptions import ImpervaMCPError, InputValidationError, NotConfiguredError
from imperva_mcp.models.events import NormalizedEvent

VALID_MODULES = ("ato", "abp", "waf", "analytics", "waf_logs")
# Módulos que salen de la descarga de logs: una sola búsqueda sirve a ambos.
LOG_MODULES = {"abp": "abp", "waf_logs": "waf_logs"}
_OK = {"SUCCESS": 1.0, "NO_DATA": 1.0, "PARTIAL": 0.5}


def validate_ip(ip: str) -> str:
    try:
        return str(ipaddress.ip_address(ip.strip()))
    except (ValueError, AttributeError) as exc:
        raise InputValidationError("Dirección IP inválida (se espera IPv4 o IPv6)") from exc


def validate_hours(hours: int, maximum: int) -> int:
    if not isinstance(hours, int) or isinstance(hours, bool) or not 1 <= hours <= maximum:
        raise InputValidationError(f"lookback_hours debe estar entre 1 y {maximum}")
    return hours


LOCAL_TZ = ZoneInfo("America/Santiago")
CLOCK_SKEW = timedelta(minutes=5)


def parse_time(value: str, name: str) -> datetime:
    """ISO 8601 a UTC. Sin zona horaria se interpreta como America/Santiago."""
    try:
        dt = datetime.fromisoformat(str(value).strip())
    except ValueError as exc:
        raise InputValidationError(
            f"{name}: fecha ISO 8601 inválida (ej. 2026-12-21T10:05:00-03:00)"
        ) from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=LOCAL_TZ)
    return dt.astimezone(UTC)


def resolve_window(
    lookback_hours: int, start: str | None, end: str | None, maximum_hours: int
) -> tuple[datetime, datetime]:
    """Ventana [start, end] en UTC. Sin start/end: las últimas `lookback_hours` horas."""
    now = datetime.now(UTC)
    if start is None and end is None:
        return now - timedelta(hours=validate_hours(lookback_hours, maximum_hours)), now
    if start is None or end is None:
        raise InputValidationError("start y end deben indicarse juntos")
    s, e = parse_time(start, "start"), parse_time(end, "end")
    if e <= s:
        raise InputValidationError("end debe ser posterior a start")
    if e > now + CLOCK_SKEW:
        raise InputValidationError("end no puede estar en el futuro")
    if s < now - timedelta(hours=maximum_hours):
        raise InputValidationError(f"start no puede ser anterior a {maximum_hours} horas atrás")
    return s, min(e, now)


def validate_limit(value: int, maximum: int, name: str = "max_events") -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= maximum:
        raise InputValidationError(f"{name} debe estar entre 1 y {maximum}")
    return value


def validate_modules(modules: list[str]) -> list[str]:
    bad = [m for m in modules if m not in VALID_MODULES]
    if bad or not modules:
        raise InputValidationError(f"modules inválido. Valores válidos: {', '.join(VALID_MODULES)}")
    return list(dict.fromkeys(modules))


@dataclass
class Evidence:
    ip: str
    start: datetime
    end: datetime
    events: list[NormalizedEvent] = field(default_factory=list)
    sources: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    coverage: dict[str, str] = field(default_factory=dict)
    limitations: list[str] = field(default_factory=list)
    # Eventos de los logs (product "abp" o "waf_logs"). Se guardan aparte de los de Visits para
    # no contar dos veces el mismo evento de seguridad.
    log_events: list[NormalizedEvent] = field(default_factory=list)

    @property
    def coverage_ratio(self) -> float:
        if not self.coverage:
            return 0.0
        return sum(_OK.get(s, 0.0) for s in self.coverage.values()) / len(self.coverage)

    @property
    def any_success(self) -> bool:
        return any(s in _OK for s in self.coverage.values())


def _has_ip(visit: dict[str, Any], ip: str) -> bool:
    ips = visit.get("clientIPs")
    if not isinstance(ips, list) or not ips:
        return True  # sin dato, se conserva
    for candidate in ips:
        try:
            if str(ipaddress.ip_address(str(candidate))) == ip:
                return True
        except ValueError:
            continue
    return False


async def _query_site(ctx: AppContext, site: str, ip: str, ev: Evidence, limit: int) -> None:
    start_ms, end_ms = int(ev.start.timestamp() * 1000), int(ev.end.timestamp() * 1000)
    try:
        visits, truncated = await ctx.waf().get_visits(site, ip, start_ms, end_ms, limit)
    except ImpervaMCPError as exc:
        ev.sources.append({"source": "waf", "site_id": site, "status": exc.status})
        ev.errors.append(f"waf site {site}: {exc.status}: {exc}")
        return
    events: list[NormalizedEvent] = []
    for visit in visits:
        if _has_ip(visit, ip):
            events += normalize_visit(visit, ip)
    # La API entrega días completos: se recorta a la ventana pedida.
    events = [e for e in events if e.timestamp is None or ev.start <= e.timestamp <= ev.end]
    ev.events += events
    status = "PARTIAL" if truncated else ("SUCCESS" if events else "NO_DATA")
    ev.sources.append(
        {"source": "waf", "site_id": site, "status": status, "events": len(events),
         "truncated": truncated}
    )


def _waf_status(ev: Evidence) -> str:
    statuses = [s["status"] for s in ev.sources if s["source"] == "waf"]
    if not statuses:
        return "NOT_CONFIGURED"
    good = [s for s in statuses if s in _OK]
    if len(good) == len(statuses):
        if "PARTIAL" in statuses:
            return "PARTIAL"
        return "SUCCESS" if "SUCCESS" in statuses else "NO_DATA"
    if good:
        return "PARTIAL"
    return statuses[0] if len(set(statuses)) == 1 else "ERROR"


async def collect(
    ctx: AppContext,
    ip: str,
    window: tuple[datetime, datetime],
    site_ids: list[str],
    modules: list[str],
    max_events: int,
) -> Evidence:
    """Consulta los módulos pedidos. Los no soportados quedan como NOT_SUPPORTED."""
    ev = Evidence(ip=ip, start=window[0], end=window[1])
    log_mods = [m for m in modules if m in LOG_MODULES]
    if log_mods:
        found = await search_logs_for(ctx, [ip], window)
        apply_logs(ev, found, log_mods, max_events)
    for module in modules:
        if module in LOG_MODULES:
            continue
        if module != "waf" and not is_supported(module):
            ev.coverage[module] = "NOT_SUPPORTED"
            ev.sources.append({"source": module, "status": "NOT_SUPPORTED",
                               "api_status": MODULES[module]["api_status"]})
            ev.limitations.append(f"{module}: {MODULES[module]['note']}")
    if "waf" in modules:
        sites = site_ids or ctx.settings.default_site_ids
        try:
            ctx.waf()
            if not sites:
                raise NotConfiguredError("Sin site_ids (parámetro o IMPERVA_SITE_IDS)")
        except NotConfiguredError as exc:
            ev.coverage["waf"] = exc.status
            ev.sources.append({"source": "waf", "status": exc.status})
            ev.errors.append(f"waf: {exc}")
        else:
            await asyncio.gather(*(_query_site(ctx, s, ip, ev, max_events) for s in sites))
            ev.coverage["waf"] = _waf_status(ev)
            ev.events = sorted(deduplicate(ev.events), key=lambda e: e.timestamp or ev.start)
            if any(s.get("truncated") for s in ev.sources):
                ev.limitations.append("waf: resultados truncados por max_events; datos incompletos.")
    return ev


async def search_logs_for(
    ctx: AppContext, ips: list[str], window: tuple[datetime, datetime]
) -> LogSearch | NotConfiguredError:
    """Una búsqueda en los logs para varias IP (cada archivo se descarga una sola vez)."""
    try:
        client = ctx.logs()
    except NotConfiguredError as exc:
        return exc
    s = ctx.settings
    return await search_logs(client, set(ips), window[0], window[1], s.logs_max_files, s.logs_max_mb)


def apply_logs(
    ev: Evidence, found: LogSearch | NotConfiguredError, modules: list[str], max_events: int
) -> None:
    if isinstance(found, NotConfiguredError):
        for m in modules:
            ev.coverage[m] = "NOT_SUPPORTED" if m == "abp" else found.status
            ev.sources.append({"source": m, "status": ev.coverage[m]})
        ev.limitations.append(f"{', '.join(modules)}: {found}. Ver docs/configuration.md.")
        return
    events = found.events.get(ev.ip, [])
    for m in modules:
        mine = [e for e in events if e.product == m][-max_events:]
        ev.log_events += mine
        status = found.status
        if status == "SUCCESS" and not mine:
            status = "NO_DATA"
        ev.coverage[m] = status
        ev.sources.append({"source": m, "status": status, "events": len(mine), **found.meta()})
    ev.errors += found.errors
    ev.limitations += found.limitations
