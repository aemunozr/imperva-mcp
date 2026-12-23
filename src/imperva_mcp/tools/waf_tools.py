"""Herramientas WAF por IP. Cada una consulta Cloud WAF y devuelve un recorte específico."""

from collections.abc import Callable
from typing import Any

from fastmcp import FastMCP

from imperva_mcp.context import AppContext
from imperva_mcp.core.aggregation import aggregate, is_attack, is_suspicious_allowed
from imperva_mcp.core.collection import (
    Evidence,
    collect,
    resolve_window,
    validate_ip,
    validate_limit,
)
from imperva_mcp.core.timeline import build_timeline
from imperva_mcp.exceptions import InputValidationError
from imperva_mcp.models.events import NormalizedEvent
from imperva_mcp.security.audit import audit
from imperva_mcp.security.sanitization import sanitize_tree
from imperva_mcp.tools.ip_investigation import BASE_LIMITATIONS, validate_sites

_RO = {"readOnlyHint": True, "openWorldHint": True}
MAX_PAGE = 200


def _page(events: list[NormalizedEvent], limit: int, offset: int) -> dict[str, Any]:
    if not 0 <= offset <= 100_000:
        raise InputValidationError("offset fuera de rango")
    chunk = events[offset : offset + validate_limit(limit, MAX_PAGE, "limit")]
    return {
        "total": len(events),
        "offset": offset,
        "returned": len(chunk),
        "events": [e.model_dump(mode="json", exclude_none=True) for e in chunk],
    }


async def _run(
    ctx: AppContext,
    tool: str,
    ip: str,
    window: tuple[int, str | None, str | None],
    sites: list[str] | None,
    shape: Callable[[Evidence], dict[str, Any]],
) -> dict[str, Any]:
    addr = validate_ip(ip)
    ev = await collect(
        ctx, addr, resolve_window(*window, ctx.settings.max_lookback_hours),
        validate_sites(sites), ["waf"], ctx.settings.max_events_limit,
    )
    audit(tool, ip=addr, status=ev.coverage.get("waf"), events=len(ev.events))
    out = {
        "ip": addr,
        "waf_status": ev.coverage.get("waf"),
        "time_range": {"start": ev.start.isoformat(), "end": ev.end.isoformat()},
        **shape(ev),
        "errors": ev.errors,
        "limitations": BASE_LIMITATIONS[:2] + ev.limitations,
    }
    if not ev.events:
        out["note"] = "Sin eventos. Si waf_status no es SUCCESS/NO_DATA, no se puede concluir."
    return out


def register(mcp: FastMCP, ctx: AppContext) -> None:
    def tool(name: str, doc: str, shape: Callable[[Evidence], dict[str, Any]]) -> None:
        async def fn(
            ip: str, lookback_hours: int = 168, site_ids: list[str] | None = None,
            start: str | None = None, end: str | None = None,
        ) -> dict[str, Any]:
            return await _run(ctx, name, ip, (lookback_hours, start, end), site_ids, shape)

        fn.__name__, fn.__doc__ = name, doc
        mcp.tool(annotations=_RO)(fn)

    def top(key: str) -> Callable[[Evidence], dict[str, Any]]:
        return lambda ev: {key: aggregate(ev.events, 30)[key]}

    tool("get_ip_waf_summary",
         "Resumen WAF de una IP: conteos, primera y última vez, mitigación y comportamientos.",
         lambda ev: {k: v for k, v in aggregate(ev.events, 10).items() if not k.startswith("top_")}
         | {"top_attack_types": aggregate(ev.events, 10)["top_attack_types"]})
    tool("get_ip_targeted_urls", "Rutas (sin query) más solicitadas por la IP.", top("top_urls"))
    tool("get_ip_targeted_sites", "Sitios de Imperva con actividad de la IP.", top("top_sites"))
    tool("get_ip_user_agents", "User Agents observados para la IP (datos no confiables).",
         top("top_user_agents"))
    tool("get_ip_attack_signatures",
         "Tipos de ataque y códigos de firma originales de Imperva observados para la IP.",
         lambda ev: {k: aggregate(ev.events, 30)[k] for k in ("top_attack_types", "top_signatures")})
    tool("get_ip_mitigations",
         "Acciones de mitigación (bloqueado, desafiado, alertado, permitido) y porcentaje sobre ataques.",
         lambda ev: {k: aggregate(ev.events)[k] for k in ("by_action", "attack_by_action",
                                                         "mitigation_pct")})
    tool("get_ip_timeline", "Línea temporal por hora (UTC y America/Santiago) de la actividad de la IP.",
         lambda ev: {"timeline": build_timeline(ev.events)[:168]})

    @mcp.tool(annotations=_RO)
    async def get_ip_waf_events(
        ip: str, lookback_hours: int = 168, site_ids: list[str] | None = None,
        limit: int = 50, offset: int = 0, start: str | None = None, end: str | None = None,
    ) -> dict[str, Any]:
        """Eventos WAF normalizados y sanitizados de una IP, paginados (limit máx. 200)."""
        return await _run(ctx, "get_ip_waf_events", ip, (lookback_hours, start, end), site_ids,
                          lambda ev: _page(ev.events, limit, offset))

    @mcp.tool(annotations=_RO)
    async def get_ip_attacks(
        ip: str, lookback_hours: int = 168, site_ids: list[str] | None = None,
        limit: int = 50, offset: int = 0, start: str | None = None, end: str | None = None,
    ) -> dict[str, Any]:
        """Eventos de ataque detectados por Imperva para la IP (cualquier acción), paginados."""
        return await _run(ctx, "get_ip_attacks", ip, (lookback_hours, start, end), site_ids,
                          lambda ev: _page([e for e in ev.events if is_attack(e)], limit, offset))

    @mcp.tool(annotations=_RO)
    async def get_ip_blocked_requests(
        ip: str, lookback_hours: int = 168, site_ids: list[str] | None = None,
        limit: int = 50, offset: int = 0, start: str | None = None, end: str | None = None,
    ) -> dict[str, Any]:
        """Solicitudes bloqueadas o desafiadas por Imperva para la IP, paginadas."""
        mitigated = ("blocked", "challenged")
        return await _run(ctx, "get_ip_blocked_requests", ip, (lookback_hours, start, end), site_ids,
                          lambda ev: _page([e for e in ev.events
                                            if e.normalized_action in mitigated], limit, offset))

    @mcp.tool(annotations=_RO)
    async def get_ip_allowed_suspicious_requests(
        ip: str, lookback_hours: int = 168, site_ids: list[str] | None = None,
        limit: int = 50, offset: int = 0, start: str | None = None, end: str | None = None,
    ) -> dict[str, Any]:
        """Ataques detectados que no fueron bloqueados ni desafiados. Permitido no implica explotación."""
        return await _run(ctx, "get_ip_allowed_suspicious_requests", ip,
                          (lookback_hours, start, end), site_ids,
                          lambda ev: _page([e for e in ev.events if is_suspicious_allowed(e)],
                                           limit, offset))

    @mcp.tool(annotations=_RO)
    async def get_ip_sessions(
        ip: str, lookback_hours: int = 168, site_ids: list[str] | None = None, limit: int = 50,
        start: str | None = None, end: str | None = None,
    ) -> dict[str, Any]:
        """Sesiones (visitas) de la IP agrupadas con acciones y User Agent. Sin IDs de sesión sensibles."""

        def shape(ev: Evidence) -> dict[str, Any]:
            groups: dict[str, dict[str, Any]] = {}
            for e in ev.events:
                g = groups.setdefault(e.evidence_reference or "?", {
                    "reference": e.evidence_reference, "start_utc": e.timestamp,
                    "site_id": e.site_id, "user_agent": e.user_agent,
                    "bot_classification": e.bot_classification, "events": 0, "actions": {}})
                g["events"] += 1
                g["actions"][e.normalized_action] = g["actions"].get(e.normalized_action, 0) + 1
            rows = sorted(groups.values(), key=lambda g: g["start_utc"] or 0)
            n = validate_limit(limit, MAX_PAGE, "limit")
            return {"total_sessions": len(rows),
                    "sessions": sanitize_tree([{**g, "start_utc": g["start_utc"].isoformat()
                                                if g["start_utc"] else None} for g in rows[-n:]])}

        return await _run(ctx, "get_ip_sessions", ip, (lookback_hours, start, end), site_ids, shape)
