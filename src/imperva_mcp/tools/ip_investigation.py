"""Herramientas de investigación consolidada: investigate_ip, investigate_ips, compare_ips."""

import asyncio
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from fastmcp import FastMCP

from imperva_mcp import __version__
from imperva_mcp.context import AppContext
from imperva_mcp.core.aggregation import aggregate
from imperva_mcp.core.collection import (
    CLOCK_SKEW,
    Evidence,
    apply_logs,
    collect,
    parse_time,
    resolve_window,
    search_logs_for,
    validate_ip,
    validate_limit,
    validate_modules,
)
from imperva_mcp.core.correlation import build_findings, correlate
from imperva_mcp.core.log_search import LogSearch
from imperva_mcp.core.risk_scoring import score_risk
from imperva_mcp.core.timeline import build_timeline
from imperva_mcp.exceptions import InputValidationError
from imperva_mcp.security.audit import audit

DetailLevel = Literal["summary", "detailed", "forensic"]
MAX_BATCH = 10
BATCH_CONCURRENCY = 2
_TOP = {"summary": 5, "detailed": 15, "forensic": 30}

BASE_LIMITATIONS = [
    "Solo Cloud WAF (API de Tráfico) tiene contrato. Visits validada parcialmente en un sitio de QA.",
    "La API entrega días completos y los timestamps son el inicio de la visita.",
    "Visits parece listar solo visitas con eventos de seguridad (0 de 400 visitas sin amenaza en "
    "una muestra real). Sin datos no prueba que la IP no haya pasado por Imperva.",
    "normalized_action y los indicadores de comportamiento son inferencias del MCP.",
    "El riesgo es una heurística interna, no una puntuación de Imperva.",
]


def validate_sites(site_ids: list[str] | None) -> list[str]:
    sites = [str(s).strip() for s in site_ids or []]
    if len(sites) > 20 or any(not s.isdigit() for s in sites):
        raise InputValidationError("site_ids: hasta 20 identificadores numéricos")
    return sites


_LOG_KEYS = ("event_count", "first_seen", "last_seen", "active_days", "by_action", "top_applications",
             "top_urls", "top_user_agents", "bot_classifications", "top_bot_signals", "behaviors")


def log_summary(events: list, top: int) -> dict[str, Any]:
    """Resumen compacto de eventos de logs. Vacío si no hay eventos."""
    if not events:
        return {}
    agg = aggregate(events, top)
    out = {k: agg[k] for k in _LOG_KEYS if agg.get(k) not in (None, [], {})}
    out["timeline"] = build_timeline(events, 1)[:48]
    return out


def _status(ev: Evidence) -> str:
    if not ev.any_success:
        return "failed"
    return "success" if all(s in ("SUCCESS", "NO_DATA") for s in ev.coverage.values()) else "partial"


def build_response(
    ev: Evidence,
    detail: str,
    include_timeline: bool,
    include_raw: bool,
    include_reputation: bool,
    max_events: int,
    started: float,
) -> dict[str, Any]:
    agg = aggregate(ev.events, _TOP[detail])
    abp_events = [e for e in ev.log_events if e.product == "abp"]
    access_events = [e for e in ev.log_events if e.product == "waf_logs"]
    # El riesgo suma Visits (seguridad) y ABP. Los access logs no se suman: repetirían los
    # eventos de seguridad que ya trae Visits.
    risk_events = ev.events + abp_events
    risk_agg = aggregate(risk_events, _TOP[detail])
    risk = score_risk(risk_events, risk_agg, ev.coverage_ratio)
    findings = build_findings(risk_events, risk_agg)
    limitations = BASE_LIMITATIONS + ev.limitations
    if include_raw and detail != "forensic":
        limitations.append("include_raw_events solo se aplica con detail_level=forensic.")
    if not ev.events and not ev.log_events and ev.any_success:
        limitations.append("Sin eventos observados: no equivale a ausencia de actividad maliciosa.")
    resp: dict[str, Any] = {
        "schema_version": "1.0",
        "investigation_id": uuid.uuid4().hex[:12],
        "ip": ev.ip,
        "status": _status(ev),
        "time_range": {"start": ev.start.isoformat(), "end": ev.end.isoformat()},
        "risk": risk,
        "coverage": ev.coverage,
        "summary": {
            "first_seen": agg["first_seen"],
            "last_seen": agg["last_seen"],
            "event_count": agg["event_count"],
            "request_count": agg["request_count"],
            "targeted_applications": agg["top_applications"],
            "attack_types": agg["top_attack_types"],
            "observed_behaviors": agg["behaviors"],
        },
        "ato": {"status": ev.coverage.get("ato", "not_queried")},
        "abp": {"status": ev.coverage.get("abp", "not_queried"),
                **log_summary(abp_events, _TOP[detail])},
        "waf_logs": {"status": ev.coverage.get("waf_logs", "not_queried"),
                     **log_summary(access_events, _TOP[detail])},
        "waf": {"status": ev.coverage.get("waf", "not_queried")},
        "attack_analytics": {"status": ev.coverage.get("analytics", "not_queried")},
        "reputation": {"status": "NOT_SUPPORTED"} if include_reputation else {},
        "mitigation": {
            "by_action": agg["by_action"],
            "attack_by_action": agg["attack_by_action"],
            "mitigation_pct": agg["mitigation_pct"],
        },
        "timeline": [],
        "findings": findings,
        "recommendations": list(dict.fromkeys(f["recommendation"] for f in findings)),
        "limitations": list(dict.fromkeys(limitations)),
        "errors": ev.errors,
        "sources": ev.sources,
        "execution_metadata": {
            "duration_ms": int((time.monotonic() - started) * 1000),
            "detail_level": detail,
            "mcp_version": __version__,
            "api_validation": "WAF Visits parcial; logs (ABP y WAF) validados; ATO y Analytics sin API",
        },
    }
    if ev.events and detail != "summary":
        resp["waf"].update(
            {k: agg[k] for k in ("top_sites", "top_urls", "top_signatures", "top_user_agents",
                                 "bot_classifications", "active_days")}
        )
        resp["waf"]["correlations"] = correlate(ev.events)
    if include_timeline:
        resp["timeline"] = build_timeline(ev.events, 24 if detail == "summary" else 1)[:168]
    if detail == "detailed":
        resp["waf"]["sample_events"] = [e.model_dump(mode="json") for e in ev.events[-20:]]
    if detail == "forensic":
        shown = ev.events[-max_events:] if include_raw else []
        resp["waf"]["events"] = [e.model_dump(mode="json") for e in shown]
        resp["waf"]["events_truncated"] = len(shown) < len(ev.events)
        for key, evs in (("abp", abp_events), ("waf_logs", access_events)):
            if evs:
                kept = evs[-max_events:] if include_raw else []
                resp[key]["events"] = [e.model_dump(mode="json", exclude_none=True) for e in kept]
                resp[key]["events_truncated"] = len(kept) < len(evs)
    return resp


async def investigate(
    ctx: AppContext,
    ip: str,
    lookback_hours: int = 168,
    site_ids: list[str] | None = None,
    modules: list[str] | None = None,
    include_timeline: bool = True,
    include_reputation: bool = True,
    include_raw_events: bool = False,
    max_events: int = 1000,
    detail_level: DetailLevel = "summary",
    start: str | None = None,
    end: str | None = None,
) -> dict[str, Any]:
    started = time.monotonic()
    s = ctx.settings
    ip = validate_ip(ip)
    window = resolve_window(lookback_hours, start, end, s.max_lookback_hours)
    limit = validate_limit(max_events, s.max_events_limit)
    mods = validate_modules(modules or ["ato", "abp", "waf", "analytics"])
    if detail_level not in _TOP:
        raise InputValidationError("detail_level: summary, detailed o forensic")
    ev = await collect(ctx, ip, window, validate_sites(site_ids), mods, limit)
    resp = build_response(
        ev, detail_level, include_timeline, include_raw_events, include_reputation, limit, started
    )
    audit("investigate_ip", ip=ip, status=resp["status"], start=window[0].isoformat(),
          end=window[1].isoformat(), detail=detail_level, events=resp["summary"]["event_count"])
    return resp


def _verdict(ev: Evidence, in_window: int, around: int) -> str:
    """Resultado determinista. Sin cobertura o sin eventos nunca equivale a "limpio"."""
    if not ev.any_success:
        return "SIN_COBERTURA"
    if in_window:
        return "ACTIVIDAD_EN_VENTANA"
    return "ACTIVIDAD_FUERA_DE_VENTANA" if around else "SIN_EVENTOS_DE_SEGURIDAD"


async def investigate_alert_ips(
    ctx: AppContext,
    ips: list[str],
    alert_time: str,
    window_minutes: int = 10,
    margin_minutes: int = 30,
    site_ids: list[str] | None = None,
    max_events: int = 1000,
    use_logs: bool = True,
) -> dict[str, Any]:
    if not ips or len(ips) > MAX_BATCH:
        raise InputValidationError(f"ips: entre 1 y {MAX_BATCH} direcciones")
    window_minutes = validate_limit(window_minutes, 1440, "window_minutes")
    if not isinstance(margin_minutes, int) or isinstance(margin_minutes, bool) \
            or not 0 <= margin_minutes <= 720:
        raise InputValidationError("margin_minutes debe estar entre 0 y 720")
    unique = list(dict.fromkeys(validate_ip(i) for i in ips))
    a_end = parse_time(alert_time, "alert_time")
    now = datetime.now(UTC)
    if a_end > now + CLOCK_SKEW:
        raise InputValidationError("alert_time no puede estar en el futuro")
    a_start = a_end - timedelta(minutes=window_minutes)
    margin = timedelta(minutes=margin_minutes)
    # El margen posterior de una alerta reciente caería en el futuro: se recorta a ahora.
    window = resolve_window(0, (a_start - margin).isoformat(), min(a_end + margin, now).isoformat(),
                            ctx.settings.max_lookback_hours)
    limit = validate_limit(max_events, ctx.settings.max_events_limit)
    sites = validate_sites(site_ids)
    sem = asyncio.Semaphore(BATCH_CONCURRENCY)
    # Una sola búsqueda en los logs para todas las IP: cada archivo se descarga una vez.
    found = await search_logs_for(ctx, unique, window) if use_logs else None

    async def one(addr: str) -> dict[str, Any]:
        async with sem:
            ev = await collect(ctx, addr, window, sites, ["waf"], limit)
        if found is not None:
            apply_logs(ev, found, ["abp", "waf_logs"], limit)
        inside = [e for e in ev.events if e.timestamp and a_start <= e.timestamp <= a_end]
        logs_in = [e for e in ev.log_events if a_start <= e.timestamp <= a_end]
        agg, agg_in = aggregate(ev.events), aggregate(inside)
        abp_events = [e for e in ev.log_events if e.product == "abp"]
        risk_events = ev.events + abp_events
        audit("investigate_alert", ip=addr, status=ev.coverage.get("waf"), events=len(ev.events),
              in_window=len(inside), log_events=len(ev.log_events), log_in_window=len(logs_in))
        return {
            "ip": addr,
            "verdict": _verdict(ev, len(inside) + len(logs_in), len(ev.events) + len(ev.log_events)),
            "waf_status": ev.coverage.get("waf"),
            "logs_status": {k: ev.coverage[k] for k in ("abp", "waf_logs") if k in ev.coverage},
            "logs_in_alert_window": log_summary(logs_in, 5),
            "logs_query_window": log_summary(ev.log_events, 5),
            "in_alert_window": {
                k: agg_in[k] for k in ("event_count", "request_count", "by_action", "mitigation_pct",
                                       "top_attack_types", "top_sites", "top_urls")
            },
            "query_window": {
                k: agg[k] for k in ("event_count", "request_count", "first_seen", "last_seen",
                                    "by_action", "mitigation_pct", "top_sites", "behaviors")
            },
            "risk": score_risk(risk_events, aggregate(risk_events), ev.coverage_ratio),
            "findings": build_findings(risk_events, aggregate(risk_events)),
            "timeline": build_timeline(ev.events, 1),
            "errors": ev.errors,
        }

    results = await asyncio.gather(*(one(a) for a in unique))
    return {
        "alert_window": {"start": a_start.isoformat(), "end": a_end.isoformat()},
        "query_window": {"start": window[0].isoformat(), "end": window[1].isoformat()},
        "results": results,
        "logs_search": found.meta() if isinstance(found, LogSearch) else None,
        "limitations": list(dict.fromkeys([
            *BASE_LIMITATIONS,
            "El timestamp de Visits es el inicio de la visita: una visita iniciada antes de la "
            "ventana de la alerta y activa durante ella se cuenta en query_window.",
            "El MCP no lee cuerpos de solicitud ni respuestas del backend (ej. códigos de negocio). "
            "No puede confirmar qué datos se consultaron.",
            *(found.limitations if isinstance(found, LogSearch) else []),
        ])),
    }


def register(mcp: FastMCP, ctx: AppContext) -> None:
    @mcp.tool(annotations={"readOnlyHint": True, "openWorldHint": True})
    async def investigate_ip(
        ip: str,
        lookback_hours: int = 168,
        site_ids: list[str] | None = None,
        modules: list[str] | None = None,
        include_timeline: bool = True,
        include_reputation: bool = True,
        include_raw_events: bool = False,
        max_events: int = 1000,
        detail_level: DetailLevel = "summary",
        start: str | None = None,
        end: str | None = None,
    ) -> dict[str, Any]:
        """Investiga una IP (IPv4/IPv6) de forma consolidada en Imperva. Úsala primero para triage.

        `modules`: waf (Visits, eventos de seguridad), abp y waf_logs (logs descargables, requieren
        IMPERVA_LOGS_ENABLED=true; unas 48 h de retención; más lento), ato y analytics
        (NOT_SUPPORTED). Un error de consulta no significa ausencia de actividad.
        Ventana: últimas `lookback_hours`, o `start` y `end` en ISO 8601 (sin zona horaria se
        asume America/Santiago). Para una alerta con hora concreta usa investigate_alert.
        `detail_level`: summary (N1), detailed (N2), forensic (N3; eventos solo con
        include_raw_events=true). `site_ids` numéricos o IMPERVA_SITE_IDS. Solo lectura.
        """
        return await investigate(ctx, ip, lookback_hours, site_ids, modules, include_timeline,
                                 include_reputation, include_raw_events, max_events, detail_level,
                                 start, end)

    @mcp.tool(annotations={"readOnlyHint": True, "openWorldHint": True})
    async def investigate_alert(
        ips: list[str],
        alert_time: str,
        window_minutes: int = 10,
        margin_minutes: int = 30,
        site_ids: list[str] | None = None,
        max_events: int = 1000,
        use_logs: bool = True,
    ) -> dict[str, Any]:
        """Contrasta una alerta externa (SIEM, backend) con Imperva para 1 a 10 IP.

        Con IMPERVA_LOGS_ENABLED=true suma los logs de ABP y de acceso WAF (tráfico permitido),
        leídos una sola vez para todas las IP; puede tardar 1 a 2 minutos. `use_logs=false` lo evita.

        `alert_time`: hora de la alerta en ISO 8601 (sin zona horaria se asume
        America/Santiago). La ventana de la alerta es [alert_time - window_minutes, alert_time];
        se consulta además `margin_minutes` antes y después. `verdict` por IP:
        ACTIVIDAD_EN_VENTANA, ACTIVIDAD_FUERA_DE_VENTANA, SIN_EVENTOS_DE_SEGURIDAD o
        SIN_COBERTURA. SIN_EVENTOS_DE_SEGURIDAD no prueba que la IP no pasara por Imperva:
        Visits solo lista visitas con eventos de seguridad. Solo lectura.
        """
        return await investigate_alert_ips(ctx, ips, alert_time, window_minutes, margin_minutes,
                                           site_ids, max_events, use_logs)

    @mcp.tool(annotations={"readOnlyHint": True, "openWorldHint": True})
    async def investigate_ips(
        ips: list[str],
        lookback_hours: int = 168,
        site_ids: list[str] | None = None,
        max_events: int = 500,
        start: str | None = None,
        end: str | None = None,
    ) -> dict[str, Any]:
        """Investiga hasta 10 IP en lote (resumen compacto por IP). Para una sola IP usa investigate_ip."""
        if not ips or len(ips) > MAX_BATCH:
            raise InputValidationError(f"ips: entre 1 y {MAX_BATCH} direcciones")
        unique = list(dict.fromkeys(validate_ip(i) for i in ips))
        sem = asyncio.Semaphore(BATCH_CONCURRENCY)

        async def one(addr: str) -> dict[str, Any]:
            async with sem:
                r = await investigate(ctx, addr, lookback_hours, site_ids, ["waf"], False,
                                      False, False, max_events, "summary", start, end)
                return {k: r[k] for k in ("ip", "status", "risk", "summary", "coverage", "errors")}

        return {"results": await asyncio.gather(*(one(a) for a in unique))}

    @mcp.tool(annotations={"readOnlyHint": True, "openWorldHint": True})
    async def compare_ips(
        ips: list[str],
        lookback_hours: int = 168,
        site_ids: list[str] | None = None,
        max_events: int = 500,
        start: str | None = None,
        end: str | None = None,
    ) -> dict[str, Any]:
        """Compara 2 a 10 IP: coincidencias de sitios, tipos de ataque y User Agents.

        Las coincidencias son indicios. No prueban que las IP pertenezcan al mismo actor.
        """
        if not ips or not 2 <= len(ips) <= MAX_BATCH:
            raise InputValidationError(f"ips: entre 2 y {MAX_BATCH} direcciones")
        unique = list(dict.fromkeys(validate_ip(i) for i in ips))
        sem = asyncio.Semaphore(BATCH_CONCURRENCY)
        window = resolve_window(lookback_hours, start, end, ctx.settings.max_lookback_hours)
        limit = validate_limit(max_events, ctx.settings.max_events_limit)
        sites = validate_sites(site_ids)

        async def one(addr: str) -> tuple[str, Evidence]:
            async with sem:
                return addr, await collect(ctx, addr, window, sites, ["waf"], limit)

        runs = await asyncio.gather(*(one(a) for a in unique))
        per_ip, shared = {}, {"sites": {}, "attack_types": {}, "user_agents": {}}
        for addr, ev in runs:
            agg = aggregate(ev.events, 100)
            per_ip[addr] = {"status": ev.coverage.get("waf"), "events": agg["event_count"],
                            "first_seen": agg["first_seen"], "last_seen": agg["last_seen"],
                            "mitigation_pct": agg["mitigation_pct"]}
            for key, top in (("sites", "top_sites"), ("attack_types", "top_attack_types"),
                             ("user_agents", "top_user_agents")):
                for item in agg[top]:
                    shared[key].setdefault(item["value"], []).append(addr)
        common = {k: {v: a for v, a in d.items() if len(a) > 1} for k, d in shared.items()}
        audit("compare_ips", count=len(unique))
        return {"per_ip": per_ip, "shared_indicators": common,
                "note": "Coincidencias no implican mismo actor (ASN, país o UA no bastan)."}
