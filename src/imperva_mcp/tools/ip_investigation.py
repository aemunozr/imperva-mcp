"""Herramientas de investigación consolidada: investigate_ip, investigate_ips, compare_ips."""

import asyncio
import time
import uuid
from typing import Any, Literal

from fastmcp import FastMCP

from imperva_mcp import __version__
from imperva_mcp.context import AppContext
from imperva_mcp.core.aggregation import aggregate
from imperva_mcp.core.collection import (
    Evidence,
    collect,
    validate_hours,
    validate_ip,
    validate_limit,
    validate_modules,
)
from imperva_mcp.core.correlation import build_findings, correlate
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
    risk = score_risk(ev.events, agg, ev.coverage_ratio)
    findings = build_findings(ev.events, agg)
    limitations = BASE_LIMITATIONS + ev.limitations
    if include_raw and detail != "forensic":
        limitations.append("include_raw_events solo se aplica con detail_level=forensic.")
    if not ev.events and ev.any_success:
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
        "abp": {"status": ev.coverage.get("abp", "not_queried")},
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
            "api_validation": "WAF Visits parcial; ATO, ABP y Analytics sin API",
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
) -> dict[str, Any]:
    started = time.monotonic()
    s = ctx.settings
    ip = validate_ip(ip)
    hours = validate_hours(lookback_hours, s.max_lookback_hours)
    limit = validate_limit(max_events, s.max_events_limit)
    mods = validate_modules(modules or ["ato", "abp", "waf", "analytics"])
    if detail_level not in _TOP:
        raise InputValidationError("detail_level: summary, detailed o forensic")
    ev = await collect(ctx, ip, hours, validate_sites(site_ids), mods, limit)
    resp = build_response(
        ev, detail_level, include_timeline, include_raw_events, include_reputation, limit, started
    )
    audit("investigate_ip", ip=ip, status=resp["status"], hours=hours, detail=detail_level,
          events=resp["summary"]["event_count"])
    return resp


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
    ) -> dict[str, Any]:
        """Investiga una IP (IPv4/IPv6) de forma consolidada en Imperva. Úsala primero para triage.

        Solo Cloud WAF devuelve datos hoy. ATO, ABP y Attack Analytics responden NOT_SUPPORTED
        (ver `coverage` y `limitations`). Un error de consulta no significa ausencia de actividad.
        `detail_level`: summary (N1), detailed (N2), forensic (N3; eventos solo con
        include_raw_events=true). `site_ids` numéricos o IMPERVA_SITE_IDS. Solo lectura.
        """
        return await investigate(ctx, ip, lookback_hours, site_ids, modules, include_timeline,
                                 include_reputation, include_raw_events, max_events, detail_level)

    @mcp.tool(annotations={"readOnlyHint": True, "openWorldHint": True})
    async def investigate_ips(
        ips: list[str],
        lookback_hours: int = 168,
        site_ids: list[str] | None = None,
        max_events: int = 500,
    ) -> dict[str, Any]:
        """Investiga hasta 10 IP en lote (resumen compacto por IP). Para una sola IP usa investigate_ip."""
        if not ips or len(ips) > MAX_BATCH:
            raise InputValidationError(f"ips: entre 1 y {MAX_BATCH} direcciones")
        unique = list(dict.fromkeys(validate_ip(i) for i in ips))
        sem = asyncio.Semaphore(BATCH_CONCURRENCY)

        async def one(addr: str) -> dict[str, Any]:
            async with sem:
                r = await investigate(ctx, addr, lookback_hours, site_ids, ["waf"], False,
                                      False, False, max_events, "summary")
                return {k: r[k] for k in ("ip", "status", "risk", "summary", "coverage", "errors")}

        return {"results": await asyncio.gather(*(one(a) for a in unique))}

    @mcp.tool(annotations={"readOnlyHint": True, "openWorldHint": True})
    async def compare_ips(
        ips: list[str],
        lookback_hours: int = 168,
        site_ids: list[str] | None = None,
        max_events: int = 500,
    ) -> dict[str, Any]:
        """Compara 2 a 10 IP: coincidencias de sitios, tipos de ataque y User Agents.

        Las coincidencias son indicios. No prueban que las IP pertenezcan al mismo actor.
        """
        if not ips or not 2 <= len(ips) <= MAX_BATCH:
            raise InputValidationError(f"ips: entre 2 y {MAX_BATCH} direcciones")
        unique = list(dict.fromkeys(validate_ip(i) for i in ips))
        sem = asyncio.Semaphore(BATCH_CONCURRENCY)
        hours = validate_hours(lookback_hours, ctx.settings.max_lookback_hours)
        limit = validate_limit(max_events, ctx.settings.max_events_limit)
        sites = validate_sites(site_ids)

        async def one(addr: str) -> tuple[str, Evidence]:
            async with sem:
                return addr, await collect(ctx, addr, hours, sites, ["waf"], limit)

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
