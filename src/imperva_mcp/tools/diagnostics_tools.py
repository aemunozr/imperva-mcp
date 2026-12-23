"""Diagnóstico, capacidades y resumen por sitio."""

import re
from typing import Any

from fastmcp import FastMCP

from imperva_mcp import __version__
from imperva_mcp.context import AppContext
from imperva_mcp.core.capabilities import capabilities_report
from imperva_mcp.exceptions import ImpervaMCPError, InputValidationError
from imperva_mcp.security.audit import audit
from imperva_mcp.security.credentials import credentials_status
from imperva_mcp.security.sanitization import sanitize_tree

_RO = {"readOnlyHint": True, "openWorldHint": True}
_STATS = ("threats", "incap_rules", "hits_timeseries", "visits_timeseries")
_RANGES = ("today", "last_7_days", "last_30_days", "last_90_days", "month_to_date")


def register(mcp: FastMCP, ctx: AppContext) -> None:
    @mcp.tool(annotations={"readOnlyHint": True})
    def get_api_capabilities() -> dict[str, Any]:
        """Qué módulos de Imperva están soportados y su estado de documentación. Sin llamadas de red."""
        return capabilities_report(ctx.settings)

    @mcp.tool(annotations={"readOnlyHint": True})
    def get_mcp_health() -> dict[str, Any]:
        """Estado local del MCP: versión, módulos activos y credenciales presentes (sin valores)."""
        s = ctx.settings
        return {
            "version": __version__,
            "waf_enabled": s.waf_enabled,
            "logs_enabled": s.logs_enabled,
            "site_ids_configured": len(s.default_site_ids),
            "credentials": credentials_status(s),
            "cache_enabled": s.cache_enabled,
            "max_lookback_hours": s.max_lookback_hours,
            "read_only": True,
        }

    @mcp.tool(annotations=_RO)
    async def get_site_attack_summary(
        site_id: str, time_range: str = "last_7_days", stats: str = "threats"
    ) -> dict[str, Any]:
        """Estadísticas agregadas de un sitio (amenazas y reglas) sin filtro por IP.

        `stats`: threats, incap_rules, hits_timeseries o visits_timeseries (separadas por coma).
        """
        if not re.fullmatch(r"\d{1,20}", site_id):
            raise InputValidationError("site_id debe ser numérico")
        requested = [x.strip() for x in stats.split(",") if x.strip()]
        if time_range not in _RANGES or not requested or any(x not in _STATS for x in requested):
            raise InputValidationError(f"time_range: {_RANGES}. stats: {_STATS}")
        try:
            data = await ctx.waf().get_stats(site_id, ",".join(requested), time_range)
        except ImpervaMCPError as exc:
            audit("get_site_attack_summary", site=site_id, status=exc.status)
            return {"site_id": site_id, "status": exc.status, "error": str(exc)}
        audit("get_site_attack_summary", site=site_id, status="SUCCESS")
        return {"site_id": site_id, "status": "SUCCESS", "time_range": time_range,
                "stats": sanitize_tree({k: data.get(k) for k in requested})}
