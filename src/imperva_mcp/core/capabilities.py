"""Capacidades reales por módulo. Fuente: docs/api_capabilities.md y docs/api_gaps.md."""

from imperva_mcp.config import Settings

# Estado del contrato. Solo WAF Visits se validó contra una cuenta real (parcial).
MODULES: dict[str, dict[str, str]] = {
    "waf": {
        "api_status": "VALIDATED",
        "supported": "yes",
        "note": (
            "Visits VALIDATED parcialmente (2026-12-21, 1 sitio de QA, solo lectura). "
            "Stats sigue DOCUMENTED. Granularidad de día completo."
        ),
    },
    "ato": {
        "api_status": "UNVERIFIED",
        "supported": "no",
        "note": "Sin API pública de consulta encontrada. Alternativa: logs SIEM. Ver docs/api_gaps.md.",
    },
    "abp": {
        "api_status": "NOT_AVAILABLE",
        "supported": "no",
        "note": "Solo entrega de logs SIEM. Ver docs/api_gaps.md.",
    },
    "analytics": {
        "api_status": "UNVERIFIED",
        "supported": "no",
        "note": "Attack Analytics sin contrato público revisable. Ver docs/api_gaps.md.",
    },
    "reputation": {
        "api_status": "NOT_AVAILABLE",
        "supported": "no",
        "note": "Imperva no publica API de reputación de IP.",
    },
    "ddos": {
        "api_status": "DOCUMENTED",
        "supported": "no",
        "note": "Eventos de infraestructura sin filtro por IP atacante. No implementado.",
    },
}


def is_supported(module: str) -> bool:
    return MODULES.get(module, {}).get("supported") == "yes"


def capabilities_report(settings: Settings) -> dict:
    return {
        "validation": "WAF Visits: parcial (1 sitio QA, 2026-12-21). Resto sin validar.",
        "waf_enabled": settings.waf_enabled,
        "modules": MODULES,
    }
