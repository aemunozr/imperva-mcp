"""Normaliza visitas de Imperva al modelo común. Campos no informados quedan en None."""

from datetime import UTC, datetime
from typing import Any

from imperva_mcp.models.events import NormalizedAction, NormalizedEvent
from imperva_mcp.security.sanitization import clean_text, sanitize_url


def normalize_action(rule_action: str | None, request_result: str | None) -> NormalizedAction:
    """Heurística por palabras clave. La acción de la regla tiene prioridad.

    shortcut: Imperva no publica la lista completa de valores; lo no reconocido es "unknown".
    Revisar con datos reales antes de marcar la API como VALIDATED.
    """
    for text in (rule_action, request_result):
        t = (text or "").lower()
        if "block" in t or "deny" in t:
            return "blocked"
        if "captcha" in t or "challenge" in t:
            return "challenged"
        if "alert" in t or "monitor" in t or "ignore" in t:
            return "alerted"
        if "allow" in t or "pass" in t:
            return "allowed"
    return "unknown"


def _first(value: Any) -> Any:
    return value[0] if isinstance(value, list) and value else value


def _ts(ms: Any) -> datetime | None:
    return datetime.fromtimestamp(ms / 1000, tz=UTC) if isinstance(ms, int | float) else None


def normalize_visit(visit: dict[str, Any], ip: str) -> list[NormalizedEvent]:
    """Una visita produce un evento por (acción, amenaza). Sin amenazas, uno por acción."""
    visit_id, site_id = str(visit.get("id")), visit.get("siteId")
    base = {
        "timestamp": _ts(visit.get("startTime")),
        "source_ip": ip,
        "country": clean_text(_first(visit.get("countryCode")), 8),
        "site_id": None if site_id is None else str(site_id),
        "user_agent": clean_text(visit.get("userAgent")),
        "bot_classification": clean_text(visit.get("clientApplication"), 80),
        "client_type": clean_text(visit.get("clientType"), 80),
    }
    events: list[NormalizedEvent] = []
    for a_idx, action in enumerate(visit.get("actions") or []):
        host, path = sanitize_url(action.get("url"))
        threats = action.get("threats") or [None]
        for t_idx, threat in enumerate(threats):
            threat = threat or {}
            rule_action = threat.get("securityRuleAction")
            result = action.get("requestResult")
            codes = threat.get("attackCodes") or []
            events.append(
                NormalizedEvent(
                    **base,
                    event_id=f"{visit_id}:{a_idx}:{t_idx}",
                    application=host,
                    url_path=path,
                    http_status=action.get("httpStatus"),
                    attack_type=clean_text(threat.get("securityRule"), 120),
                    signature=clean_text(",".join(str(c) for c in codes), 120) if codes else None,
                    original_action=clean_text(rule_action or result, 120),
                    request_result=clean_text(result, 120),
                    normalized_action=normalize_action(rule_action, result),
                    incident_id=clean_text(action.get("incidentId"), 80),
                    evidence_reference=f"visits:{site_id}:{visit_id}",
                )
            )
    return events
