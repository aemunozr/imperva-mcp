"""Agregaciones deterministas sobre eventos normalizados."""

from collections import Counter
from typing import Any

from imperva_mcp.models.events import NormalizedEvent

MITIGATED = ("blocked", "challenged")
# Umbral de ráfaga configurable: eventos en una misma hora UTC.
BURST_EVENTS_PER_HOUR = 20


def _top(counter: Counter, n: int) -> list[dict[str, Any]]:
    return [{"value": k, "count": c} for k, c in counter.most_common(n) if k is not None]


# Señales de automatización observadas en datos reales de Visits (valores originales de Imperva).
AUTOMATION_CLIENT_TYPES = ("hacking tool", "bot")
AUTOMATION_APPLICATIONS = ("bot", "headless", "impersonator", "http library", "webclient")
# Prefijos de violaciones de ABP que indican automatización (observados en logs reales).
AUTOMATION_SIGNALS = ("automation_", "known_violator", "jsat_browser_impostor", "bot_confidence_high")


def is_automation_signal(ev: NormalizedEvent) -> bool:
    """ABP reporta violaciones de automatización (nombres originales). No prueba malicia."""
    return any(s.startswith(AUTOMATION_SIGNALS) for s in ev.bot_signals or [])


def is_bot_signal(ev: NormalizedEvent) -> bool:
    """Indicio de automatización según clasificación original de Imperva. No prueba malicia."""
    if ev.product == "abp":
        return is_automation_signal(ev)
    app = (ev.bot_classification or "").lower()
    ctype = (ev.client_type or "").lower()
    return (
        "bad_bots" in (ev.attack_type or "")
        or ctype in AUTOMATION_CLIENT_TYPES
        or any(k in app for k in AUTOMATION_APPLICATIONS)
    )


def is_attack(ev: NormalizedEvent) -> bool:
    return ev.attack_type is not None


def is_suspicious_allowed(ev: NormalizedEvent) -> bool:
    """Ataque detectado cuya acción no fue bloqueo ni desafío. No implica explotación."""
    return is_attack(ev) and ev.normalized_action in ("allowed", "alerted", "unknown")


def aggregate(events: list[NormalizedEvent], top_n: int = 5) -> dict[str, Any]:
    attacks = [e for e in events if is_attack(e)]
    stamps = sorted(e.timestamp for e in events if e.timestamp)
    # Una solicitud = (visita, acción). Un evento puede repetir la solicitud por cada amenaza.
    requests = {e.event_id.rsplit(":", 1)[0] for e in events if e.event_id}
    sites = Counter(e.site_id for e in events)
    apps = Counter(e.application for e in events)
    actions = Counter(e.normalized_action for e in events)
    attack_actions = Counter(e.normalized_action for e in attacks)
    days = {s.date() for s in stamps}
    hours = Counter(s.replace(minute=0, second=0, microsecond=0) for s in stamps)
    mitigated = sum(attack_actions[a] for a in MITIGATED)
    behaviors: list[str] = []
    if len([k for k in sites if k]) > 1:
        behaviors.append("multiple_sites")
    if len([k for k in apps if k]) > 1:
        behaviors.append("multiple_applications")
    if len(days) > 1:
        behaviors.append("recurrent_multi_day")
    if hours and max(hours.values()) >= BURST_EVENTS_PER_HOUR:
        behaviors.append("burst_activity")
    if any(is_suspicious_allowed(e) for e in events):
        behaviors.append("attacks_not_blocked")
    return {
        "event_count": len(events),
        "request_count": len(requests),
        "attack_event_count": len(attacks),
        "first_seen": stamps[0].isoformat() if stamps else None,
        "last_seen": stamps[-1].isoformat() if stamps else None,
        "active_days": len(days),
        "by_action": dict(actions),
        "attack_by_action": dict(attack_actions),
        # Porcentaje solo con denominador válido (eventos de ataque detectados).
        "mitigation_pct": round(100 * mitigated / len(attacks), 1) if attacks else None,
        "top_sites": _top(sites, top_n),
        "top_applications": _top(apps, top_n),
        "top_urls": _top(Counter(e.url_path for e in events), top_n),
        "top_attack_types": _top(Counter(e.attack_type for e in attacks), top_n),
        "top_signatures": _top(Counter(e.signature for e in attacks), top_n),
        "top_user_agents": _top(Counter(e.user_agent for e in events), top_n),
        "bot_classifications": _top(Counter(e.bot_classification for e in events), top_n),
        "top_bot_signals": _top(Counter(s for e in events for s in e.bot_signals or []), top_n),
        "behaviors": behaviors,
    }
