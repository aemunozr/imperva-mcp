"""Deduplicación por event_id (visita:acción:amenaza). Solo si hay identificador."""

from imperva_mcp.models.events import NormalizedEvent


def deduplicate(events: list[NormalizedEvent]) -> list[NormalizedEvent]:
    seen: set[str] = set()
    out: list[NormalizedEvent] = []
    for ev in events:
        if ev.event_id is not None:
            if ev.event_id in seen:
                continue
            seen.add(ev.event_id)
        out.append(ev)
    return out
