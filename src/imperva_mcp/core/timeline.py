"""Línea temporal por intervalos. Salida en UTC y opcionalmente en otra zona horaria."""

from collections import Counter
from datetime import timedelta
from zoneinfo import ZoneInfo

from imperva_mcp.core.aggregation import is_attack
from imperva_mcp.models.events import NormalizedEvent


def build_timeline(
    events: list[NormalizedEvent], bucket_hours: int = 1, tz: str = "America/Santiago"
) -> list[dict]:
    zone = ZoneInfo(tz)
    buckets: dict = {}
    for ev in events:
        if ev.timestamp is None:
            continue
        ts = ev.timestamp.replace(minute=0, second=0, microsecond=0)
        ts -= timedelta(hours=ts.hour % bucket_hours)
        b = buckets.setdefault(ts, {"events": 0, "attacks": Counter(), "actions": Counter()})
        b["events"] += 1
        b["actions"][ev.normalized_action] += 1
        if is_attack(ev):
            b["attacks"][ev.attack_type] += 1
    return [
        {
            "start_utc": ts.isoformat(),
            "start_local": ts.astimezone(zone).isoformat(),
            "events": b["events"],
            "actions": dict(b["actions"]),
            "attack_types": dict(b["attacks"].most_common(3)),
        }
        for ts, b in sorted(buckets.items())
    ]
