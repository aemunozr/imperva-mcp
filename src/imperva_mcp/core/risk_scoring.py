"""Puntaje de riesgo 0-100, explicable y configurable.

Son heurísticas internas del MCP, no puntuaciones oficiales de Imperva.
Riesgo y confianza se calculan por separado. Nunca se usa para bloquear automáticamente.
"""

import math
from typing import Any

from imperva_mcp.core.aggregation import MITIGATED, is_bot_signal
from imperva_mcp.models.events import NormalizedEvent

DEFAULT_WEIGHTS: dict[str, float] = {
    "attack_volume": 30,
    "not_mitigated": 25,
    "severe_attack_type": 15,
    "multiple_targets": 10,
    "recurrence": 10,
    "bot_classification": 10,
}
# (umbral mínimo, nivel), de mayor a menor.
DEFAULT_THRESHOLDS: list[tuple[int, str]] = [(75, "CRITICAL"), (50, "HIGH"), (25, "MEDIUM"), (0, "LOW")]
# Fragmentos de nombres originales de Imperva (api.threats.*) considerados graves.
SEVERE_KEYWORDS = ("sql_injection", "remote_file_inclusion", "backdoor", "cross_site_scripting")
VOLUME_SATURATION = 50  # ataques a partir de los cuales el factor de volumen es máximo
EVIDENCE_SATURATION = 20  # eventos a partir de los cuales la evidencia se considera abundante


def _level(score: float, thresholds: list[tuple[int, str]]) -> str:
    return next(name for floor, name in thresholds if score >= floor)


def score_risk(
    events: list[NormalizedEvent],
    agg: dict[str, Any],
    coverage_ratio: float,
    weights: dict[str, float] | None = None,
    thresholds: list[tuple[int, str]] | None = None,
) -> dict[str, Any]:
    w = {**DEFAULT_WEIGHTS, **(weights or {})}
    attacks = agg["attack_event_count"]
    if not events or coverage_ratio <= 0:
        return {
            "score": None,
            "level": "UNKNOWN",
            "confidence": 0.0 if not events else round(0.4 * min(1, len(events) / EVIDENCE_SATURATION), 2),
            "factors": [],
            "note": "Sin evidencia suficiente. No equivale a ausencia de actividad maliciosa.",
        }
    attack_types = {e.attack_type for e in events if e.attack_type}
    unmitigated = attacks - sum(agg["attack_by_action"].get(a, 0) for a in MITIGATED)
    behaviors = agg["behaviors"]
    bot = any(is_bot_signal(e) for e in events)
    raw = {
        "attack_volume": w["attack_volume"]
        * min(1, math.log2(1 + attacks) / math.log2(1 + VOLUME_SATURATION)),
        "not_mitigated": w["not_mitigated"] * (unmitigated / attacks if attacks else 0),
        "severe_attack_type": w["severe_attack_type"]
        * any(k in t for t in attack_types for k in SEVERE_KEYWORDS),
        "multiple_targets": w["multiple_targets"]
        * ("multiple_sites" in behaviors or "multiple_applications" in behaviors),
        "recurrence": w["recurrence"] * ("recurrent_multi_day" in behaviors),
        "bot_classification": w["bot_classification"] * bot,
    }
    score = round(min(100.0, sum(raw.values())), 1)
    confidence = 0.6 * coverage_ratio + 0.4 * min(1, len(events) / EVIDENCE_SATURATION)
    return {
        "score": score,
        "level": _level(score, thresholds or DEFAULT_THRESHOLDS),
        "confidence": round(confidence, 2),
        "factors": [
            {"factor": k, "points": round(v, 1), "max": w[k]} for k, v in raw.items() if v > 0
        ],
        "note": "Heurística interna del MCP. El puntaje es un límite inferior si faltan módulos.",
    }
