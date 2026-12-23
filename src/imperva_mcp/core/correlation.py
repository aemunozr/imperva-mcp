"""Correlación y hallazgos. No atribuye IP a un mismo actor por ASN, país o User Agent."""

from collections import defaultdict
from typing import Any

from imperva_mcp.core.aggregation import is_attack, is_bot_signal, is_suspicious_allowed
from imperva_mcp.core.risk_scoring import SEVERE_KEYWORDS
from imperva_mcp.models.events import NormalizedEvent


def correlate(events: list[NormalizedEvent], limit: int = 10) -> list[dict[str, Any]]:
    by_incident: dict[str, list[NormalizedEvent]] = defaultdict(list)
    sites_by_attack: dict[str, set[str]] = defaultdict(set)
    for e in events:
        if e.incident_id:
            by_incident[e.incident_id].append(e)
        if is_attack(e) and e.site_id:
            sites_by_attack[e.attack_type].add(e.site_id)
    out: list[dict[str, Any]] = [
        {
            "type": "same_imperva_incident_id",
            "key": iid,
            "event_count": len(evs),
            "confidence": "high",
            "basis": "Imperva asignó el mismo incidentId a estos eventos.",
        }
        for iid, evs in by_incident.items()
        if len(evs) > 1
    ]
    out += [
        {
            "type": "same_attack_type_multiple_sites",
            "key": attack,
            "sites": sorted(sites),
            "confidence": "medium",
            "basis": "Misma categoría original de Imperva en varios sitios dentro de la ventana.",
        }
        for attack, sites in sites_by_attack.items()
        if len(sites) > 1
    ]
    return out[:limit]


def _refs(events: list[NormalizedEvent], n: int = 3) -> list[str]:
    return list(dict.fromkeys(e.evidence_reference for e in events if e.evidence_reference))[:n]


def build_findings(events: list[NormalizedEvent], agg: dict[str, Any]) -> list[dict[str, Any]]:
    attacks = [e for e in events if is_attack(e)]
    allowed = [e for e in attacks if is_suspicious_allowed(e)]
    severe = [e for e in attacks if any(k in (e.attack_type or "") for k in SEVERE_KEYWORDS)]
    bots = [e for e in events if e.product != "abp" and is_bot_signal(e)]
    abp_auto = [e for e in events if e.product == "abp" and is_bot_signal(e)]
    abp_open = [e for e in abp_auto if e.normalized_action not in ("blocked", "challenged")]
    window = {"start": agg["first_seen"], "end": agg["last_seen"]}
    limit_waf = "Solo Cloud WAF. Timestamps con precisión de inicio de visita."
    limit_abp = "Logs de ABP, posiblemente muestreados. Las violaciones son indicios, no prueba de malicia."
    specs = [
        (
            "F-WAF-ATTACKS", attacks, "high" if severe else "medium", "high",
            f"Imperva detectó {len(attacks)} evento(s) de ataque desde la IP.",
            "Revisar las firmas y sitios afectados.",
        ),
        (
            "F-WAF-NOT-BLOCKED", allowed, "high", "medium",
            f"{len(allowed)} evento(s) de ataque no fueron bloqueados ni desafiados.",
            "Validar la política de mitigación del sitio. Una solicitud permitida no prueba explotación.",
        ),
        (
            "F-BOT-CLASSIFICATION", bots, "low", "medium",
            "Imperva clasifica parte del tráfico de esta IP como automatización (clientType, "
            "clientApplication o regla distil_bad_bots, valores originales).",
            "Distinguir bots legítimos de maliciosos con contexto adicional.",
        ),
        (
            "F-ABP-AUTOMATION", abp_auto, "medium" if abp_open else "low", "high",
            f"ABP reportó violaciones de automatización en {len(abp_auto)} solicitud(es) "
            f"(nombres originales en top_bot_signals); {len(abp_open)} sin bloqueo ni desafío.",
            "Confirmar si es un bot conocido (monitoreo, proveedor) o automatización no autorizada. "
            "Revisar la política de ABP si la categoría es no_selector.",
        ),
        (
            "F-MULTI-TARGET",
            events if {"multiple_sites", "multiple_applications"} & set(agg["behaviors"]) else [],
            "medium", "high",
            "La IP tuvo actividad en más de un sitio o aplicación.",
            "Evaluar si es un barrido o reconocimiento.",
        ),
        (
            "F-BURST",
            events if "burst_activity" in agg["behaviors"] else [],
            "medium", "medium",
            "Se observó una ráfaga de eventos en una misma hora.",
            "Revisar la línea temporal.",
        ),
    ]
    return [
        {
            "id": fid,
            "description": desc,
            "severity": sev,
            "confidence": conf,
            "evidence": _refs(evs),
            "source": "imperva_abp_logs" if fid.startswith("F-ABP") else "imperva_waf",
            "time_range": window,
            "recommendation": rec + " (informativo, sin acción automática)",
            "limitations": [limit_abp if fid.startswith("F-ABP") else limit_waf],
        }
        for fid, evs, sev, conf, desc, rec in specs
        if evs
    ]
