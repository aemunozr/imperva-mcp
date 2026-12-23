# Ejemplos de investigación

Las consultas funcionan con una cuenta real. Aquí se muestran las llamadas y cómo cubren los casos de aceptación. Entradas en `examples/investigation_examples.json`.

| # | Caso | Cómo se responde | Cobertura |
|---|---|---|---|
| 0 | Contrastar una alerta del SIEM o del backend con hora concreta | `investigate_alert(ips, alert_time, window_minutes, margin_minutes, site_ids)` | Sí (WAF). Ver limitaciones de Visits |
| 1 | Investigar una IP 24 h en ATO, ABP y WAF | `investigate_ip(ip, 24)` | WAF. ATO y ABP: `NOT_SUPPORTED` |
| 2 | Credential Stuffing | No es posible: la API no trae resultado de autenticación | Limitación documentada |
| 3 | Aplicaciones atacadas | `get_ip_targeted_sites`, `summary.targeted_applications` | Sí |
| 4 | Solicitudes sospechosas permitidas | `get_ip_allowed_suspicious_requests` | Sí (inferencia del MCP) |
| 5 | ¿Bot malicioso? | `waf.bot_classifications` muestra la clasificación original del WAF | Parcial, sin puntaje ABP |
| 6 | User Agents | `get_ip_user_agents` | Sí |
| 7 | Línea temporal | `get_ip_timeline` o `include_timeline` | Sí |
| 8 | Incidentes en Attack Analytics | `waf.correlations` agrupa por `incidentId` del WAF. Analytics: `NOT_SUPPORTED` | Parcial |
| 9 | Comparar IP | `compare_ips` | Sí |
| 10 | Campaña distribuida | `compare_ips` da indicios. Sin atribución | Parcial |
| 11 | Efectividad de mitigación | `get_ip_mitigations`, `mitigation.mitigation_pct` | Sí |
| 12 | Resumen N1 | `investigate_ip(detail_level="summary")` | Sí |
| 13 | Análisis N2 | `investigate_ip(detail_level="detailed")` | Sí |
| 14 | Qué API están disponibles | `get_api_capabilities` | Sí |

## Forma de la respuesta (`summary`, recortada)

```json
{
  "ip": "203.0.113.25",
  "status": "partial",
  "risk": {"score": 41.2, "level": "MEDIUM", "confidence": 0.31, "factors": [...]},
  "coverage": {"ato": "NOT_SUPPORTED", "abp": "NOT_SUPPORTED", "waf": "SUCCESS", "analytics": "NOT_SUPPORTED"},
  "summary": {"first_seen": "...", "last_seen": "...", "event_count": 12, "observed_behaviors": ["attacks_not_blocked"]},
  "findings": [{"id": "F-WAF-NOT-BLOCKED", "severity": "high", "confidence": "medium", "...": "..."}],
  "limitations": ["..."]
}
```

Valores ilustrativos, no provienen de una cuenta real.
