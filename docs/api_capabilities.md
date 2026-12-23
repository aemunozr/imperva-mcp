# Matriz de capacidades reales de las API

Estados: DOCUMENTED, VALIDATED, UNVERIFIED, NOT_AVAILABLE, ACCESS_DENIED (definidos en `api_inventory.md`).
Solo la consulta de visitas por IP está VALIDATED, de forma parcial (un sitio de QA, 2026-12-21). El resto sigue sin validar. Detalle en `api_inventory.md`.

## Capacidades por módulo

| Capacidad | Módulo | Estado | Fuente | Comentario |
|---|---|---|---|---|
| Listar visitas (sesiones) de una IP en un sitio | WAF | VALIDATED (parcial) | `POST /api/visits/v1` (`ip`) | Un sitio por consulta, granularidad de día completo |
| Amenazas y reglas de seguridad por solicitud | WAF | DOCUMENTED | `actions[].threats` | Nombres originales (`api.threats.*`) |
| Acción de mitigación por solicitud | WAF | DOCUMENTED | `requestResult`, `securityRuleAction` | Bloqueo, desafío, permitido |
| Solicitudes sospechosas permitidas | WAF | DOCUMENTED (derivado) | `threats` con acción de alerta o `requestResult` permitido | Inferencia del MCP, no clasificación de Imperva |
| Clasificación de cliente (bot o humano) | WAF | DOCUMENTED | `clientType`, `clientApplication` | Es la clasificación del WAF, no el puntaje ABP |
| User Agents por IP | WAF | DOCUMENTED | `userAgent` | |
| Estadísticas por sitio y cuenta | WAF | DOCUMENTED | `POST /api/stats/v1` | Sin filtro por IP |
| Eventos de DDoS de infraestructura | DDoS | DOCUMENTED | `POST /api/v1/infra/events` | Sin filtro por IP atacante |
| Eventos ATO por IP | ATO | UNVERIFIED | | Sin contrato público encontrado |
| Autenticación exitosa o fallida | ATO | NOT_AVAILABLE | | No hay evidencia explícita en la API de Visitas |
| Eventos ABP por IP (categoría, acción, violaciones) | ABP | VALIDATED (logs) | Descarga de logs, JSON | Unas 48 h de retención. Sin puntaje numérico de bot en los campos observados |
| Tráfico permitido por IP (Access Logs) | WAF | VALIDATED (logs) | Descarga de logs, CEF | Lo que Visits no muestra. Muestreado en ventanas largas |
| Incidentes y campañas | Attack Analytics | UNVERIFIED | | Sin contrato |
| Reputación de IP | Reputación | NOT_AVAILABLE | | Sin API pública de Imperva |
| Listar sitios | Gestión de sitios | UNVERIFIED | | Se requiere confirmar el endpoint de lectura de la API de Gestión de Sitios (no revisado) |
| Inventario y hallazgos de API Security | API Security | UNVERIFIED | | |

## Cobertura de las herramientas MCP solicitadas

| Herramienta | Implementable ahora | Base |
|---|---|---|
| `get_ip_waf_events`, `get_ip_attacks`, `get_ip_blocked_requests`, `get_ip_allowed_suspicious_requests`, `get_ip_targeted_urls`, `get_ip_targeted_sites`, `get_ip_attack_signatures`, `get_ip_waf_summary`, `get_ip_mitigations`, `get_ip_user_agents`, `get_ip_sessions`, `get_ip_timeline` | Sí | Visitas |
| `get_waf_mitigation_summary`, `get_site_attack_summary`, `get_security_overview` | Sí (nivel sitio) | Estadísticas |
| `get_ip_attacks` (detalle `get_attack_details`) | Parcial | Visitas por `incidentId` |
| `get_mcp_health`, `get_api_capabilities` | Sí | Locales |
| `compare_ips`, `investigate_ips`, `investigate_ip` | Sí, con cobertura parcial | Combinan lo anterior |
| `get_top_attackers` | No | La API no ofrece ranking por IP. Requiere SIEM |
| Herramientas ATO (7) | No | UNVERIFIED |
| Herramientas ABP (7) | No | NOT_AVAILABLE |
| Herramientas Attack Analytics (6) | No | UNVERIFIED |
| `get_ip_reputation` | No | NOT_AVAILABLE |
| `list_available_sites` | No | Falta contrato revisado. Se usan `site_ids` configurados |

Las herramientas no implementables se registran como `NOT_SUPPORTED` en el módulo correspondiente de `investigate_ip` y no se exponen como herramientas MCP independientes hasta existir contrato.
