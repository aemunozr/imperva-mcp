# Catálogo de herramientas MCP

Todas son de solo lectura (`readOnlyHint`). Parámetros comunes: `ip` (IPv4/IPv6), `site_ids` (numéricos, o `IMPERVA_SITE_IDS`) y la ventana temporal:

- `lookback_hours` (1 a `MAX_LOOKBACK_HOURS`, defecto 168): las últimas N horas.
- O bien `start` y `end` juntos, en ISO 8601. Sin zona horaria se asume `America/Santiago`. `end` no puede estar en el futuro y `start` no puede ser anterior a `MAX_LOOKBACK_HOURS`.

`SIN_EVENTOS_DE_SEGURIDAD` no prueba que la IP no pasara por Imperva: la API de Visitas solo lista visitas con eventos de seguridad.

## Investigación

| Herramienta | Uso |
|---|---|
| `investigate_ip` | Triage consolidado de una IP. `detail_level`: `summary` (N1), `detailed` (N2), `forensic` (N3). Los eventos solo se devuelven en `forensic` con `include_raw_events=true` (eventos normalizados y sanitizados, nunca la respuesta cruda) |
| `investigate_alert` | (Con logs: ver la sección de logs.) Contrasta una alerta externa con Imperva para 1 a 10 IP. Recibe `alert_time`, `window_minutes` (defecto 10) y `margin_minutes` (defecto 30). Devuelve un `verdict` por IP: `ACTIVIDAD_EN_VENTANA`, `ACTIVIDAD_FUERA_DE_VENTANA`, `SIN_EVENTOS_DE_SEGURIDAD` o `SIN_COBERTURA` |
| `investigate_ips` | Hasta 10 IP en lote, resumen compacto |
| `compare_ips` | 2 a 10 IP: sitios, tipos de ataque y User Agents compartidos. Indicios, no atribución |

## WAF por IP

| Herramienta | Devuelve |
|---|---|
| `get_ip_waf_summary` | Conteos, primera y última vez, mitigación, comportamientos |
| `get_ip_waf_events` | Eventos normalizados, paginados (`limit` máx. 200, `offset`) |
| `get_ip_attacks` | Eventos con ataque detectado, paginados |
| `get_ip_blocked_requests` | Bloqueados o desafiados, paginados |
| `get_ip_allowed_suspicious_requests` | Ataques no bloqueados ni desafiados, paginados. No implica explotación |
| `get_ip_attack_signatures` | Tipos de ataque y códigos de firma originales |
| `get_ip_targeted_urls` | Rutas sin query |
| `get_ip_targeted_sites` | Sitios con actividad |
| `get_ip_user_agents` | User Agents (datos no confiables) |
| `get_ip_sessions` | Visitas agrupadas |
| `get_ip_mitigations` | Acciones y porcentaje de mitigación sobre ataques |
| `get_ip_timeline` | Línea horaria UTC y `America/Santiago` |

## Logs descargables (ABP y acceso WAF)

Con `IMPERVA_LOGS_ENABLED=true`:

- `investigate_ip` acepta los módulos `abp` (logs de ABP: categoría, acción, violaciones y comportamientos con sus nombres originales) y `waf_logs` (Access Logs: todo el tráfico, incluido el permitido sin eventos de seguridad). Sus resúmenes van en `abp` y `waf_logs` de la respuesta. El riesgo suma Visits y ABP; los access logs no se suman para no contar dos veces los eventos de seguridad.
- `investigate_alert` lee los logs una sola vez para todas las IP y agrega `logs_in_alert_window`, `logs_query_window`, `logs_status` y `logs_search` (archivos leídos, MB, si hubo muestreo y retención disponible). `use_logs=false` lo evita.
- Nunca se devuelven cuerpos POST, query, referer, cabeceras, cookies, tokens, huellas TLS ni geolocalización precisa: el parser solo extrae una lista cerrada de campos.
- Retención de unas 48 horas y búsqueda muestreada en ventanas largas. Ver `configuration.md`.

## Sitio y diagnóstico

| Herramienta | Devuelve |
|---|---|
| `get_site_attack_summary` | Estadísticas agregadas por sitio (`threats`, `incap_rules`, series). Sin filtro por IP |
| `get_api_capabilities` | Estado de documentación de cada módulo. Sin red |
| `get_mcp_health` | Versión, módulos y presencia de credenciales (sin valores) |

## No implementadas

Sin API pública documentada: herramientas ATO (7), ABP (7), Attack Analytics (6), `get_ip_reputation`. Sin base en la API: `get_top_attackers`, `list_available_sites`, `get_attack_details`, `get_security_overview`, `get_waf_mitigation_summary` (cubierta a nivel sitio por `get_site_attack_summary`). Ver `api_capabilities.md`.
