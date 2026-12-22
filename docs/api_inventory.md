# Inventario de API de Imperva

Fecha de investigación: 2026-12-21. Estado de validación contra API reales: **ninguna validada** (no hay credenciales ni autorización para consultas reales).

## Leyenda de estados

| Estado | Significado |
|---|---|
| DOCUMENTED | Existe contrato público (OpenAPI o documentación) revisado. No probado contra una cuenta real. |
| VALIDATED | Probado contra una cuenta real con autorización. |
| UNVERIFIED | Se mencionó en alguna fuente, pero no se encontró contrato revisable. |
| NOT_AVAILABLE | No se encontró API pública de consulta; solo consola web o entrega de logs. |
| ACCESS_DENIED | La API existe pero la credencial no tiene permiso (se registra tras una prueba real). |

## Validación real (2026-12-21)

Cloud WAF Visits (`POST /api/visits/v1`) se probó con una cuenta real, una clave de solo lectura y un sitio de QA, con lectura únicamente. Resultado: **VALIDATED parcial**.

| Comprobado | Resultado |
|---|---|
| Host `https://my.imperva.com` | HTTP 200. `api.imperva.com` responde 403 con HTML de Incapsula: no sirve esta API |
| Autenticación `x-API-Id` y `x-API-Key` | Válida. Permiso de lectura confirmado |
| Parámetros `site_id`, `time_range=custom`, `start`, `end`, `ip`, `page_size`, `page_num` | Aceptados |
| Respuesta | `res`, `res_message`, `debug_info`, `visits` |
| Campos de visita | Los documentados, más `threatPattern` en cada amenaza (**no documentado, sensible: se descarta**) |
| Valores de `requestResult` | `req_challenge_javascript`, `req_blocked_security`, `req_blocked_visitor` |
| Valores de `securityRuleAction` | `rule_action_block`, `rule_action_block_user`, `rule_action_block_ip`, `rule_action_intrusive_html` |
| Valores de `securityRule` | `distil_bad_bots`, `customRule`, `illegal_resource_access` |
| `clientType` | `Unclassified`, `Hacking Tool`, `Feed Fetcher`, `Browser` |
| `clientApplication` | `Go HTTP library`, `Browser Impersonator`, `Bot`, `Headless Chrome`, `.NET WebClient`, `Chrome` |
| Salida del MCP | 0 fugas de `queryString`, `postData` y `threatPattern` sobre 290 valores sensibles |

**Hallazgo de cobertura (2026-12-21):** en las 100 visitas más recientes de cada uno de 4 sitios (400 visitas, últimas 6 horas), ninguna carecía de amenazas asociadas. Visits parece listar solo visitas con actividad de seguridad y no todo el tráfico. No se confirmó con documentación oficial. Consecuencia: `NO_DATA` no prueba que una IP no haya pasado por Imperva, y no sirve para confirmar tráfico legítimo. Para ver todo el tráfico haría falta SIEM Logs.

También se observó `req_blocked_acl` (bloqueos por ACL) y `req_post_timeout`, y `clientType` `DDoS Bot` y `Feed Fetcher`.

No comprobado: otros sitios, rangos largos, paginación con más de 100 visitas, límite de tasa, retención, códigos de error de negocio (`res` distinto de 0), acciones permitidas y alertadas (la muestra solo tuvo bloqueos y desafíos). `Stats` no se probó.

Observación: `api.threats.distil_bad_bots` indica que el WAF reporta detecciones de bots (origen ABP/Distil) dentro de Visits. No sustituye el puntaje ABP.

## Fuentes y su confiabilidad

- El portal oficial `docs-cybersec.thalesgroup.com` se renderiza con JavaScript y no se pudo leer de forma automática (solo devuelve el marco de la página).
- El contrato OpenAPI de la API de Tráfico se obtuvo del espejo `artifacts.apis.io` (catálogo de terceros, licencia "Imperva License Agreement"). Es un derivado de la documentación oficial, no la fuente oficial. **Debe contrastarse con la documentación oficial antes de pasar a VALIDATED.**
- Datos de terceros (por ejemplo límites de 100 solicitudes por minuto) se marcan UNVERIFIED.

## 1. Cloud WAF: API de Estadísticas de Tráfico y Logs

| Campo | Valor |
|---|---|
| Nombre oficial | Cloud Application Security Traffic Statistics and Logs API |
| URL base | `https://my.imperva.com` (según el servidor del contrato). Otras APIs de gestión usan `https://api.imperva.com`. |
| Autenticación | Cabeceras HTTP `x-API-Id` y `x-API-Key`. |
| Permisos requeridos | UNVERIFIED. La clave API hereda el rol del usuario/cuenta que la creó. Se debe confirmar el permiso mínimo de lectura de estadísticas y visitas. |
| Rate limits | UNVERIFIED. Un catálogo de terceros menciona 100 solicitudes por minuto y ráfaga de 10 por segundo. No confirmado en documentación oficial. |
| Retención | `time_range` admite hasta `last_90_days`. Los resultados son por días completos. |
| Estado | Visits: VALIDATED parcial (ver "Validación real"). Stats e Infra: DOCUMENTED |

### 1.1 Visitas (`getVisits`)

| Campo | Valor |
|---|---|
| Endpoint | `/api/visits/v1` |
| Método | `POST` (consulta de solo lectura. Documentada como "Get visits": obtiene un log de visitas recientes). |
| Obligatorios | `site_id` |
| Opcionales | `time_range` (`today`, `last_7_days`, `last_30_days`, `last_90_days`, `month_to_date`, `custom`; por defecto `last_7_days`), `start`, `end` (milisegundos desde 1970, con `custom`), `page_size` (defecto 10, máximo 100), `page_num` (desde 0), `security`, `country`, `ip`, `visit_id`, `list_live_visits`, `use_previous_region` |
| Filtro por IP | **Sí**, parámetro `ip` (una dirección). |
| Filtro temporal | Sí. Granularidad de día completo: un rango menor a 24 h devuelve el día completo. El MCP debe filtrar por `startTime` localmente. |
| Filtro por sitio | Sí, `site_id` es obligatorio y admite un solo sitio. Para varios sitios se hace una consulta por sitio. |
| Paginación | `page_size` y `page_num`. No hay total declarado en el contrato: se pagina hasta recibir una página con menos elementos que `page_size`. |
| Campos de respuesta | Ver sección "Campos" abajo. |
| Limitaciones | Un `site_id` por consulta. Los campos `queryString` y `postData` pueden contener datos sensibles y el MCP nunca debe devolverlos. Visitas "vivas" pueden actualizarse (`list_live_visits`). No incluye un campo explícito de resultado de autenticación (ATO) ni de puntaje de bot. |
| Referencia | `docs-cybersec.thalesgroup.com/bundle/api-docs/page/api/api-overview.htm` y el contrato OpenAPI espejo (ver `api_references.md`). |

Campos de una visita (`SessionItem`): `id`, `siteId`, `startTime`, `endTime`, `clientIPs`, `country`, `countryCode`, `clientType`, `clientApplication`, `clientApplicationId`, `clientApplicationVersion`, `httpVersion`, `userAgent`, `os`, `osVersion`, `supportsCookies`, `supportsJavaScript`, `hits`, `pageViews`, `entryReferer`, `entryPage`, `servedVia`, `securitySummary`, `actions`.

Campos de una acción (`ActionItem`): `url`, `queryString` (sensible), `postData` (sensible), `requestResult`, `isSecured`, `httpStatus`, `responseTime`, `thinkTime`, `incidentId`, `threats`.

Campos de una amenaza (`ThreatItem`): `securityRule`, `alertLocation`, `attackCodes`, `securityRuleAction`.

Ejemplo de respuesta anonimizado (valores de documentación, IP del rango TEST-NET-3):

```json
{
  "res": 0,
  "res_message": "OK",
  "visits": [
    {
      "id": "0000000000000000001",
      "siteId": 1,
      "startTime": 1361468485000,
      "endTime": 1361468486000,
      "clientIPs": ["203.0.113.25"],
      "countryCode": ["XX"],
      "clientApplication": "Bot",
      "userAgent": "Mozilla/5.0 (ejemplo)",
      "hits": 1,
      "securitySummary": {"api.threats.sql_injection": "2"},
      "actions": [
        {
          "url": "www.ejemplo.test/ruta",
          "requestResult": "api.request_result.req_blocked",
          "httpStatus": 403,
          "incidentId": "0000-0000",
          "threats": [
            {
              "securityRule": "api.threats.sql_injection",
              "securityRuleAction": "api.rule_action_type.rule_action_block"
            }
          ]
        }
      ]
    }
  ]
}
```

### 1.2 Estadísticas (`getStats`)

| Campo | Valor |
|---|---|
| Endpoint | `/api/stats/v1` |
| Método | `POST` (lectura) |
| Obligatorios | `time_range`, `stats`, y `account_id` o `site_id` |
| Opcionales | `start`, `end`, `granularity` (milisegundos) |
| Valores de `stats` | `visits_timeseries`, `hits_timeseries`, `bandwidth_timeseries`, `requests_geo_dist_summary`, `visits_dist_summary`, `caching`, `caching_timeseries`, `threats`, `incap_rules`, `incap_rules_timeseries`, `delivery_rules`, `delivery_rules_timeseries` |
| Filtro por IP | **No** (agregados por sitio o cuenta). |
| Sitios | `site_id` admite lista separada por comas. |
| Códigos de error | `res` 13001 (rango inválido), 13002 (granularidad inválida). |
| Uso en el MCP | Resumen de efectividad de mitigación por sitio (`get_site_attack_summary`, `get_waf_mitigation_summary` a nivel de sitio). No sirve para investigar una IP. |
| Estado | DOCUMENTED |

### 1.3 Eventos de Infrastructure Protection (`getInfraEvents`)

| Campo | Valor |
|---|---|
| Endpoint | `/api/v1/infra/events` |
| Método | `POST` (lectura) |
| Opcionales | `account_id`, `event_type`, `ip_prefix`, `page_size` (defecto 50, máximo 100), `page_num`, `start`, `end` |
| Filtro por IP | `ip_prefix` filtra la **IP protegida** (rango del cliente), **no** la IP del atacante. |
| Respuesta | `events[]` con `eventTime`, `eventType`, `bwTotal`, `ppsTotal`, `bwPassed`, `ppsPassed`, `bwBlocked`, `ppsBlocked`, `eventTarget`, `reportedByPop` |
| Limitaciones | Solo cuentas con Infrastructure Protection (DDoS de red). No atribuye tráfico a IP origen. |
| Estado | DOCUMENTED |

Otros endpoints del mismo contrato (`/api/v1/infra/stats`, `/top-table`, `/top-graph`, `/histogram`) quedan DOCUMENTED pero fuera del alcance inicial. Los endpoints `/api/logscollector/upload/publickey` y `/api/logscollector/change/status` **modifican configuración** y quedan **prohibidos** en la allowlist.

## 2. Account Takeover Protection (ATO)

| Campo | Valor |
|---|---|
| Estado | **UNVERIFIED** para consulta por API. Producto confirmado (ficha comercial). No se encontró contrato público de consulta de eventos. |
| Alternativa documentada | Entrega de logs vía SIEM Logs (consola `my.imperva.com`, Account Management, SIEM Logs, Log Configuration) hacia S3 o SFTP. Esto es una exportación, no una API de consulta. |
| Nota | La "API de Login Protect" (`/api/prov/v1/sites/lp/*`) gestiona usuarios de autenticación de 2 factores de la consola. **No es ATO Protection** y modifica configuración: prohibida. |

## 3. Advanced Bot Protection (ABP)

| Campo | Valor |
|---|---|
| Estado | **NOT_AVAILABLE** como API pública de consulta por IP (según lo encontrado). |
| Evidencia | La integración documentada por Google SecOps indica que los logs de ABP se entregan mediante SIEM Logs a un bucket S3. |
| Alternativa | Ingerir esos logs en el SIEM del CSIRT y consultar allí (ver `api_gaps.md`). |
| Parcial | La API de Visitas (1.1) expone `clientType`, `clientApplication` y `securitySummary` del Cloud WAF (clasificación de cliente del WAF, no puntaje ABP). |

## 4. Attack Analytics

| Campo | Valor |
|---|---|
| Estado | **UNVERIFIED**. No se encontró documentación pública legible de una API de incidentes. |
| Evidencia | Hay referencias a rutas del tipo `api.imperva.com/analytics/...` en resultados de búsqueda sin contenido. Ninguna se acepta como contrato. |
| Regla | No se implementa cliente hasta contar con contrato oficial (restricción: no inventar endpoints). |
| Alternativa | Exportación de Attack Analytics hacia SIEM (si está habilitada en la cuenta) y consulta desde el SIEM. |

## 5. DDoS Protection

| Campo | Valor |
|---|---|
| Consulta | DOCUMENTED: `/api/v1/infra/events` (1.3) y estadísticas de infraestructura. Sin filtro por IP atacante. |
| Gestión | `/api/prov/v1/ddos-protection/*` (alta, edición, baja de IP protegidas) **modifica configuración**: prohibida. |

## 6. Reputación de IP

| Campo | Valor |
|---|---|
| Estado | **NOT_AVAILABLE** (no se encontró API pública de reputación de IP de Imperva). |
| Alternativa | Señales existentes en Visitas (`clientType`, `securitySummary`, acciones). Fuentes de inteligencia externas requieren autorización explícita por la restricción de no enviar datos a servicios no autorizados. |

## 7. Análisis de sesiones (Sessions Analytics)

| Campo | Valor |
|---|---|
| Estado | DOCUMENTED de forma parcial: la API de Visitas **es** la fuente de sesiones del Cloud WAF (cada visita es una sesión). |
| Limitación | No es una API separada de "Sessions Analytics". |

## 8. Eventos de seguridad (Security Events)

| Campo | Valor |
|---|---|
| Estado | DOCUMENTED de forma parcial por `actions[].threats` de Visitas y `stats=threats` / `incap_rules`. Los logs completos de eventos están disponibles solo vía SIEM Logs. |

## 9. API Security

| Campo | Valor |
|---|---|
| Estado | **UNVERIFIED**. El catálogo de terceros lista "Imperva API Security" pero no se pudo extraer el contrato de operaciones. |
| Regla | Fuera del alcance inicial. Revisar en la siguiente iteración. |
