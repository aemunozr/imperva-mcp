# Arquitectura definitiva

```
Kiro / agente SOC
      │ STDIO (MCP)
      ▼
server.py ── tools/ (delgadas, validan entrada)
                │
                ▼
          core/collection ──► clients/waf_client ──► base_client ──► Imperva (HTTPS, TLS verificado)
                │                                      allowlist, reintentos, límite de tasa
                ▼
   normalizer → deduplication → aggregation → correlation → timeline → risk_scoring
                │
                ▼
        respuesta JSON (summary | detailed | forensic)
```

## Capas

| Capa | Módulos | Responsabilidad |
|---|---|---|
| Servidor | `server.py`, `context.py` | FastMCP, STDIO, logs a stderr |
| Herramientas | `tools/ip_investigation`, `waf_tools`, `diagnostics_tools` | Validan y dan forma a la salida |
| Clientes | `clients/base_client`, `waf_client` | Solo lectura, allowlist de host y `(método, ruta)` |
| Recolección | `core/collection` | Consulta en paralelo por sitio, estado por fuente, recorte a la ventana |
| Análisis | `core/normalizer`, `deduplication`, `aggregation`, `correlation`, `timeline`, `risk_scoring` | Determinista, sin LLM |
| Infraestructura | `core/rate_limiter`, `cache`, `pagination`, `capabilities` | |
| Seguridad | `security/credentials`, `sanitization`, `audit` | Secretos, datos no confiables, auditoría |

## Ajustes respecto a la estructura propuesta

| Propuesta | Real | Motivo |
|---|---|---|
| `ato_client`, `abp_client`, `analytics_client`, `ddos_client`, `reputation_client`, `sessions_client` | No creados | Sin contrato público (ver `api_gaps.md`). Sesiones salen de la API de Visitas |
| `ato_tools`, `abp_tools`, `analytics_tools`, `ddos_tools`, `reputation_tools` | No creados | Idem. Responden `NOT_SUPPORTED` desde `core/capabilities.py` |
| `models/attacks.py`, `investigation.py`, `responses.py` | Solo `models/events.py` | Las respuestas son diccionarios. Un modelo más no aporta hoy |
| `core/capabilities.py` | Agregado `core/collection.py` | Concentra la recolección compartida por todas las herramientas |
| Caché SQLite | Caché en memoria con TTL | Desactivada por defecto. SQLite queda para si se necesita persistencia |

## Reglas de análisis (heurísticas)

- Una solicitud es `(visita, acción)`. Un evento es `(visita, acción, amenaza)`. Los conteos de eventos y de solicitudes se informan por separado.
- `normalized_action` se infiere por palabras clave (`block`, `challenge`, `alert`, `allow`). Lo no reconocido es `unknown`. Debe revisarse con datos reales.
- Ataque no mitigado = evento con amenaza y acción `allowed`, `alerted` o `unknown`. No implica explotación.
- Ráfaga: 20 o más eventos en una hora UTC (`BURST_EVENTS_PER_HOUR`).
- Riesgo: suma ponderada (volumen 30, no mitigado 25, tipo grave 15, múltiples objetivos 10, recurrencia 10, clasificación bot 10) con tope 100. Sin eventos o sin cobertura: `UNKNOWN`.
- Confianza = 0,6 × cobertura de módulos pedidos + 0,4 × volumen de evidencia (saturado en 20 eventos).
- Correlación: mismo `incidentId` (confianza alta) y mismo tipo de ataque en varios sitios (media). No se atribuyen IP a un actor por ASN, país o User Agent.

## Limitaciones del análisis

- Timestamps = inicio de la visita. La API entrega días completos.
- Sin detección de Credential Stuffing, Password Spraying ni resultado de autenticación: la API de Visitas no trae esa evidencia.
- No hay puntaje de bot de ABP.
