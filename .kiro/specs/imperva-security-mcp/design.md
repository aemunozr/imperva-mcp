# Diseño: imperva-security-mcp

## Capas
1. `server.py`: FastMCP, STDIO, registra herramientas.
2. `tools/`: validan entrada, llaman a servicios, aplican nivel de detalle.
3. `clients/`: `BaseClient` (HTTPX asíncrono, allowlist, reintentos con backoff, semáforo, `Retry-After`) y `WafClient` (visitas, estadísticas, eventos de infraestructura).
4. `core/`: `normalizer`, `deduplication`, `aggregation`, `correlation`, `timeline`, `risk_scoring`, `capabilities`, `cache`, `rate_limiter`, `pagination`.
5. `security/`: `credentials` (lee entorno, enmascara), `sanitization` (URLs, texto no confiable), `audit`.
6. `models/`: eventos, investigación y respuestas con Pydantic.

## Decisión de alcance (según Fase 0)
Solo la API de Tráfico de Cloud WAF tiene contrato revisable. Implementamos `WafClient`. ATO, ABP, Attack Analytics y reputación quedan `NOT_SUPPORTED` en `core/capabilities.py` con enlace a `docs/api_gaps.md`. Los archivos de cliente y herramientas de esos módulos se crean cuando haya contrato. Es un ajuste justificado de la estructura propuesta.

## Flujo de `investigate_ip`
Validar IP y rango, resolver módulos habilitados y sitios, consultar visitas por sitio (paginado, filtro `ip`), filtrar por hora local, normalizar, deduplicar por `visit_id` y `incidentId`, agregar, correlacionar, construir timeline, calcular riesgo, armar respuesta según `detail_level`.

## Modelo de eventos
Esquema común del encargo. Una visita genera un evento por acción (`actions[]`). Acciones normalizadas: `blocked`, `challenged`, `allowed`, `alerted`, `unknown`, derivadas de `requestResult` y `securityRuleAction` con tabla explícita. Valores no reconocidos se mantienen en `original_action` y `normalized_action` es `unknown`.

## Riesgo
Reglas con pesos configurables (diccionario en `risk_scoring.py`, sobrescribible por entorno). Confianza = cobertura de módulos consultados con éxito y volumen de evidencia. Sin datos suficientes, `UNKNOWN`.

## Seguridad
Allowlist `(POST, /api/visits/v1)`, `(POST, /api/stats/v1)`. Eventos de infraestructura quedan fuera (sin filtro por IP atacante). Cabeceras `x-API-Id` y `x-API-Key` nunca se registran. Respuestas se limpian de `queryString` y `postData` en el modelo antes de cualquier uso.

## Pruebas
Mocks HTTPX (`httpx.MockTransport`) con fixtures sintéticos. Pruebas de contrato contra los campos del OpenAPI. Pruebas reales opt-in.
