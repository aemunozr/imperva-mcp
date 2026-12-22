# Configuración

Variables de entorno con prefijo `IMPERVA_`, o archivo `.env` (en el directorio actual o en la raíz del proyecto). Plantilla: `.env.example`.

| Variable | Defecto | Descripción |
|---|---|---|
| `API_ID`, `API_KEY` | vacío | Credenciales de Cloud WAF (cabeceras `x-API-Id`, `x-API-Key`). Usar clave de solo lectura |
| `ACCOUNT_ID` | vacío | Reservado. Sin uso en las consultas actuales |
| `WAF_ENABLED` | `false` | Activa el módulo WAF |
| `SITE_IDS` | vacío | Sitios por defecto (coma). La API de Visitas exige un `site_id` por consulta |
| `BASE_URL` | `https://my.imperva.com` | Solo `my.imperva.com` o `api.imperva.com` por HTTPS |
| `TIMEOUT_SECONDS` | 30 | |
| `MAX_RETRIES` | 3 | Backoff exponencial y `Retry-After` en 429 y 5xx |
| `MAX_CONCURRENT_REQUESTS` | 4 | Solicitudes simultáneas |
| `MAX_REQUESTS_PER_MINUTE` | 60 | Conservador: el límite oficial no está confirmado |
| `MAX_LOOKBACK_HOURS` | 720 | Ventana máxima. La API admite hasta 90 días |
| `MAX_EVENTS_LIMIT` | 5000 | Máximo de `max_events` |
| `CACHE_ENABLED`, `CACHE_TTL_SECONDS` | `false`, 300 | Caché en memoria |
| `LOG_LEVEL` | `INFO` | Logs por stderr |

Variables de la propuesta inicial que **no** se incluyeron: `IMPERVA_ATO_*`, `IMPERVA_ABP_*`, `IMPERVA_ANALYTICS_*`, `IMPERVA_DDOS_ENABLED`. No existe mecanismo de autenticación documentado para esas API (ver `api_gaps.md`).

Pesos y umbrales de riesgo: constantes `DEFAULT_WEIGHTS` y `DEFAULT_THRESHOLDS` en `core/risk_scoring.py`. Umbral de ráfaga: `BURST_EVENTS_PER_HOUR` en `core/aggregation.py`. Aún no se exponen por variables de entorno.
