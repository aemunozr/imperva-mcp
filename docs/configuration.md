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
| `LOGS_ENABLED` | `false` | Activa los módulos `abp` y `waf_logs` (descarga de logs) |
| `LOGS_URL` | vacío | "Log server URL" de la conexión. Solo `https://logsN.incapsula.com/<id>_<id>/` |
| `LOGS_API_ID`, `LOGS_API_KEY` | vacío | Credenciales de la conexión de logs (no las de Cloud WAF) |
| `LOGS_MAX_FILES` | 200 | Archivos a leer por búsqueda, además de unas 20 sondas para ubicar la ventana |
| `LOGS_MAX_MB` | 100 | Megabytes por búsqueda. Al superarlo, el resultado queda `PARTIAL` |

### Costo de la búsqueda en logs

El servidor no filtra por IP ni por fecha y no admite lecturas parciales. Entran unos 230 archivos (unos 90 MB) por minuto y la retención es de unas 48 horas. Con los valores por defecto, una búsqueda tarda 1 a 2 minutos, descarga unos 90 MB y, para ventanas de más de un minuto, lee una **muestra** del rango (por ejemplo 233 de 19.000 archivos para una hora). Ausencia de eventos en una muestra no prueba ausencia de tráfico. Todo se procesa en memoria; no se guarda nada en disco.

Variables de la propuesta inicial que **no** se incluyeron: `IMPERVA_ATO_*`, `IMPERVA_ANALYTICS_*`, `IMPERVA_DDOS_ENABLED`. No existe API de consulta documentada para esos módulos (ver `api_gaps.md`). ABP se obtiene por la descarga de logs (`IMPERVA_LOGS_*`).

Pesos y umbrales de riesgo: constantes `DEFAULT_WEIGHTS` y `DEFAULT_THRESHOLDS` en `core/risk_scoring.py`. Umbral de ráfaga: `BURST_EVENTS_PER_HOUR` en `core/aggregation.py`. Aún no se exponen por variables de entorno.
