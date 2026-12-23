# Brechas de API y alternativas

| Brecha | Impacto | Alternativa (sin scraping ni endpoints privados) |
|---|---|---|
| Sin API pública de consulta de ATO | No hay eventos ATO por IP ni resultado de autenticación | Exportar logs vía SIEM Logs al SIEM y consultar allí. Definir un conector `siem` futuro |
| Sin API pública de consulta de ABP | No hay puntaje de bot ni desafíos CAPTCHA por IP | Igual que ATO. Mientras tanto, usar `clientType` y `clientApplication` de Visitas |
| Attack Analytics sin contrato revisable | No hay incidentes ni campañas | Confirmar si la cuenta exporta incidentes al SIEM. Correlación local por `incidentId` de Visitas |
| Sin ranking de atacantes por IP | `get_top_attackers` no es posible | Agregar desde el SIEM |
| Sin reputación de IP de Imperva | No hay campo de reputación | Fuentes externas, solo con autorización explícita |
| Visitas con granularidad de día completo y un sitio por consulta | Más llamadas y filtrado local por hora | El MCP filtra por `startTime` y consulta sitios en paralelo con límite |
| Sin límite de tasa oficial confirmado | Riesgo de 429 | Límite conservador local (4 concurrentes, backoff) y lectura de `Retry-After` |
| Sin enumeración de sitios revisada | `list_available_sites` no implementada | Configurar `IMPERVA_SITE_IDS` por entorno |
| Permisos mínimos de la clave API no confirmados | Riesgo de usar una clave con permisos de escritura | Crear una clave con rol de solo lectura. El MCP además aplica allowlist de endpoints |
| Contrato obtenido de un espejo de terceros | Posible desfase con la documentación oficial | Contrato con pruebas de contrato y validación real antes de VALIDATED |

## Decisión de seguridad

La API de Visitas y Estadísticas usan `POST` para consultas de lectura. El cliente base solo acepta una allowlist cerrada de `(método, ruta)`: `/api/visits/v1`, `/api/stats/v1`. `/api/v1/infra/events` está DOCUMENTED pero no implementado (sin filtro por IP atacante). Cualquier otra ruta lanza un error antes de enviar la solicitud.

## Actualización 2026-12-21: entrega de logs por API de Imperva

La consola de la cuenta (SIEM Logs, Log Configuration) muestra una conexión con método de entrega "Imperva API" y estos tipos de log habilitados: Cloud WAF (Access Logs, Security Logs), ABP (ABP) y ATO (ATO, ATO_TRAFFIC_ANOMALY). La conexión se vio en la consola. No se ha probado ninguna descarga.

Impacto previsto, pendiente de validar con una descarga real:

| Brecha | Estado anterior | Estado ahora |
|---|---|---|
| Tráfico sin eventos de seguridad (Access Logs) | No visible en Visits | DOCUMENTED por logs. UNVERIFIED en formato y retención |
| ABP por IP | NOT_AVAILABLE | Logs descargables. UNVERIFIED. Sin consulta filtrada |
| ATO por IP y resultado de autenticación | UNVERIFIED | Logs descargables. Los campos reales no están comprobados |

Limitaciones conocidas del modo descarga (README del descargador oficial `imperva/incapsula-logs-downloader`):
- Son archivos comprimidos listados en un índice, no una consulta con filtros. Se descarga y se filtra por IP localmente.
- Pueden venir cifrados con una clave pública de la cuenta.
- La URL de logs es propia de la cuenta y se obtiene en la consola.

Antes de implementar: confirmar URL, cifrado, retención, tamaño de archivo y formato (CEF o LEEF) con una prueba que solo lea el índice.

### Prueba de acceso a la descarga de logs (2026-12-21)

- Método confirmado en el código oficial (`script/FileDownloader.py`, `script/LogsFileIndex.py`): `GET <Log server URL>logs.index` con autenticación básica `API_ID:API_KEY`.
- Resultado: HTTP 401 (`nginx`) con dos claves distintas, desde el MCP y desde el navegador del usuario. El problema no es del cliente.
- Actualización: con la clave regenerada, tras un tiempo de espera, `logs.index` respondió HTTP 200 (unos 9 MB, alrededor de 503.000 nombres de archivo `.log` con numeración correlativa). La causa del 401 más probable fue la propagación de la clave nueva. Estado: acceso confirmado al índice.

### Formato observado en descargas reales (solo lectura, en memoria)

| Aspecto | Observado |
|---|---|
| Volumen | Unos 230 archivos y unos 90 MB por minuto. 400 archivos (unos 157 MB) cubren pocos minutos |
| Tipos mezclados en el índice | ABP en JSON (lista de registros, sin cabecera, sin cifrar ni comprimir, unos 100 registros por archivo, segundos de tráfico) y WAF en CEF (cabecera más `\|==\|`, comprimido con zlib, sin cifrar, unas 1.100 líneas y unos 8 minutos por archivo) |
| ABP: campos útiles | `client.ip`, `@timestamp` (ms), `imperva.ids.site_name`, `imperva.abp.category` (`suspicious`, `no_violations`, `no_selector`, `mitigated`), `monitor_action` (`block`, `captcha`, `identify`, `captcha_cleared`, vacío), `bot_violations`, `bot_behaviors`, `bot_deciding_condition_names`, `policy_name`, `requests_per_minute`, `http.request.method`, `url.path`, `user_agent.original` |
| ABP: campos sensibles a descartar | `url.query`, cabeceras (`headers_*`, `imperva.headers`), `cookie_names`, `token_id`, `fpid`, `zid`, `zuid`, `pid`, `hsig`, `tls_fingerprint` |
| WAF CEF: campos útiles | `src`, `start` (ms), `act` (`REQ_PASSED`, `REQ_CACHED_FRESH`, `REQ_BAD_CLIENT_CLOSED_CONNECTION`...), `sourceServiceName`, `requestMethod`, `cn1` (código HTTP), `request`, `requestClientApplication`. Nombre de evento en la cabecera CEF (`Normal` para tráfico sin amenaza) |
| WAF CEF: campos sensibles a descartar | **`postbody`** (cuerpo de solicitudes POST: se observaron RUT, puede contener credenciales), `cs4` (contiene identificadores de cliente), `ref` (referer con parámetros) |
| Diferencia con Visits | Los logs incluyen el tráfico permitido sin eventos de seguridad (Access Logs). Visits no |
| Cobertura del índice | Unos 510.000 archivos, que cubren unas 48 horas (muestra del 2026-12-23: del 21-12 15:23 al 23-12 15:33, hora de Chile) |
| Lectura parcial | El servidor ignora `Range` (siempre responde 200 con el archivo completo). No se puede detectar el tipo sin descargar |
| Consecuencia de diseño | No se puede descargar una hora completa por alerta (unos 5 GB). El conector debe acotar por número de archivo, con tope de archivos y megabytes, y avisar del recorte |

- TLS: el host requiere el almacén de certificados del sistema (`truststore`) en esta red. El almacén por defecto de Python falla.
