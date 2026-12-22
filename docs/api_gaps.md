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
