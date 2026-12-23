# Cambios

## Sin publicar

- Ventana absoluta (`start`, `end`, ISO 8601) en todas las herramientas de investigación. Sin zona horaria se asume `America/Santiago`.
- Nueva herramienta `investigate_alert`: contrasta una alerta externa con Imperva para 1 a 10 IP, con veredicto determinista por IP. Probada con datos reales.
- Las respuestas advierten que Visits solo lista visitas con eventos de seguridad.
- Conector de descarga de logs (`IMPERVA_LOGS_*`): módulos `abp` y `waf_logs` en `investigate_ip` e `investigate_alert`. Ubica la ventana por búsqueda binaria, con topes de archivos y MB, en memoria. Lista cerrada de campos: nunca devuelve cuerpos POST, query, cabeceras, cookies, tokens ni huellas. Probado con la cuenta real.
- Hallazgo `F-ABP-AUTOMATION` con las violaciones originales de ABP.
- Dependencia nueva: `truststore` (TLS con el almacén del sistema para el servidor de logs).

## 0.1.0 (2026-12-21)

- Fase 0: inventario de API y brechas (`docs/api_*.md`).
- Cliente Cloud WAF de solo lectura (visitas y estadísticas) con allowlist, TLS verificado, reintentos y límite de tasa.
- Normalización, deduplicación, agregación, correlación, línea temporal y riesgo explicable.
- 18 herramientas MCP por STDIO, incluida `investigate_ip`.
- ATO, ABP, Attack Analytics y reputación: `NOT_SUPPORTED` (sin API pública documentada).
- WAF Visits validada parcialmente con una cuenta real (1 sitio de QA, solo lectura). El resto sin validar.
- Detección de automatización ampliada con valores reales (`clientType`, `clientApplication`, `distil_bad_bots`).
- `threatPattern` (campo no documentado) se descarta.
