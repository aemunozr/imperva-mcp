# Cambios

## 0.1.0 (2026-12-21)

- Fase 0: inventario de API y brechas (`docs/api_*.md`).
- Cliente Cloud WAF de solo lectura (visitas y estadísticas) con allowlist, TLS verificado, reintentos y límite de tasa.
- Normalización, deduplicación, agregación, correlación, línea temporal y riesgo explicable.
- 18 herramientas MCP por STDIO, incluida `investigate_ip`.
- ATO, ABP, Attack Analytics y reputación: `NOT_SUPPORTED` (sin API pública documentada).
- WAF Visits validada parcialmente con una cuenta real (1 sitio de QA, solo lectura). El resto sin validar.
- Detección de automatización ampliada con valores reales (`clientType`, `clientApplication`, `distil_bad_bots`).
- `threatPattern` (campo no documentado) se descarta.
