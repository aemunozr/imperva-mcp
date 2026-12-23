# Tareas

## Fase 0: Descubrimiento
- [x] Investigar API oficiales y clasificar capacidades
- [x] `docs/api_inventory.md`, `api_capabilities.md`, `api_references.md`, `api_gaps.md`
- [x] Steering y specs de Kiro
- [ ] Pendiente humano: contrastar con el portal oficial (JS) y confirmar permisos, límites y retención

## Fase 1: Fundaciones
- [x] Estructura, `.venv` (Python 3.12 con uv), `pyproject.toml`, `.env.example`
- [x] Configuración, excepciones, credenciales, sanitización, auditoría
- [x] Cliente base con allowlist, reintentos, rate limit
- [x] Diagnóstico de conectividad (`scripts/test_connection.py`), `validate_credentials.py`, `smoke_test.py`

## Fase 2: Conectores
- [x] `WafClient` (visitas, estadísticas)
- [ ] BLOQUEADO: ATO, ABP, Attack Analytics, reputación (sin contrato público). Ver `docs/api_gaps.md`
- [ ] No implementado: eventos de infraestructura DDoS (sin filtro por IP atacante)

## Fase 3: Herramientas MCP
- [x] 12 herramientas WAF por IP, `get_site_attack_summary`, diagnóstico
- [x] `investigate_ip`, `investigate_ips`, `compare_ips`
- [x] Ventana absoluta (`start`/`end`) e `investigate_alert` (probada con datos reales)
- [x] Conector de logs (ABP y Access Logs WAF) en `investigate_ip` e `investigate_alert`, probado con datos reales
- [ ] Decidir: recolector continuo con resumen por IP (evita el muestreo y amplía la retención)
- [ ] Siguiente: detector de firma de robot, conteo de RUT distintos por IP (solo número), lista de bots conocidos, nombres de sitio en respuestas
- [ ] Pendiente: `get_attack_details`, `get_security_overview`, `list_available_sites` (sin contrato revisado)

## Fase 4: Análisis
- [x] Normalización, deduplicación, agregación, correlación, timeline, riesgo
- [ ] Pesos y umbrales por variable de entorno

## Fase 5: Validación
- [x] Unitarias, integración y contrato (64 pruebas), ruff limpio
- [x] Protocolo MCP por STDIO (`scripts/smoke_test.py`)
- [ ] Pendiente: auditoría de dependencias (`pip-audit`)
- [x] Prueba real autorizada de WAF Visits (parcial, 1 sitio QA, 2026-12-21)
- [ ] Pendiente: validar otros sitios, paginación, códigos de error, acciones permitidas, Stats

## Fase 6: Integración
- [x] Ejemplos de configuración Kiro (Windows, Linux), docs, ejemplos, Docker
- [ ] No se pudo escribir `.kiro/settings/mcp.json.example` (permiso denegado). Usar `examples/kiro-mcp.json`
- [ ] Integración con SOC Work Force (futura)
