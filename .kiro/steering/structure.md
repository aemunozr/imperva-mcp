# Estructura

El workspace es la raíz del proyecto (equivale a `imperva-security-mcp/` del diseño).

- `src/imperva_mcp/clients/`: un cliente por API, todos sobre `base_client.py` (allowlist, reintentos, límites).
- `src/imperva_mcp/tools/`: herramientas MCP, delgadas, sin lógica de negocio.
- `src/imperva_mcp/core/`: normalización, correlación, timeline, riesgo, agregación, deduplicación, paginación, límite de tasa, caché, capacidades.
- `src/imperva_mcp/models/`: modelos Pydantic.
- `src/imperva_mcp/security/`: credenciales, sanitización, auditoría.
- `tests/{unit,integration,contract,fixtures}`, `scripts/`, `docs/`, `examples/`.

Los archivos de clientes y herramientas para módulos sin API pública (ATO, ABP, Attack Analytics, reputación) se crean cuando exista contrato. Hasta entonces el módulo responde `NOT_SUPPORTED` desde `core/capabilities.py`. Ver `docs/api_gaps.md`.
