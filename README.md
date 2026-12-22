# imperva-security-mcp

Servidor MCP de **solo lectura** para que analistas de un CSIRT bancario investiguen el comportamiento de direcciones IP con las API de Imperva. Pensado para integrarse después con un SOC agéntico.

## Estado

- Implementado: Cloud WAF (API de Tráfico: visitas y estadísticas). 18 herramientas MCP por STDIO.
- Sin API pública documentada: ATO, ABP, Attack Analytics, reputación. Responden `NOT_SUPPORTED`. Ver [docs/api_gaps.md](docs/api_gaps.md).
- **Ninguna API está validada contra una cuenta real.** Ver [docs/api_capabilities.md](docs/api_capabilities.md).

## Puesta en marcha (Windows, cmd)

```
uv venv --python 3.12 .venv
uv pip install --system-certs --python .venv\Scripts\python.exe -e .[dev]
copy .env.example .env
```

1. Completa `.env` (clave API de solo lectura, `IMPERVA_WAF_ENABLED=true`, `IMPERVA_SITE_IDS`).
2. Copia `examples\kiro-mcp.json` a `.kiro\settings\mcp.json` (o fusiona la entrada `imperva-security` en tu configuración) y reemplaza `RUTA_DEL_PROYECTO`. Define `IMPERVA_API_ID`, `IMPERVA_API_KEY` e `IMPERVA_SITE_IDS` como variables de entorno del sistema.
3. Verifica: `.venv\Scripts\python scripts\smoke_test.py` y `.venv\Scripts\python -m pytest`.

Más detalle en [docs/installation.md](docs/installation.md) y [docs/configuration.md](docs/configuration.md).

## Uso rápido

Pregunta a Kiro, por ejemplo: "Investiga la IP 203.0.113.25 de las últimas 24 horas". Catálogo en [docs/tools_catalog.md](docs/tools_catalog.md).

## Estructura

- `src/imperva_mcp/`: servidor, clientes, herramientas, análisis y seguridad.
- `tests/`: unitarias, integración y contrato (fixtures sintéticos).
- `scripts/`: diagnóstico y validación.
- `docs/`: arquitectura, API, seguridad. `examples/`: configuración y consultas.
- `.kiro/`: steering y specs.

## Notas

No subas `.env`, `secrets/` ni `.kiro/settings/mcp.json`.
