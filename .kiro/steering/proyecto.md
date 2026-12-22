# Contexto del proyecto

## Objetivo
Servidor MCP `imperva-security-mcp` de solo lectura para que analistas de un CSIRT bancario (y luego un SOC agéntico) investiguen el comportamiento de direcciones IP con las API oficiales de Imperva.

## Stack
Python 3.12, FastMCP, HTTPX, Pydantic, Pydantic Settings, AsyncIO, SQLite (caché opcional), Pytest, Ruff. Entorno virtual `.venv` creado con `uv`.

## Convenciones
Código en `src/imperva_mcp/`, pruebas en `tests/`, documentación en `docs/`. Identificadores en inglés, comentarios y documentación en español. Sin PowerShell: solo `cmd` y Python.

## Cómo probar
- `.venv\Scripts\python -m pytest`
- `.venv\Scripts\python -m ruff check src tests`

Las pruebas contra API reales están desactivadas por defecto (`IMPERVA_LIVE_TESTS=1` y autorización explícita).

## Reglas
- No subir secretos ni rutas absolutas de la máquina.
- Los MCP se declaran en REQUISITOS.md.
- Las especificaciones están en `.kiro/specs/imperva-security-mcp/`.
