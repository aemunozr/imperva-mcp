# Tecnología

- Python 3.12 en `.venv` (`uv venv --python 3.12`). Dependencias en `pyproject.toml`.
- FastMCP para el servidor, transporte STDIO. En STDIO, stdout es solo del protocolo y los logs van a stderr.
- HTTPX asíncrono, TLS siempre verificado. Pydantic para modelos y configuración.
- Sin LLM dentro del MCP. Análisis determinista.
- Streamable HTTP queda preparado pero no se expone hasta tener autenticación y autorización.
- Fecha y hora en UTC internamente, visualización opcional en `America/Santiago`.
- Comandos en `cmd`. PowerShell no está autorizado.
