# Instalación

## Windows (cmd)

```
uv venv --python 3.12 .venv
uv pip install --system-certs --python .venv\Scripts\python.exe -e .[dev]
copy .env.example .env
```

`--system-certs` hace que `uv` use el almacén de certificados de Windows (necesario con inspección TLS corporativa). La verificación TLS sigue activa.

## Linux

```
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -e '.[dev]'
cp .env.example .env
```

## Verificación

```
.venv\Scripts\python -m pytest
.venv\Scripts\python -m ruff check src tests scripts
.venv\Scripts\python scripts\smoke_test.py
set PYTHONPATH=src && .venv\Scripts\python scripts\test_connection.py
.venv\Scripts\python scripts\validate_credentials.py
```

`smoke_test.py` arranca el servidor por STDIO y lista las herramientas, sin red ni credenciales.

## Kiro

Kiro Desktop: copia `examples\kiro-mcp.json` a `.kiro\settings\mcp.json` del proyecto (o a la configuración de usuario) y reemplaza `RUTA_DEL_PROYECTO`. El servidor lee la configuración del `.env` de la raíz del proyecto. No pongas credenciales en el bloque `env` de `mcp.json`: las variables de entorno tienen prioridad sobre el `.env`, y una referencia `${VAR}` sin definir lo anularía.

Kiro CLI: usa el mismo bloque `mcpServers`. No se verificó contra una versión concreta del CLI. Confirma la ubicación del archivo con la documentación de tu versión.

Linux: `examples\kiro-mcp.linux.json`.

No se modifica ninguna configuración global de Kiro ni se activan aprobaciones automáticas (`autoApprove`).

## Docker (opcional)

```
docker build -t imperva-security-mcp .
docker compose run --rm -i imperva-mcp
```

No se publican puertos.
