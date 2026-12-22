# Imagen para STDIO. No expone puertos: Streamable HTTP no está habilitado (ver docs/security.md).
FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir . && useradd --system --no-create-home mcp
USER mcp
# Las credenciales se pasan como variables de entorno en tiempo de ejecución, nunca en la imagen.
ENTRYPOINT ["python", "-m", "imperva_mcp.server"]
