# Requisitos

Cada usuario instala y configura estos componentes en su equipo. No se incluyen en el repositorio.

## MCP

Este proyecto **es** un MCP (`imperva-security`). No requiere otros MCP para funcionar. Para análisis complementario del CSIRT (opcionales, no incluidos aquí):

| MCP | Para qué se usa | Cómo instalarlo | Variables necesarias | Obligatorio / recomendado |
|---|---|---|---|---|
| imperva-security (este proyecto) | Investigar IP en Imperva | Ver `README.md` | `IMPERVA_API_ID`, `IMPERVA_API_KEY`, `IMPERVA_SITE_IDS` | Obligatorio |
| Servidor de inteligencia de amenazas del CSIRT | Contexto de reputación de IP, que Imperva no ofrece | Según estándar interno | Propias del servidor | Recomendado |

## Herramientas

| Herramienta | Versión mínima | Notas |
|---|---|---|
| Python | 3.12 | Lo instala `uv` si falta |
| uv | 0.4 | Gestiona `.venv` y dependencias. Probado con 0.13.7 |
| Kiro | Con soporte MCP (`mcp.json`) | Formato `mcpServers` con `command`, `args`, `env` |
| Docker | Opcional | Solo para el `Dockerfile` |

Si la red usa inspección TLS corporativa, instala la CA en el almacén del sistema y usa `uv ... --system-certs`. No desactives la verificación TLS.

## Credenciales

Los nombres están en `.env.example`. Los valores se piden al administrador de Imperva: clave API con **rol de solo lectura**. No se suben a git ni se escriben en el chat.
