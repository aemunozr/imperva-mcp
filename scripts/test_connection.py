"""Diagnóstico de conectividad TLS al host de Imperva, sin credenciales ni datos.

Hace un GET a la raíz del host configurado con TLS verificado. Cualquier respuesta HTTP indica
que hay conectividad. Un error de certificado indica inspección TLS corporativa: instale la CA
en el almacén del sistema, nunca desactive la verificación.
"""

import sys

import httpx

from imperva_mcp.clients.base_client import ALLOWED_HOSTS
from imperva_mcp.config import Settings


def main() -> int:
    url = Settings().base_url
    host = httpx.URL(url).host
    if host not in ALLOWED_HOSTS:
        print(f"Host no permitido: {host}")
        return 1
    try:
        r = httpx.get(url, timeout=15, follow_redirects=False)
    except httpx.HTTPError as exc:
        print(f"Sin conectividad con {host}: {type(exc).__name__}")
        return 2
    print(f"Conectividad OK con {host} (HTTP {r.status_code}), TLS verificado.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
