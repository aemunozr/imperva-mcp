"""Comprueba que las credenciales estén definidas, sin imprimir sus valores.

Con IMPERVA_LIVE_TESTS=1 hace además UNA consulta de lectura real (visitas de una IP de
documentación en 1 sitio) para distinguir 401/403 de credenciales válidas. Requiere autorización
explícita del responsable. Uso: .venv\\Scripts\\python scripts\\validate_credentials.py [site_id]
"""

import asyncio
import os
import sys
import time

from imperva_mcp.clients.waf_client import WafClient
from imperva_mcp.config import Settings
from imperva_mcp.exceptions import ImpervaMCPError
from imperva_mcp.security.credentials import credentials_status


async def main() -> int:
    settings = Settings()
    status = credentials_status(settings)
    print("Credenciales:", {k: ("definida" if v else "FALTA") for k, v in status.items()})
    if not (status["api_id_set"] and status["api_key_set"]):
        return 1
    if os.environ.get("IMPERVA_LIVE_TESTS") != "1":
        print("Prueba real desactivada (defina IMPERVA_LIVE_TESTS=1 con autorización).")
        return 0
    site = sys.argv[1] if len(sys.argv) > 1 else (settings.default_site_ids or [""])[0]
    if not site.isdigit():
        print("Indique un site_id numérico.")
        return 1
    client = WafClient(settings)
    try:
        now = int(time.time() * 1000)
        await client.get_visits(site, "203.0.113.1", now - 3_600_000, now, 1)
        print("Consulta de lectura: SUCCESS (credenciales y permiso de lectura válidos).")
        return 0
    except ImpervaMCPError as exc:
        print(f"Consulta de lectura: {exc.status}: {exc}")
        return 2
    finally:
        await client.aclose()


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
