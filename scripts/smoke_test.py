"""Valida el protocolo MCP sobre STDIO real: arranca el servidor, lista herramientas y llama una local.

Sin red ni credenciales. Uso: .venv\\Scripts\\python scripts\\smoke_test.py
"""

import asyncio
import sys
from pathlib import Path

from fastmcp import Client
from fastmcp.client.transports import StdioTransport

ROOT = Path(__file__).resolve().parent.parent


async def main() -> int:
    transport = StdioTransport(
        command=sys.executable,
        args=["-m", "imperva_mcp.server"],
        env={"PYTHONPATH": str(ROOT / "src")},
    )
    async with Client(transport) as client:
        tools = await client.list_tools()
        health = await client.call_tool("get_mcp_health", {})
    names = sorted(t.name for t in tools)
    assert "investigate_ip" in names, names
    assert health.data["read_only"] is True
    print(f"OK: {len(names)} herramientas por STDIO; stdout limpio (el protocolo se negoció).")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
