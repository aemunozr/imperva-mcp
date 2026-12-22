"""Imprime las capacidades conocidas por módulo (sin red). Fuente: docs/api_capabilities.md."""

import json

from imperva_mcp.config import Settings
from imperva_mcp.core.capabilities import capabilities_report

print(json.dumps(capabilities_report(Settings()), indent=2, ensure_ascii=False))
