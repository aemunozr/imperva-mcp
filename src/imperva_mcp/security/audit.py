"""Auditoría de uso de herramientas. Solo metadatos, nunca cuerpos ni credenciales."""

import json
import logging

_log = logging.getLogger("imperva_mcp.audit")


def audit(tool: str, **fields: str | int | float | bool | None) -> None:
    _log.info(json.dumps({"tool": tool, **fields}, ensure_ascii=False, default=str))
