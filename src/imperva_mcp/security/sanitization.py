"""Sanitización de datos no confiables que vienen de Imperva."""

import re
from typing import Any

_CONTROL = re.compile(r"[\x00-\x1f\x7f]+")
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
# Frases típicas de inyección de instrucciones. Heurística, no garantía.
_INJECTION = re.compile(
    r"ignor(?:e|a)\s+(?:all|todas?|previous|las|previas)[^.]{0,40}|"
    r"system\s*prompt|you\s+are\s+now|nuevas?\s+instrucciones|"
    r"disregard\s+(?:the\s+)?(?:above|previous)[^.]{0,40}",
    re.IGNORECASE,
)
_ID_SEGMENT = re.compile(r"^(?:\d{6,}|[0-9a-fA-F]{24,}|[A-Za-z0-9_-]{32,})$")
_SENSITIVE_KEYS = re.compile(
    r"pass|pwd|secret|token|cookie|session|authorization|api[_-]?key|query_?string|post_?data",
    re.IGNORECASE,
)
SUSPICIOUS_MARK = "[contenido sospechoso omitido]"


def mask_email(text: str) -> str:
    return _EMAIL.sub("[email]", text)


def clean_text(value: Any, max_len: int = 300) -> str | None:
    """Convierte a texto seguro: sin control, sin emails, sin frases de inyección, acotado."""
    if value is None:
        return None
    text = _INJECTION.sub(SUSPICIOUS_MARK, mask_email(_CONTROL.sub(" ", str(value)))).strip()
    return text[:max_len] if text else None


def sanitize_url(raw: Any) -> tuple[str | None, str | None]:
    """Devuelve (host, ruta) sin esquema, query ni fragmento. Enmascara segmentos tipo ID."""
    if not raw:
        return None, None
    text = re.sub(r"^[a-z][a-z0-9+.-]*://", "", str(raw).strip(), flags=re.IGNORECASE)
    text = re.split(r"[?#;]", text, maxsplit=1)[0]
    host, _, path = text.partition("/")
    segments = [
        "[id]" if _ID_SEGMENT.match(s) else mask_email(s) for s in path.split("/") if s
    ]
    return clean_text(host, 200), clean_text("/" + "/".join(segments), 300)


def sanitize_tree(value: Any, max_items: int = 50, depth: int = 6) -> Any:
    """Limpia estructuras anidadas: texto seguro, claves sensibles eliminadas, listas acotadas."""
    if depth <= 0:
        return None
    if isinstance(value, dict):
        return {
            str(k): sanitize_tree(v, max_items, depth - 1)
            for k, v in value.items()
            if not _SENSITIVE_KEYS.search(str(k))
        }
    if isinstance(value, list):
        return [sanitize_tree(v, max_items, depth - 1) for v in value[:max_items]]
    if isinstance(value, str):
        return clean_text(value)
    return value


def redact(text: str, secrets: list[str]) -> str:
    """Elimina valores secretos de un texto (mensajes de error, logs)."""
    for secret in secrets:
        if secret:
            text = text.replace(secret, "***")
    return text
