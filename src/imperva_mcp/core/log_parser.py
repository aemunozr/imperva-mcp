"""Lectura de archivos de log de Imperva: WAF en CEF y ABP en JSON.

Se extrae solo una lista cerrada de campos. Todo lo demás se descarta sin leerlo: cuerpos POST
(`postbody`), query (`qstr`, `url.query`), referer, cabeceras, cookies, tokens, huellas (JA4,
TLS), geolocalización precisa y `xff`. Formato observado en la cuenta real: docs/api_gaps.md.
"""

import ipaddress
import json
import re
import zlib
from datetime import UTC, datetime
from typing import Any

from imperva_mcp.exceptions import ApiError
from imperva_mcp.models.events import NormalizedAction, NormalizedEvent
from imperva_mcp.security.sanitization import clean_text, sanitize_url

_KV = re.compile(r"(\w+)=((?:\\=|[^=])*?)(?=\s+\w+=|$)")
_MAX_SIGNALS = 20


class LogFormatError(ApiError):
    pass


class EncryptedLogError(ApiError):
    """El archivo viene cifrado y el MCP no gestiona claves privadas."""


def _ts(value: Any) -> datetime | None:
    if isinstance(value, int | float) or (isinstance(value, str) and value.isdigit()):
        return datetime.fromtimestamp(int(value) / 1000, tz=UTC)
    return None


def _norm_ip(value: str | None) -> str | None:
    try:
        return str(ipaddress.ip_address(value)) if value else None
    except ValueError:
        return None


def _int(value: Any) -> int | None:
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return value if isinstance(value, int) else None


def _cef_action(act: str | None) -> NormalizedAction:
    a = (act or "").upper()
    if a.startswith(("REQ_PASSED", "REQ_CACHED")):
        return "allowed"
    if "BLOCK" in a:
        return "blocked"
    if "CHALLENGE" in a or "CAPTCHA" in a:
        return "challenged"
    return "unknown"


def _abp_action(action: str | None) -> NormalizedAction:
    a = (action or "").lower()
    if a == "block":
        return "blocked"
    if a in ("captcha", "identify"):
        return "challenged"
    if a == "captcha_cleared":
        return "allowed"
    return "unknown"


def _get(d: Any, path: str) -> Any:
    for part in path.split("."):
        if not isinstance(d, dict):
            return None
        d = d.get(part)
    return d


def decode_file(raw: bytes) -> tuple[str, bytes]:
    """Devuelve ("abp", json) o ("cef", texto descomprimido)."""
    if raw.lstrip().startswith(b"["):
        return "abp", raw
    parts = raw.split(b"|==|\n", 1)
    if len(parts) != 2:
        raise LogFormatError("Formato de log no reconocido")
    key = re.search(r"^key:(.*)$", parts[0].decode("utf-8", "replace"), re.M)
    if key and key.group(1).strip() != "-1":
        raise EncryptedLogError("Archivo de log cifrado")
    try:
        return "cef", zlib.decompressobj().decompress(parts[1])
    except zlib.error as exc:
        raise LogFormatError("No se pudo descomprimir el log") from exc


def _cef_event(name: str, idx: int, head: list[str], kv: dict[str, str], ip: str) -> NormalizedEvent:
    host, path = sanitize_url(kv.get("request"))
    event_name = head[5] if len(head) > 5 else None
    return NormalizedEvent(
        event_id=f"log:{name}:{idx}:0",
        product="waf_logs",
        timestamp=_ts(kv.get("start")),
        source_ip=ip,
        country=clean_text(kv.get("ccode"), 8),
        site_id=clean_text(kv.get("siteid"), 20),
        application=host or clean_text(kv.get("sourceServiceName"), 200),
        url_path=path,
        http_method=clean_text(kv.get("requestMethod"), 10),
        http_status=_int(kv.get("cn1")),
        user_agent=clean_text(kv.get("requestClientApplication")),
        attack_type=None if event_name in (None, "Normal") else clean_text(event_name, 120),
        client_type=clean_text(kv.get("dproc"), 80),
        bot_classification=clean_text(kv.get("cs6"), 80),
        original_action=clean_text(kv.get("act"), 80),
        normalized_action=_cef_action(kv.get("act")),
        evidence_reference=f"logs:{name}",
    )


def _abp_event(name: str, idx: int, r: dict[str, Any], ip: str) -> NormalizedEvent:
    abp = _get(r, "imperva.abp") or {}
    action = abp.get("monitor_action") or _get(r, "event.action") or None
    signals = [str(s) for s in (abp.get("bot_violations") or []) + (abp.get("bot_behaviors") or [])]
    return NormalizedEvent(
        event_id=f"log:{name}:{idx}:0",
        product="abp",
        timestamp=_ts(r.get("@timestamp")),
        source_ip=ip,
        country=clean_text(_get(r, "client.geo.country_iso_code"), 8),
        site_id=clean_text(_get(r, "imperva.ids.site_id"), 20),
        application=clean_text(_get(r, "imperva.ids.site_name"), 200),
        url_path=sanitize_url(_get(r, "url.path"))[1],
        http_method=clean_text(_get(r, "http.request.method"), 10),
        user_agent=clean_text(_get(r, "user_agent.original")),
        bot_classification=clean_text(abp.get("category"), 80),
        bot_signals=[t for s in signals[:_MAX_SIGNALS] if (t := clean_text(s, 80))] or None,
        original_action=clean_text(action, 80),
        normalized_action=_abp_action(action),
        evidence_reference=f"logs:{name}",
    )


def parse_file(raw: bytes, name: str, ips: set[str]) -> tuple[list[NormalizedEvent], datetime | None]:
    """Eventos de las IPs pedidas y la marca de tiempo mínima del archivo (para ubicarlo)."""
    kind, body = decode_file(raw)
    events: list[NormalizedEvent] = []
    first: datetime | None = None
    if kind == "abp":
        try:
            records = json.loads(body)
        except ValueError as exc:
            raise LogFormatError("JSON de ABP inválido") from exc
        for idx, r in enumerate(records if isinstance(records, list) else [records]):
            if not isinstance(r, dict):
                continue
            ts = _ts(r.get("@timestamp"))
            first = ts if first is None or (ts and ts < first) else first
            ip = _get(r, "client.ip")
            ip = ip if ip in ips else _norm_ip(ip) if ip and ":" in ip else None
            if ip in ips:
                events.append(_abp_event(name, idx, r, ip))
        return events, first
    for idx, line in enumerate(body.decode("utf-8", "replace").splitlines()):
        head = line.split("|", 7)
        if len(head) < 8:
            continue
        kv = dict(_KV.findall(head[7]))
        ts = _ts(kv.get("start"))
        first = ts if first is None or (ts and ts < first) else first
        ip = kv.get("src")
        ip = ip if ip in ips else _norm_ip(ip) if ip and ":" in ip else None
        if ip in ips:
            events.append(_cef_event(name, idx, head, kv, ip))
    return events, first
