import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from conftest import _nosleep, make_settings
from fixtures.logs import (
    IP,
    LOGS_URL,
    OTRA,
    RUT_FALSO,
    abp_file,
    abp_record,
    cef_file,
    cef_line,
    timeline_files,
)
from fixtures.visits import ok, visit
from imperva_mcp.clients.logs_client import LogsClient
from imperva_mcp.context import AppContext
from imperva_mcp.core.log_parser import EncryptedLogError, parse_file
from imperva_mcp.core.log_search import search_logs
from imperva_mcp.exceptions import AccessDeniedError, NotConfiguredError, OperationNotAllowedError
from imperva_mcp.tools.ip_investigation import investigate, investigate_alert_ips

PROHIBIDOS = ("SECRETO", RUT_FALSO, "TOKEN", "HUELLA", "JA4", "10.0.0.1", "VID-", "-33.4", "sesion")


def logs_settings(**over):
    base = dict(logs_enabled=True, logs_url=LOGS_URL, logs_api_id="99", logs_api_key="k",
                logs_max_files=50, logs_max_mb=50)
    return make_settings(**{**base, **over})


def pos(minutes_ago: float, n: int, span: float) -> int:
    """Posición en el índice de timeline_files(n, span) que corresponde a esa antigüedad."""
    return round((n - 1) - minutes_ago * (n - 1) / span)


def server(files: dict[str, bytes], calls: list | None = None, status: int = 200):
    def handler(req: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append(req.url.path)
        if status != 200:
            return httpx.Response(status)
        name = req.url.path.rsplit("/", 1)[-1]
        if name == "logs.index":
            return httpx.Response(200, text="\n".join(sorted(files)))
        return httpx.Response(200, content=files[name]) if name in files else httpx.Response(404)

    return handler


def logs_client(handler, **over) -> LogsClient:
    return LogsClient(logs_settings(**over), transport=httpx.MockTransport(handler), sleep=_nosleep)


def ctx_with_logs(log_handler, waf_handler=None, **over) -> AppContext:
    from imperva_mcp.clients.waf_client import WafClient

    s = logs_settings(**over)
    waf = WafClient(s, transport=httpx.MockTransport(waf_handler or (lambda r: httpx.Response(
        200, json=ok([])))), sleep=_nosleep)
    return AppContext(s, waf, LogsClient(s, transport=httpx.MockTransport(log_handler), sleep=_nosleep))


def _window(minutes: int = 60):
    end = datetime.now(UTC)
    return end - timedelta(minutes=minutes), end


# ---------- parser ----------
def test_cef_solo_campos_permitidos():
    raw = cef_file([cef_line(), cef_line(OTRA), cef_line(name="SQL Injection", act="REQ_BLOCKED")])
    events, first = parse_file(raw, "1_1.log", {IP})
    assert len(events) == 2 and first is not None
    e = events[0]
    assert e.product == "waf_logs" and e.normalized_action == "allowed" and e.attack_type is None
    assert e.application == "www.ejemplo.test" and e.url_path == "/login/paso" and e.http_status == 200
    assert e.site_id == "7" and e.client_type == "Browser" and e.bot_classification == "Chrome"
    assert events[1].attack_type == "SQL Injection" and events[1].normalized_action == "blocked"
    dump = json.dumps([x.model_dump(mode="json") for x in events])
    for p in PROHIBIDOS:
        assert p not in dump, p


def test_abp_solo_campos_permitidos_y_acciones():
    recs = [abp_record(), abp_record(action="block"), abp_record(action="captcha"),
            abp_record(action="captcha_cleared"), abp_record(OTRA)]
    events, _ = parse_file(abp_file(recs), "1_2.log", {IP})
    assert [e.normalized_action for e in events] == ["unknown", "blocked", "challenged", "allowed"]
    e = events[0]
    assert e.product == "abp" and e.bot_classification == "no_selector"
    assert "automation_chrome_driver" in e.bot_signals and e.url_path == "/login/paso"
    dump = json.dumps([x.model_dump(mode="json") for x in events])
    for p in PROHIBIDOS:
        assert p not in dump, p


def test_ipv6_normalizada_y_cifrado():
    raw = abp_file([abp_record("2001:DB8:0:0::1")])
    assert len(parse_file(raw, "1_3.log", {"2001:db8::1"})[0]) == 1
    with pytest.raises(EncryptedLogError):
        parse_file(cef_file([cef_line()], encrypted=True), "1_4.log", {IP})


# ---------- cliente ----------
def test_cliente_valida_url_y_credenciales():
    for url in ("http://logs1.incapsula.com/1_2/", "https://evil.example.com/1_2/",
                "https://logs1.incapsula.com.evil.com/1_2/", "https://logs1.incapsula.com/../x/"):
        with pytest.raises(OperationNotAllowedError):
            LogsClient(logs_settings(logs_url=url))
    with pytest.raises(NotConfiguredError):
        LogsClient(make_settings(logs_url=LOGS_URL))


async def test_cliente_solo_nombres_de_log_y_errores():
    client = logs_client(server({}))
    for bad in ("../etc/passwd", "logs.index.bak", "1_2.log?x=1", "a_b.log"):
        with pytest.raises(OperationNotAllowedError):
            await client.get_file(bad)
    with pytest.raises(AccessDeniedError):
        await logs_client(server({}, status=401)).get_index()


# ---------- búsqueda ----------
async def test_busqueda_ubica_ventana_y_filtra():
    target = {pos(30, 200, 360): abp_file([abp_record(IP, 30)]),                   # dentro
              pos(300, 200, 360): abp_file([abp_record(IP, 300)]),                 # fuera (antes)
              pos(20, 200, 360): cef_file([cef_line(IP, 20), cef_line(OTRA, 20)])}  # dentro, CEF
    files = timeline_files(200, 360, target)
    calls: list = []
    start, end = _window(60)
    res = await search_logs(logs_client(server(files, calls)), {IP}, start, end, 50, 50)
    assert res.status == "SUCCESS" and not res.sampled
    products = sorted(e.product for e in res.events[IP])
    assert products == ["abp", "waf_logs"]                              # la de hace 300 min no entra
    downloaded = [c for c in calls if c.endswith(".log")]
    assert len(downloaded) < 100                                         # no descargó todo el índice
    assert res.files_in_range > 0 and res.meta()["files_read"] == len(set(downloaded))


async def test_busqueda_muestreada_es_parcial():
    files = timeline_files(300, 60)
    res = await search_logs(logs_client(server(files)), {IP}, *_window(90), 10, 50)
    assert res.sampled and res.status == "PARTIAL"
    assert any("muestra" in x for x in res.limitations)


async def test_busqueda_fuera_de_retencion_y_acceso_denegado():
    files = timeline_files(50, 60)
    end = datetime.now(UTC) - timedelta(hours=10)
    res = await search_logs(logs_client(server(files)), {IP}, end - timedelta(hours=1), end, 50, 50)
    assert res.status == "NOT_SUPPORTED" and any("retención" in x for x in res.limitations)
    res = await search_logs(logs_client(server(files, status=403)), {IP}, *_window(), 50, 50)
    assert res.status == "ACCESS_DENIED" and res.errors


async def test_busqueda_con_tope_de_mb():
    files = timeline_files(100, 30)
    res = await search_logs(logs_client(server(files)), {IP}, *_window(60), 100, 0.000001)
    assert res.sampled and res.status == "PARTIAL"


# ---------- integración en herramientas ----------
async def test_investigate_ip_con_logs():
    files = timeline_files(100, 120, {pos(20, 100, 120): abp_file([abp_record(IP, 20)]),
                                      pos(10, 100, 120): cef_file([cef_line(IP, 10), cef_line(IP, 9)])})
    ctx = ctx_with_logs(server(files), logs_max_files=200)
    r = await investigate(ctx, IP, 2, modules=["waf", "abp", "waf_logs"], detail_level="detailed")
    assert r["coverage"]["abp"] == "SUCCESS" and r["coverage"]["waf_logs"] == "SUCCESS"
    assert r["abp"]["event_count"] == 1 and r["waf_logs"]["event_count"] == 2
    assert r["waf_logs"]["by_action"] == {"allowed": 2}
    assert any(s["value"] == "automation_chrome_driver" for s in r["abp"]["top_bot_signals"])
    assert any(f["id"] == "F-ABP-AUTOMATION" for f in r["findings"])
    assert r["risk"]["level"] != "UNKNOWN"
    texto = json.dumps(r)
    for p in PROHIBIDOS:
        assert p not in texto, p


async def test_investigate_sin_logs_configurados():
    ctx = AppContext(make_settings(), None)
    r = await investigate(ctx, IP, 2, modules=["abp", "waf_logs"])
    assert r["coverage"] == {"abp": "NOT_SUPPORTED", "waf_logs": "NOT_CONFIGURED"}


async def test_alert_lee_logs_una_vez_para_varias_ip():
    files = timeline_files(100, 120, {pos(30, 100, 120): cef_file([cef_line(IP, 30), cef_line(OTRA, 31)])})
    calls: list = []
    waf = lambda r: httpx.Response(200, json=ok([visit(minutes_ago=500)]))  # noqa: E731
    ctx = ctx_with_logs(server(files, calls), waf, logs_max_files=200)
    alert = (datetime.now(UTC) - timedelta(minutes=25)).isoformat()
    r = await investigate_alert_ips(ctx, [IP, OTRA], alert, 10, 30)
    assert calls.count("/1_2/logs.index") == 1
    by_ip = {x["ip"]: x for x in r["results"]}
    assert by_ip[IP]["verdict"] == "ACTIVIDAD_EN_VENTANA"            # visible solo en logs
    assert by_ip[IP]["logs_in_alert_window"]["event_count"] == 1
    assert by_ip[OTRA]["logs_query_window"]["event_count"] >= 1
    assert r["logs_search"]["files_read"] > 0
    r2 = await investigate_alert_ips(ctx, [IP], alert, 10, 30, use_logs=False)
    assert r2["results"][0]["verdict"] == "SIN_EVENTOS_DE_SEGURIDAD" and r2["logs_search"] is None
