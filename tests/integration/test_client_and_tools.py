import json

import httpx
import pytest

from conftest import SECRET_ID, SECRET_KEY, make_settings
from fixtures.visits import IP, ok, visit
from imperva_mcp.clients.base_client import BaseClient
from imperva_mcp.config import Settings
from imperva_mcp.context import AppContext
from imperva_mcp.exceptions import (
    AccessDeniedError,
    ApiError,
    ApiTimeoutError,
    InputValidationError,
    NotConfiguredError,
    OperationNotAllowedError,
    RateLimitedError,
)
from imperva_mcp.server import build_server
from imperva_mcp.tools.ip_investigation import investigate


def json_handler(payload, status=200):
    return lambda req: httpx.Response(status, json=payload)


# ---------- cliente base ----------
@pytest.mark.parametrize(
    ("status", "exc"),
    [(401, AccessDeniedError), (403, AccessDeniedError), (404, ApiError),
     (429, RateLimitedError), (500, ApiError)],
)
async def test_errores_http(make_ctx, status, exc):
    ctx = make_ctx(json_handler({}, status))
    with pytest.raises(exc):
        await ctx.waf().get_visits("7", IP, 0, 1, 10)


async def test_timeout_con_reintentos(make_ctx):
    llamadas = []

    def handler(req):
        llamadas.append(1)
        raise httpx.ReadTimeout("t", request=req)

    ctx = make_ctx(handler)
    with pytest.raises(ApiTimeoutError):
        await ctx.waf().get_visits("7", IP, 0, 1, 10)
    assert len(llamadas) == 3  # 1 intento + 2 reintentos


async def test_reintenta_429_y_se_recupera(make_ctx):
    estado = {"n": 0}

    def handler(req):
        estado["n"] += 1
        if estado["n"] == 1:
            return httpx.Response(429, headers={"Retry-After": "1"})
        return httpx.Response(200, json=ok([visit()]))

    visits, trunc = await make_ctx(handler).waf().get_visits("7", IP, 0, 1, 10)
    assert len(visits) == 1 and not trunc and estado["n"] == 2


async def test_res_distinto_de_cero_y_no_json(make_ctx):
    with pytest.raises(ApiError, match="res=2"):
        await make_ctx(json_handler({"res": 2, "res_message": "Invalid input"})).waf().get_visits(
            "7", IP, 0, 1, 10)
    with pytest.raises(ApiError):
        await make_ctx(lambda r: httpx.Response(200, text="<html>")).waf().get_visits("7", IP, 0, 1, 1)


async def test_solo_lectura_allowlist(make_ctx):
    llamadas = []
    ctx = make_ctx(lambda r: llamadas.append(r) or httpx.Response(200, json={}))
    client = ctx.waf()
    for method, path in [("POST", "/api/prov/v1/ddos-protection/edge-ip/remove"),
                         ("POST", "/api/logscollector/change/status"),
                         ("DELETE", "/api/visits/v1"), ("GET", "/api/visits/v1"),
                         ("POST", "/api/visits/v1/../v1/sites")]:
        with pytest.raises(OperationNotAllowedError):
            await client.request(method, path, {})
    assert llamadas == []  # nada salió a la red


def test_host_y_credenciales():
    with pytest.raises(OperationNotAllowedError):
        BaseClient(make_settings(base_url="https://evil.example.com"))
    with pytest.raises(OperationNotAllowedError):
        BaseClient(make_settings(base_url="http://my.imperva.com"))
    with pytest.raises(NotConfiguredError):
        BaseClient(Settings(api_id=None, api_key=None, _env_file=None))


async def test_cabeceras_y_paginacion(make_ctx):
    vistos = []

    def handler(req):
        vistos.append(req)
        page = int(req.url.params["page_num"])
        return httpx.Response(200, json=ok([visit(vid=f"{page}-{i}") for i in range(100 if page < 2 else 5)]))

    visits, trunc = await make_ctx(handler).waf().get_visits("7", IP, 1, 2, 1000)
    assert len(visits) == 205 and not trunc
    r = vistos[0]
    assert r.method == "POST" and r.url.path == "/api/visits/v1"
    assert r.headers["x-API-Id"] == SECRET_ID and r.url.params["ip"] == IP
    assert r.url.params["page_size"] == "100" and r.url.params["site_id"] == "7"


# ---------- investigate_ip ----------
async def test_investigate_ok_parcial_y_sin_filtrar_secretos(make_ctx):
    ctx = make_ctx(json_handler(ok([visit(), visit(vid="1001")])))  # duplicada
    r = await investigate(ctx, IP, 24)
    texto = json.dumps(r)
    for prohibido in (SECRET_ID, SECRET_KEY, "SECRETO", "a@b.com", "12345678"):
        assert prohibido not in texto
    assert r["status"] == "partial"  # ATO, ABP y analytics no soportados
    assert r["coverage"] == {"ato": "NOT_SUPPORTED", "abp": "NOT_SUPPORTED",
                             "waf": "SUCCESS", "analytics": "NOT_SUPPORTED"}
    assert r["summary"]["event_count"] == 2  # deduplicado
    assert r["risk"]["level"] != "UNKNOWN" and r["risk"]["confidence"] < 0.6
    assert "parcial" in r["execution_metadata"]["api_validation"]
    assert r["waf"].get("events") is None and "sample_events" not in r["waf"]


async def test_investigate_solo_waf_exitoso(make_ctx):
    r = await investigate(make_ctx(json_handler(ok([visit()]))), IP, 24, modules=["waf"])
    assert r["status"] == "success"


async def test_error_no_es_ausencia_de_actividad(make_ctx):
    r = await investigate(make_ctx(json_handler({}, 500)), IP, 24, modules=["waf"])
    assert r["status"] == "failed" and r["risk"]["level"] == "UNKNOWN"
    assert r["coverage"]["waf"] == "ERROR" and r["errors"]


async def test_acceso_denegado_y_rate_limit_se_reportan(make_ctx):
    r = await investigate(make_ctx(json_handler({}, 403)), IP, 24, modules=["waf"])
    assert r["coverage"]["waf"] == "ACCESS_DENIED"
    r = await investigate(make_ctx(json_handler({}, 429)), IP, 24, modules=["waf"])
    assert r["coverage"]["waf"] == "RATE_LIMITED"


async def test_sin_datos(make_ctx):
    r = await investigate(make_ctx(json_handler(ok([]))), IP, 24, modules=["waf"])
    assert r["coverage"]["waf"] == "NO_DATA" and r["risk"]["level"] == "UNKNOWN"
    assert any("no equivale" in x for x in r["limitations"])


async def test_resultado_parcial_entre_sitios(make_ctx):
    def handler(req):
        if req.url.params["site_id"] == "8":
            return httpx.Response(403)
        return httpx.Response(200, json=ok([visit()]))

    r = await investigate(make_ctx(handler), IP, 24, site_ids=["7", "8"], modules=["waf"])
    assert r["coverage"]["waf"] == "PARTIAL" and r["status"] == "partial" and r["errors"]


async def test_filtra_visitas_de_otra_ip_y_fuera_de_ventana(make_ctx):
    otra = visit(vid="2", clientIPs=["198.51.100.9"])
    vieja = visit(vid="3", minutes_ago=60 * 48)
    r = await investigate(make_ctx(json_handler(ok([visit(), otra, vieja]))), IP, 24, modules=["waf"])
    assert r["summary"]["event_count"] == 2


async def test_no_configurado(make_ctx):
    ctx = AppContext(make_settings(waf_enabled=False))
    assert (await investigate(ctx, IP, 24, modules=["waf"]))["coverage"]["waf"] == "NOT_CONFIGURED"
    ctx = make_ctx(json_handler(ok([])), site_ids="")
    assert (await investigate(ctx, IP, 24, modules=["waf"]))["coverage"]["waf"] == "NOT_CONFIGURED"


async def test_niveles_de_detalle_y_limites(make_ctx):
    ctx = make_ctx(json_handler(ok([visit()])))
    det = await investigate(ctx, IP, 24, modules=["waf"], detail_level="detailed")
    assert len(det["waf"]["sample_events"]) <= 20 and det["timeline"]
    sin_raw = await investigate(ctx, IP, 24, modules=["waf"], detail_level="forensic")
    assert sin_raw["waf"]["events"] == []
    raw = await investigate(ctx, IP, 24, modules=["waf"], detail_level="forensic",
                            include_raw_events=True, max_events=1)
    assert len(raw["waf"]["events"]) == 1 and raw["waf"]["events_truncated"]
    assert "SECRETO" not in json.dumps(raw)


@pytest.mark.parametrize(
    "kw",
    [{"ip": "no-es-ip"}, {"ip": IP, "lookback_hours": 99999}, {"ip": IP, "max_events": 0},
     {"ip": IP, "modules": ["x"]}, {"ip": IP, "site_ids": ["1; DROP"]},
     {"ip": IP, "detail_level": "full"}],
)
async def test_entradas_invalidas(make_ctx, kw):
    with pytest.raises(InputValidationError):
        await investigate(make_ctx(json_handler(ok([]))), **kw)


async def test_truncado_se_informa(make_ctx):
    def handler(req):
        return httpx.Response(200, json=ok([visit(vid=f"{req.url.params['page_num']}-{i}")
                                            for i in range(100)]))

    r = await investigate(make_ctx(handler), IP, 24, modules=["waf"], max_events=100)
    assert r["coverage"]["waf"] == "PARTIAL" and any("truncados" in x for x in r["limitations"])


# ---------- servidor MCP ----------
async def test_servidor_expone_herramientas_de_solo_lectura(make_ctx):
    mcp = build_server(make_ctx(json_handler(ok([visit()]))))
    tools = await mcp.list_tools()
    nombres = {t.name for t in tools}
    assert {"investigate_ip", "investigate_ips", "compare_ips", "get_ip_waf_events",
            "get_api_capabilities", "get_mcp_health"} <= nombres
    for t in tools:
        assert t.annotations.read_only_hint is True, t.name
        assert t.description, t.name


async def test_herramientas_via_mcp(make_ctx):
    from fastmcp import Client

    mcp = build_server(make_ctx(json_handler(ok([visit()]))))
    async with Client(mcp) as c:
        r = await c.call_tool("get_ip_blocked_requests", {"ip": IP, "lookback_hours": 24})
        assert r.data["events"][0]["normalized_action"] == "blocked"
        r = await c.call_tool("compare_ips", {"ips": [IP, "198.51.100.9"], "lookback_hours": 24})
        assert IP in r.data["per_ip"]
        r = await c.call_tool("get_mcp_health", {})
        assert r.data["credentials"] == {"api_id_set": True, "api_key_set": True,
                                         "account_id_set": False, "logs_api_id_set": False,
                                         "logs_api_key_set": False, "logs_url_set": False}
        assert SECRET_KEY not in json.dumps(r.data)
        with pytest.raises(Exception, match="IP"):
            await c.call_tool("investigate_ip", {"ip": "xx"})


# ---------- ventana absoluta e investigate_alert ----------
def _ago(minutes: int) -> str:
    from datetime import UTC, datetime, timedelta

    return (datetime.now(UTC) - timedelta(minutes=minutes)).isoformat()


async def test_investigate_con_start_end_recorta(make_ctx):
    visitas = [visit(vid="a", minutes_ago=30), visit(vid="b", minutes_ago=300)]
    r = await investigate(make_ctx(json_handler(ok(visitas))), IP, modules=["waf"],
                          start=_ago(60), end=_ago(10))
    assert r["summary"]["event_count"] == 2  # solo la visita "a" (2 acciones)


async def test_investigate_alert_veredictos(make_ctx):
    from imperva_mcp.tools.ip_investigation import investigate_alert_ips

    # Ventana de alerta: [hace 35, hace 25] min. Consulta con margen 30: [hace 65, ahora].
    casos = {
        "ACTIVIDAD_EN_VENTANA": json_handler(ok([visit(minutes_ago=30)])),
        "ACTIVIDAD_FUERA_DE_VENTANA": json_handler(ok([visit(minutes_ago=50)])),
        "SIN_EVENTOS_DE_SEGURIDAD": json_handler(ok([visit(minutes_ago=200)])),
        "SIN_COBERTURA": json_handler({}, 500),
    }
    for esperado, handler in casos.items():
        r = await investigate_alert_ips(make_ctx(handler), [IP], _ago(25), 10, 30)
        res = r["results"][0]
        assert res["verdict"] == esperado, esperado
        if esperado == "ACTIVIDAD_EN_VENTANA":
            assert res["in_alert_window"]["event_count"] == 2
            assert res["in_alert_window"]["mitigation_pct"] == 50.0
        if esperado == "ACTIVIDAD_FUERA_DE_VENTANA":
            assert res["in_alert_window"]["event_count"] == 0
            assert res["query_window"]["event_count"] == 2
    assert any("inicio de la visita" in x for x in r["limitations"])


async def test_investigate_alert_reciente_y_validaciones(make_ctx):
    from imperva_mcp.tools.ip_investigation import investigate_alert_ips

    ctx = make_ctx(json_handler(ok([visit(minutes_ago=3)])))
    # Alerta de hace 1 min: el margen posterior se recorta a ahora, no falla.
    r = await investigate_alert_ips(ctx, [IP], _ago(1), 10, 30)
    assert r["results"][0]["verdict"] == "ACTIVIDAD_EN_VENTANA"
    for kw in ({"alert_time": _ago(-60)}, {"alert_time": "no-fecha"}, {"window_minutes": 0},
               {"margin_minutes": -1}, {"ips": []}):
        args = {"ips": [IP], "alert_time": _ago(5), **kw}
        with pytest.raises(InputValidationError):
            await investigate_alert_ips(ctx, **args)


async def test_investigate_alert_via_mcp(make_ctx):
    from fastmcp import Client

    mcp = build_server(make_ctx(json_handler(ok([visit(minutes_ago=30)]))))
    async with Client(mcp) as c:
        r = await c.call_tool("investigate_alert", {"ips": [IP], "alert_time": _ago(25)})
        assert r.data["results"][0]["verdict"] == "ACTIVIDAD_EN_VENTANA"
        assert "SECRETO" not in json.dumps(r.data)
        r = await c.call_tool("get_ip_attacks", {"ip": IP, "start": _ago(60), "end": _ago(10)})
        assert r.data["total"] == 2
