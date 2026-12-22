"""Pruebas de contrato contra el esquema DOCUMENTADO (docs/api_inventory.md).

No validan la API real. Solo comprueban que el código usa los campos y parámetros documentados.
"""

import httpx

from fixtures.visits import IP, ok, visit
from imperva_mcp.clients.base_client import ALLOWED_HOSTS, ALLOWED_OPERATIONS

PARAMS_VISITS_DOCUMENTADOS = {"site_id", "time_range", "start", "end", "page_size", "page_num",
                              "security", "country", "ip", "visit_id", "list_live_visits",
                              "use_previous_region"}
CAMPOS_VISITA_DOCUMENTADOS = {"id", "siteId", "startTime", "endTime", "clientIPs", "country",
                              "countryCode", "clientType", "clientApplication", "userAgent",
                              "actions", "securitySummary", "hits"}


def test_allowlist_cerrada():
    assert ALLOWED_OPERATIONS == {("POST", "/api/visits/v1"), ("POST", "/api/stats/v1")}
    assert ALLOWED_HOSTS == {"my.imperva.com", "api.imperva.com"}


async def test_parametros_enviados_son_documentados(make_ctx):
    enviados = []

    def handler(req):
        enviados.append(set(req.url.params.keys()))
        return httpx.Response(200, json=ok([]))

    await make_ctx(handler).waf().get_visits("7", IP, 1, 2, 10)
    assert enviados[0] <= PARAMS_VISITS_DOCUMENTADOS
    assert {"site_id", "ip", "page_size", "page_num"} <= enviados[0]


def test_fixture_sigue_el_esquema_documentado():
    assert set(visit()) <= CAMPOS_VISITA_DOCUMENTADOS


async def test_cambio_de_esquema_no_rompe(make_ctx):
    """Campos nuevos o `visits` ausente se toleran sin excepción."""
    for payload in ({"res": 0}, {"res": 0, "visits": None}, ok([visit(nuevo=[1, 2], actions=[{}])])):
        visits, _ = await make_ctx(lambda r, p=payload: httpx.Response(200, json=p)).waf().get_visits(
            "7", IP, 1, 2, 10)
        assert isinstance(visits, list)
