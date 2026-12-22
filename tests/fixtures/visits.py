"""Fixtures sintéticos. IP de documentación, sin datos reales."""

import time

IP = "203.0.113.25"


def now_ms(minutes_ago: int = 30) -> int:
    return int((time.time() - minutes_ago * 60) * 1000)


def visit(vid: str = "1001", site: int = 7, minutes_ago: int = 30, **over) -> dict:
    v = {
        "id": vid,
        "siteId": site,
        "startTime": now_ms(minutes_ago),
        "clientIPs": [IP],
        "countryCode": ["XX"],
        "clientType": "Unclassified",
        "clientApplication": "Bot",
        "userAgent": "Mozilla/5.0 (prueba)",
        "actions": [
            {
                "url": "www.ejemplo.test/login?password=SECRETO&user=a@b.com",
                "queryString": "?password=SECRETO",
                "postData": "pwd=SECRETO",
                "requestResult": "api.request_result.req_blocked",
                "httpStatus": 403,
                "incidentId": "inc-1",
                "threats": [
                    {
                        "securityRule": "api.threats.sql_injection",
                        "attackCodes": [9070.0],
                        "securityRuleAction": "api.rule_action_type.rule_action_block",
                    }
                ],
            },
            {
                "url": "www.ejemplo.test/cuentas/12345678/detalle",
                "requestResult": "api.request_result.req_passed",
                "httpStatus": 200,
                "incidentId": "inc-1",
                "threats": [
                    {
                        "securityRule": "api.threats.cross_site_scripting",
                        "securityRuleAction": "api.rule_action_type.rule_action_alert",
                    }
                ],
            },
        ],
    }
    v.update(over)
    return v


def ok(visits: list[dict]) -> dict:
    return {"res": 0, "res_message": "OK", "visits": visits}
