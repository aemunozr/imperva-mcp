"""Archivos de log sintéticos con el formato observado en la cuenta real (sin datos reales)."""

import json
import time
import zlib

IP = "203.0.113.25"
OTRA = "198.51.100.9"
RUT_FALSO = "11111111-1"
LOGS_URL = "https://logs1.incapsula.com/1_2/"


def now_ms(minutes_ago: float = 0) -> int:
    return int((time.time() - minutes_ago * 60) * 1000)


def cef_line(ip: str = IP, minutes_ago: float = 5, name: str = "Normal", act: str = "REQ_PASSED") -> str:
    return (
        f"CEF:0|Incapsula|SIEMintegration|1|1|{name}|0| fileId=1 sourceServiceName=www.ejemplo.test "
        f"siteid=7 suid=1 requestClientApplication=Mozilla/5.0 (abcdefghij) AppleWebKit/537.36 "
        f"deviceFacility=x ccode=XX app=HTTPS act={act} dproc=Browser "
        f"request=www.ejemplo.test/login/paso requestMethod=POST qstr=rut\\={RUT_FALSO}&clave\\=SECRETO "
        f"cn1=200 postbody=rut\\={RUT_FALSO}&password\\=SECRETO ref=https://www.ejemplo.test/?t\\=TOKEN "
        f"xff=10.0.0.1 cs4=VID-SECRETO cs4Label=VID cs6=Chrome cs6Label=clapp cs7=-33.4 cs7Label=latitude "
        f"cs16=t13d1516h2_JA4SECRETO cs16Label=JA4 src={ip} "
        f"start={now_ms(minutes_ago)} end={now_ms(minutes_ago)}"
    )


def cef_file(lines: list[str], encrypted: bool = False) -> bytes:
    header = "accountId:1\nconfigId:2\nchecksum:x\nformat:CEF\nstartTime:0\nendTime:0\n"
    if encrypted:
        header += "key:AAAABBBB\npublicKeyId:1\n"
    return header.encode() + b"|==|\n" + zlib.compress("\n".join(lines).encode())


def abp_record(ip: str = IP, minutes_ago: float = 5, action: str = "", category: str = "no_selector",
               violations: tuple[str, ...] = ("automation_chrome_driver", "known_violator_zuid")) -> dict:
    return {
        "@timestamp": now_ms(minutes_ago),
        "event": {"action": action, "dataset": "ABP", "category": "web"},
        "client": {"ip": ip, "geo": {"country_iso_code": "XX"}},
        "imperva": {
            "ids": {"site_id": "7", "site_name": "www.ejemplo.test"},
            "abp": {
                "category": category,
                "monitor_action": action,
                "bot_violations": list(violations),
                "bot_behaviors": ["token_avoider_account"],
                "token_id": "TOKEN-SECRETO",
                "headers_x_forwarded_for": "10.0.0.1",
                "cookie_names": ["sesion"],
                "tls_fingerprint": "HUELLA-SECRETA",
                "request_path_decoded": "/login/paso",
            },
            "headers": "Authorization: SECRETO",
        },
        "http": {"request": {"method": "POST"}},
        "url": {"path": "/login/paso", "query": f"rut={RUT_FALSO}"},
        "user_agent": {"original": "Mozilla/5.0 (abcdefghij) AppleWebKit/537.36"},
    }


def abp_file(records: list[dict]) -> bytes:
    return json.dumps(records).encode()


def timeline_files(n: int, minutes_span: float, extra: dict[int, bytes] | None = None) -> dict[str, bytes]:
    """n archivos ABP ordenados en el tiempo (el último es el más reciente), cada uno con otra IP."""
    files = {}
    for i in range(n):
        ago = minutes_span * (n - 1 - i) / max(1, n - 1)
        files[f"1_{1000 + i}.log"] = abp_file([abp_record(OTRA, ago)])
    for i, content in (extra or {}).items():
        files[f"1_{1000 + i}.log"] = content
    return files
