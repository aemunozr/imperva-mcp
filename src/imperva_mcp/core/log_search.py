"""Búsqueda de IPs en los logs descargables de Imperva dentro de una ventana temporal.

El servidor no filtra por IP ni por fecha y no admite lecturas parciales: hay que descargar
archivos completos. Se ubica la ventana en el índice por búsqueda binaria (unas 20 descargas) y
después se leen como máximo `max_files` archivos y `max_mb` megabytes. Si el rango tiene más
archivos, se toma una muestra repartida y el resultado queda como PARTIAL.
"""

import asyncio
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from imperva_mcp.clients.logs_client import LogsClient
from imperva_mcp.core.log_parser import EncryptedLogError, LogFormatError, parse_file
from imperva_mcp.exceptions import ImpervaMCPError
from imperva_mcp.models.events import NormalizedEvent

# shortcut: el orden del índice es por escritura, no por hora del evento (los archivos WAF traen
# unos 8 minutos previos). La búsqueda binaria es aproximada y se compensa con este margen;
# si aparecen archivos con más desfase, ampliarlo.
SLACK = timedelta(minutes=15)
_PROBE_TRIES = 5


@dataclass
class LogSearch:
    status: str = "NO_DATA"
    events: dict[str, list[NormalizedEvent]] = field(default_factory=dict)
    files_in_range: int = 0
    files_read: int = 0
    mb_read: float = 0.0
    sampled: bool = False
    index_start: str | None = None
    index_end: str | None = None
    errors: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)

    def meta(self) -> dict:
        return {
            "files_in_range": self.files_in_range,
            "files_read": self.files_read,
            "mb_read": round(self.mb_read, 1),
            "sampled": self.sampled,
            "index_start": self.index_start,
            "index_end": self.index_end,
        }


class _Reader:
    """Descarga y procesa archivos una sola vez por búsqueda (las sondas también aportan eventos)."""

    def __init__(self, client: LogsClient, index: list[str], ips: set[str], res: LogSearch):
        self.client, self.index, self.ips, self.res = client, index, ips, res
        self.first: dict[int, datetime | None] = {}
        self.encrypted = 0

    async def read(self, i: int) -> datetime | None:
        if i in self.first:
            return self.first[i]
        name = self.index[i]
        raw = await self.client.get_file(name)
        self.res.files_read += 1
        self.res.mb_read += len(raw) / 1e6
        try:
            events, first = parse_file(raw, name, self.ips)
        except EncryptedLogError:
            self.encrypted += 1
            events, first = [], None
        except LogFormatError as exc:
            self.res.errors.append(f"logs {name}: {exc}")
            events, first = [], None
        for ev in events:
            self.res.events.setdefault(ev.source_ip, []).append(ev)
        self.first[i] = first
        return first

    async def time_near(self, i: int, step: int) -> datetime | None:
        """Hora del archivo i o, si no tiene, de un vecino en la dirección `step`."""
        for k in range(_PROBE_TRIES):
            j = i + k * step
            if 0 <= j < len(self.index):
                t = await self.read(j)
                if t is not None:
                    return t
        return None

    async def first_at_or_after(self, target: datetime) -> int:
        lo, hi = 0, len(self.index)
        while lo < hi:
            mid = (lo + hi) // 2
            t = await self.time_near(mid, 1)
            if t is None or t < target:
                lo = mid + 1
            else:
                hi = mid
        return lo


async def search_logs(
    client: LogsClient,
    ips: set[str],
    start: datetime,
    end: datetime,
    max_files: int,
    max_mb: float,
) -> LogSearch:
    res = LogSearch()
    try:
        index = await client.get_index()
    except ImpervaMCPError as exc:
        res.status = exc.status
        res.errors.append(f"logs: {exc.status}: {exc}")
        return res
    if not index:
        res.limitations.append("logs: el índice está vacío.")
        return res
    reader = _Reader(client, index, ips, res)
    try:
        t_first = await reader.time_near(0, 1)
        t_last = await reader.time_near(len(index) - 1, -1)
        res.index_start = t_first.isoformat() if t_first else None
        res.index_end = t_last.isoformat() if t_last else None
        if t_first and end < t_first:
            res.status = "NOT_SUPPORTED"
            res.limitations.append(
                f"logs: la ventana es anterior a la retención disponible (desde {res.index_start}).")
            res.events.clear()
            return res
        lo = await reader.first_at_or_after(start - SLACK)
        hi = await reader.first_at_or_after(end + SLACK)
        hi = max(hi, min(lo + 1, len(index)))
        rng = list(range(lo, hi))
        res.files_in_range = len(rng)
        if len(rng) > max_files:
            step = len(rng) / max_files
            rng = [rng[int(k * step)] for k in range(max_files)]
            res.sampled = True
        todo = [i for i in rng if i not in reader.first]

        async def one(i: int) -> None:
            if res.mb_read > max_mb:
                res.sampled = True
                return
            await reader.read(i)

        await asyncio.gather(*(one(i) for i in todo))
    except ImpervaMCPError as exc:
        res.status = exc.status
        res.errors.append(f"logs: {exc.status}: {exc}")
        res.limitations.append("logs: la búsqueda se interrumpió; los resultados son incompletos.")
        res.sampled = True
    # Las sondas pudieron leer archivos fuera de la ventana: se recorta al final.
    for ip in list(res.events):
        res.events[ip] = sorted(
            (e for e in res.events[ip] if e.timestamp and start <= e.timestamp <= end),
            key=lambda e: e.timestamp,
        )
    if reader.encrypted:
        res.limitations.append(
            f"logs: {reader.encrypted} archivo(s) cifrados omitidos (el MCP no usa claves privadas).")
    if res.sampled:
        res.limitations.append(
            f"logs: se leyó una muestra ({res.files_read} de unos {res.files_in_range} archivos en el "
            "rango). Ausencia de eventos no prueba ausencia de tráfico.")
    if res.status in ("NO_DATA",) and res.errors and not res.files_read:
        res.status = "ERROR"
    elif res.status == "NO_DATA":
        found = any(res.events.values())
        res.status = "PARTIAL" if res.sampled else ("SUCCESS" if found else "NO_DATA")
    return res
