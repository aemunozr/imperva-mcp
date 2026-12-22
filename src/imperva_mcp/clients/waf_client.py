"""Cliente de la API de Tráfico de Cloud WAF (visitas y estadísticas). Solo lectura.

Contrato: docs/api_inventory.md sección 1. Estado: DOCUMENTED, no VALIDATED.
"""

from typing import Any

from imperva_mcp.clients.base_client import BaseClient
from imperva_mcp.core.pagination import collect_pages

PAGE_SIZE = 100  # máximo documentado para page_size


class WafClient(BaseClient):
    async def get_visits(
        self, site_id: str, ip: str, start_ms: int, end_ms: int, limit: int
    ) -> tuple[list[dict[str, Any]], bool]:
        """Visitas de una IP en un sitio. Devuelve (visitas, truncado).

        La API trabaja por días completos: el llamador debe filtrar por hora.
        """

        async def fetch(page: int) -> list[dict[str, Any]]:
            data = await self.request(
                "POST",
                "/api/visits/v1",
                {
                    "site_id": site_id,
                    "time_range": "custom",
                    "start": start_ms,
                    "end": end_ms,
                    "ip": ip,
                    "page_size": PAGE_SIZE,
                    "page_num": page,
                },
            )
            visits = data.get("visits") or []
            return [v for v in visits if isinstance(v, dict)]

        return await collect_pages(fetch, PAGE_SIZE, limit)

    async def get_stats(
        self, site_id: str, stats: str, time_range: str = "last_7_days"
    ) -> dict[str, Any]:
        """Estadísticas agregadas por sitio (sin filtro por IP)."""
        return await self.request(
            "POST",
            "/api/stats/v1",
            {"site_id": site_id, "time_range": time_range, "stats": stats},
        )
