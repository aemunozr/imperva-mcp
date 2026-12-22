"""Paginación por página numerada (page_num desde 0)."""

from collections.abc import Awaitable, Callable
from typing import Any


async def collect_pages(
    fetch: Callable[[int], Awaitable[list[Any]]],
    page_size: int,
    limit: int,
    max_pages: int = 100,
) -> tuple[list[Any], bool]:
    """Pide páginas hasta recibir una incompleta o alcanzar `limit`.

    Devuelve (items, truncated). `truncated` es True si pudo haber más datos sin leer.
    """
    items: list[Any] = []
    for page in range(max_pages):
        batch = await fetch(page)
        items.extend(batch)
        if len(batch) < page_size:
            return items[:limit], False
        if len(items) >= limit:
            return items[:limit], True
    return items[:limit], True
