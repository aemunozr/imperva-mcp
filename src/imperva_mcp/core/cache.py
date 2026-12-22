"""Caché en memoria con TTL. Desactivada por defecto.

shortcut: solo memoria del proceso, sin SQLite; pasar a SQLite si se necesita persistencia
entre sesiones y la política de datos lo permite.
"""

import time
from collections.abc import Callable
from typing import Any


class TTLCache:
    def __init__(
        self, enabled: bool, ttl_seconds: int, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self._enabled = enabled
        self._ttl = ttl_seconds
        self._clock = clock
        self._data: dict[str, tuple[float, Any]] = {}

    def get(self, key: str) -> Any | None:
        if not self._enabled:
            return None
        hit = self._data.get(key)
        if hit and self._clock() - hit[0] < self._ttl:
            return hit[1]
        self._data.pop(key, None)
        return None

    def set(self, key: str, value: Any) -> None:
        if self._enabled:
            self._data[key] = (self._clock(), value)
