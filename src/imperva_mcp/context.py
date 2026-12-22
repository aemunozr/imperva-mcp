"""Contexto compartido por las herramientas: configuración, caché y cliente WAF."""

from imperva_mcp.clients.waf_client import WafClient
from imperva_mcp.config import Settings
from imperva_mcp.core.cache import TTLCache
from imperva_mcp.exceptions import NotConfiguredError


class AppContext:
    def __init__(self, settings: Settings | None = None, waf_client: WafClient | None = None):
        self.settings = settings or Settings()
        self.cache = TTLCache(self.settings.cache_enabled, self.settings.cache_ttl_seconds)
        self._waf = waf_client

    def waf(self) -> WafClient:
        if self._waf is None:
            if not self.settings.waf_enabled:
                raise NotConfiguredError("Módulo WAF desactivado (IMPERVA_WAF_ENABLED=false)")
            self._waf = WafClient(self.settings)
        return self._waf
