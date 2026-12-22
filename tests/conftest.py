import sys
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).parent))  # permite `from fixtures import ...`

from imperva_mcp.clients.waf_client import WafClient  # noqa: E402
from imperva_mcp.config import Settings  # noqa: E402
from imperva_mcp.context import AppContext  # noqa: E402

SECRET_ID, SECRET_KEY = "id-secreto-123", "key-secreta-456"


async def _nosleep(_: float) -> None:
    return None


def make_settings(**over) -> Settings:
    base = dict(api_id=SECRET_ID, api_key=SECRET_KEY, waf_enabled=True, site_ids="7",
                max_retries=2, _env_file=None)
    return Settings(**{**base, **over})


@pytest.fixture
def make_ctx():
    """Crea un contexto cuyo cliente WAF responde con `handler` (httpx.MockTransport)."""
    created: list[WafClient] = []

    def factory(handler, **over) -> AppContext:
        settings = make_settings(**over)
        client = WafClient(settings, transport=httpx.MockTransport(handler), sleep=_nosleep)
        created.append(client)
        return AppContext(settings, client)

    yield factory
