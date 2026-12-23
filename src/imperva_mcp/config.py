"""Configuración desde variables de entorno (prefijo IMPERVA_) o archivo .env."""

from pathlib import Path

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

# El cliente MCP puede lanzar el servidor desde cualquier directorio: se busca también
# el .env de la raíz del proyecto (válido en instalación editable desde el código fuente).
_ENV_FILES = (".env", str(Path(__file__).resolve().parents[2] / ".env"))


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="IMPERVA_", env_file=_ENV_FILES, extra="ignore")

    api_id: SecretStr | None = None
    api_key: SecretStr | None = None
    account_id: str | None = None

    # Descarga de logs (Log Integration, modo pull). Credenciales propias de esa página de la consola.
    logs_enabled: bool = False
    logs_url: str | None = None
    logs_api_id: str | None = None
    logs_api_key: SecretStr | None = None
    # Topes por búsqueda: entran unos 90 MB de logs por minuto y no hay filtro por IP en origen.
    logs_max_files: int = 200
    logs_max_mb: float = 100

    waf_enabled: bool = False
    # Lista separada por comas de sitios consultables por defecto.
    site_ids: str = ""
    base_url: str = "https://my.imperva.com"

    timeout_seconds: float = 30
    max_retries: int = 3
    max_concurrent_requests: int = 4
    # Conservador: el límite oficial no está confirmado (ver docs/api_gaps.md).
    max_requests_per_minute: int = 60
    max_lookback_hours: int = 720
    max_events_limit: int = 5000

    cache_enabled: bool = False
    cache_ttl_seconds: int = 300
    log_level: str = "INFO"

    @property
    def default_site_ids(self) -> list[str]:
        return [s.strip() for s in self.site_ids.split(",") if s.strip()]
