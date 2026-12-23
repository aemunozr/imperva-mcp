"""Acceso a credenciales. Nunca devuelve ni imprime sus valores fuera del cliente HTTP."""

from imperva_mcp.config import Settings
from imperva_mcp.exceptions import NotConfiguredError


def get_credentials(settings: Settings) -> tuple[str, str]:
    if not (settings.api_id and settings.api_key):
        raise NotConfiguredError("Faltan IMPERVA_API_ID o IMPERVA_API_KEY")
    return settings.api_id.get_secret_value(), settings.api_key.get_secret_value()


def credentials_status(settings: Settings) -> dict[str, bool]:
    """Solo indica presencia, nunca el valor."""
    return {
        "api_id_set": bool(settings.api_id),
        "api_key_set": bool(settings.api_key),
        "account_id_set": bool(settings.account_id),
        "logs_api_id_set": bool(settings.logs_api_id),
        "logs_api_key_set": bool(settings.logs_api_key),
        "logs_url_set": bool(settings.logs_url),
    }
