"""Modelo común de eventos. Inspirado en OCSF y ECS, sin afirmar cumplimiento formal."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel

SCHEMA_VERSION = "1.0"
NormalizedAction = Literal["blocked", "challenged", "alerted", "allowed", "unknown"]


class NormalizedEvent(BaseModel):
    schema_version: str = SCHEMA_VERSION
    event_id: str | None = None
    source: str = "imperva"
    product: str = "waf"
    # Imperva solo informa el inicio de la visita, no la hora de cada solicitud.
    timestamp: datetime | None = None
    source_ip: str | None = None
    country: str | None = None
    asn: str | None = None
    site_id: str | None = None
    application: str | None = None
    url_path: str | None = None
    http_method: str | None = None
    http_status: int | None = None
    user_agent: str | None = None
    # Valores originales de Imperva (api.threats.*, api.rule_action_type.*).
    attack_type: str | None = None
    signature: str | None = None
    bot_classification: str | None = None
    client_type: str | None = None
    # Violaciones y comportamientos de ABP con sus nombres originales.
    bot_signals: list[str] | None = None
    bot_score: float | None = None
    authentication_result: str | None = None
    original_action: str | None = None
    request_result: str | None = None
    # Inferido por el MCP a partir de original_action y request_result.
    normalized_action: NormalizedAction = "unknown"
    severity: str | None = None
    incident_id: str | None = None
    evidence_reference: str | None = None
