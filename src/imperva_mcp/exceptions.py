"""Excepciones del MCP. Cada una declara el estado de fuente que produce."""


class ImpervaMCPError(Exception):
    status = "ERROR"


class InputValidationError(ImpervaMCPError):
    status = "ERROR"


class NotConfiguredError(ImpervaMCPError):
    status = "NOT_CONFIGURED"


class OperationNotAllowedError(ImpervaMCPError):
    """Solicitud fuera de la allowlist de solo lectura."""


class ApiError(ImpervaMCPError):
    status = "ERROR"


class AccessDeniedError(ApiError):
    status = "ACCESS_DENIED"


class RateLimitedError(ApiError):
    status = "RATE_LIMITED"


class ApiTimeoutError(ApiError):
    status = "TIMEOUT"
