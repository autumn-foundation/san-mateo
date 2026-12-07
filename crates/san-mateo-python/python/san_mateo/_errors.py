"""The exceptions of San Mateo.

Each exception has ``code`` and ``status``: the same error code and HTTP
status as the REST API. ``GrantRefused.code`` tells why a grant refuses a
call: ``grant_revoked``, ``grant_expired``, ``grant_read_only``,
``grant_exhausted`` or ``unknown_provider_config``.
"""

from __future__ import annotations

__all__ = [
    "Conflict",
    "Forbidden",
    "GrantRefused",
    "InvalidInput",
    "NotFound",
    "ProviderError",
    "RefreshExhausted",
    "SanMateoError",
    "Unauthorized",
    "UnknownGrant",
    "UpstreamError",
]


class SanMateoError(Exception):
    """An error of San Mateo. The message never holds a token or a body."""

    code: str
    status: int

    def __init__(self, message: str, code: str = "server_error", status: int = 500) -> None:
        super().__init__(message)
        self.code = code
        self.status = status

    def __reduce__(self):  # keeps code and status through pickle
        return (type(self), (str(self), self.code, self.status))


class Unauthorized(SanMateoError):
    """A key, a token or a session is missing, wrong or expired."""


class GrantRefused(SanMateoError):
    """The grant refuses the call. ``code`` tells why."""


class UnknownGrant(SanMateoError):
    """No grant has this id or token."""


class NotFound(SanMateoError):
    """The provider, integration, connection or other item does not exist."""


class InvalidInput(SanMateoError, ValueError):
    """An argument or a setting is not valid."""


class Forbidden(SanMateoError):
    """The call is not allowed, for example to an internal host."""


class Conflict(SanMateoError):
    """The item already exists."""


class RefreshExhausted(SanMateoError):
    """The token refresh of the connection stopped. The end user must
    connect again."""


class ProviderError(SanMateoError):
    """The provider gave an error, for example in a token refresh."""


class UpstreamError(SanMateoError):
    """The provider or the remote San Mateo gave no HTTP reply."""
