"""San Mateo for Python: grants, provider callers and an embedded store.

An app opens a :class:`SanMateo`, makes a grant for an end user, and gives
the agent a caller. The agent code takes a ``ProviderCaller``, so it does
not change when the app moves from an embedded San Mateo
(:class:`GrantCaller`) to a hosted one (:class:`RemoteClient`)::

    import asyncio
    import san_mateo

    async def main() -> None:
        san = await san_mateo.SanMateo.open(
            server_url="http://127.0.0.1:3003",
            secret_key="sk_dev_...",
            key=san_mateo.generate_key(),
            sqlite="san-mateo.db",
        )
        made = await san.create_grant("user-1", {"github": "read"}, expires_in=3600)
        caller = san.caller(made.token)
        reply = await caller.call("github", "GET", "/user")
        print(reply.status)

    asyncio.run(main())
"""

from __future__ import annotations

from typing import Any, Mapping, Protocol, Sequence, runtime_checkable

from ._errors import (
    Conflict,
    Forbidden,
    GrantRefused,
    InvalidInput,
    NotFound,
    ProviderError,
    RefreshExhausted,
    SanMateoError,
    Unauthorized,
    UnknownGrant,
    UpstreamError,
)
from ._native import (
    GRANT_TOKEN_PREFIX,
    MAX_GRANT_DEPTH,
    FakeTransport,
    Grant,
    GrantCaller,
    GrantCreated,
    RemoteClient,
    Response,
    SanMateo,
    Server,
    Settings,
    __version__,
    generate_key,
)


@runtime_checkable
class ProviderCaller(Protocol):
    """Calls a provider for the end user of one grant.

    :class:`GrantCaller` and :class:`RemoteClient` both meet this protocol.
    A reply of the provider is a :class:`Response`, also with a 4xx or a 5xx
    status. A refusal of San Mateo raises a :class:`SanMateoError`.
    """

    @property
    def token(self) -> str: ...

    async def call(
        self,
        integration: str,
        method: str,
        endpoint: str,
        *,
        headers: Mapping[str, str] | Sequence[tuple[str, str]] | None = None,
        params: Mapping[str, str] | Sequence[tuple[str, str]] | None = None,
        body: bytes | str | None = None,
        json: Any = None,
        retries: int = 0,
    ) -> Response: ...

    async def narrow(
        self,
        *,
        display_name: str = "",
        integrations: Mapping[str, str] | None = None,
        expires_in: Any = None,
        max_uses: int | None = None,
    ) -> ProviderCaller: ...


__all__ = [
    "GRANT_TOKEN_PREFIX",
    "MAX_GRANT_DEPTH",
    "Conflict",
    "FakeTransport",
    "Forbidden",
    "Grant",
    "GrantCaller",
    "GrantCreated",
    "GrantRefused",
    "InvalidInput",
    "NotFound",
    "ProviderCaller",
    "ProviderError",
    "RefreshExhausted",
    "RemoteClient",
    "Response",
    "SanMateo",
    "SanMateoError",
    "Server",
    "Settings",
    "Unauthorized",
    "UnknownGrant",
    "UpstreamError",
    "__version__",
    "generate_key",
]
