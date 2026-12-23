"""Type stubs of the native module. See ``san_mateo`` for the overview."""

from __future__ import annotations

import datetime
import os
import pathlib
from typing import Any, Literal, Mapping, Sequence

__version__: str
GRANT_TOKEN_PREFIX: str
MAX_GRANT_DEPTH: int

_Pairs = Mapping[str, str] | Sequence[tuple[str, str]]
_Life = float | int | datetime.timedelta
_Access = Literal["read", "write"]

def generate_key() -> str:
    """32 random bytes in base64, for ``SanMateo.open(key=...)``."""

class Settings:
    @staticmethod
    def from_toml(text: str) -> Settings: ...
    @staticmethod
    def from_document(text: str) -> Settings: ...
    @staticmethod
    def load(path: str | os.PathLike[str]) -> Settings: ...
    @property
    def environment(self) -> str: ...
    @property
    def bind(self) -> str | None: ...
    @property
    def catalog(self) -> pathlib.Path | None: ...
    @property
    def is_remote(self) -> bool: ...
    @property
    def remote(self) -> dict[str, str] | None: ...
    @property
    def integrations(self) -> list[dict[str, Any]]: ...

class Response:
    @property
    def status(self) -> int: ...
    @property
    def ok(self) -> bool: ...
    @property
    def headers(self) -> list[tuple[str, str]]: ...
    @property
    def body(self) -> bytes: ...
    def header(self, name: str) -> str | None: ...
    def text(self) -> str: ...
    def json(self) -> Any: ...

class FakeTransport:
    def __init__(self) -> None: ...
    def reply(
        self,
        method: str,
        url: str,
        status: int = 200,
        *,
        body: bytes | str | None = None,
        json: Any = None,
        headers: _Pairs | None = None,
    ) -> None: ...
    def fail(self, method: str, url: str, message: str) -> None: ...
    def requests(self) -> list[dict[str, Any]]: ...

class Grant:
    @property
    def id(self) -> str: ...
    @property
    def parent_id(self) -> str | None: ...
    @property
    def display_name(self) -> str: ...
    @property
    def end_user_id(self) -> str: ...
    @property
    def integrations(self) -> dict[str, _Access]: ...
    @property
    def expires_at(self) -> datetime.datetime: ...
    @property
    def max_uses(self) -> int | None: ...
    @property
    def require_purpose(self) -> bool: ...
    @property
    def require_dpop(self) -> bool: ...
    @property
    def dpop_jkt(self) -> str | None: ...
    @property
    def uses(self) -> int: ...
    @property
    def revoked_at(self) -> datetime.datetime | None: ...
    @property
    def created_at(self) -> datetime.datetime: ...

class GrantCreated:
    @property
    def grant(self) -> Grant: ...
    @property
    def token(self) -> str: ...

class GrantCaller:
    def __init__(self, san: SanMateo, token: str) -> None: ...
    @property
    def token(self) -> str: ...
    async def call(
        self,
        integration: str,
        method: str,
        endpoint: str,
        *,
        headers: _Pairs | None = None,
        params: _Pairs | None = None,
        body: bytes | str | None = None,
        json: Any = None,
        retries: int = 0,
        goal: str | None = None,
        intent: str | None = None,
    ) -> Response: ...
    async def narrow(
        self,
        *,
        display_name: str = "",
        integrations: Mapping[str, _Access] | None = None,
        expires_in: _Life | None = None,
        max_uses: int | None = None,
        require_purpose: bool = False,
        require_dpop: bool = False,
        dpop_jkt: str | None = None,
    ) -> GrantCaller: ...

class RemoteClient:
    def __init__(self, url: str, token: str, *, transport: FakeTransport | None = None) -> None: ...
    @staticmethod
    def from_settings(
        settings: Settings,
        *,
        env: Mapping[str, str] | None = None,
        transport: FakeTransport | None = None,
    ) -> RemoteClient: ...
    @property
    def token(self) -> str: ...
    @property
    def url(self) -> str: ...
    async def call(
        self,
        integration: str,
        method: str,
        endpoint: str,
        *,
        headers: _Pairs | None = None,
        params: _Pairs | None = None,
        body: bytes | str | None = None,
        json: Any = None,
        retries: int = 0,
        goal: str | None = None,
        intent: str | None = None,
    ) -> Response: ...
    async def narrow(
        self,
        *,
        display_name: str = "",
        integrations: Mapping[str, _Access] | None = None,
        expires_in: _Life | None = None,
        max_uses: int | None = None,
        require_purpose: bool = False,
        require_dpop: bool = False,
        dpop_jkt: str | None = None,
    ) -> RemoteClient: ...

class Server:
    @property
    def url(self) -> str: ...
    @property
    def port(self) -> int: ...
    async def stop(self) -> None: ...

class SanMateo:
    @staticmethod
    async def open(
        *,
        server_url: str,
        secret_key: str,
        key: str,
        key_id: str = "k1",
        environment: str = "dev",
        sqlite: str | os.PathLike[str] | None = None,
        catalog: str | os.PathLike[str] | None = None,
        catalog_yaml: str | None = None,
        catalog_toml: str | None = None,
        grant_connect_url: str | None = None,
        authzen_url: str | None = None,
        authzen_token: str | None = None,
        transport: FakeTransport | None = None,
    ) -> SanMateo: ...
    @staticmethod
    async def from_settings(
        settings: Settings,
        *,
        server_url: str,
        secret_key: str,
        key: str,
        key_id: str = "k1",
        sqlite: str | os.PathLike[str] | None = None,
        grant_connect_url: str | None = None,
        env: Mapping[str, str] | None = None,
        transport: FakeTransport | None = None,
    ) -> SanMateo: ...
    @property
    def environment(self) -> str: ...
    async def apply_integrations(
        self, settings: Settings, *, env: Mapping[str, str] | None = None
    ) -> list[tuple[Literal["created", "updated"], str]]: ...
    async def import_connection(
        self,
        integration: str,
        credentials: Mapping[str, Any],
        *,
        connection_id: str | None = None,
        end_user_id: str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]: ...
    async def list_connections(
        self, *, integration: str | None = None, end_user_id: str | None = None
    ) -> list[dict[str, Any]]: ...
    async def delete_connection(self, integration: str, connection_id: str) -> None: ...
    async def create_connect_session(
        self,
        end_user_id: str,
        *,
        allowed_integrations: Sequence[str] | None = None,
        email: str | None = None,
        display_name: str | None = None,
    ) -> dict[str, Any]: ...
    async def proxy(
        self,
        integration: str,
        connection_id: str,
        method: str,
        endpoint: str,
        *,
        headers: _Pairs | None = None,
        params: _Pairs | None = None,
        body: bytes | str | None = None,
        json: Any = None,
        retries: int = 0,
    ) -> Response: ...
    async def create_grant(
        self,
        end_user_id: str,
        integrations: Mapping[str, _Access],
        *,
        expires_in: _Life,
        display_name: str,
        max_uses: int | None = None,
        require_purpose: bool = False,
        require_dpop: bool = False,
        dpop_jkt: str | None = None,
    ) -> GrantCreated: ...
    async def list_grants(self) -> list[Grant]: ...
    async def get_grant(self, grant_id: str) -> Grant: ...
    async def revoke_grant(self, grant_id: str) -> None: ...
    async def grant_calls(self, grant_id: str, *, limit: int = 100) -> list[dict[str, Any]]: ...
    def caller(self, token: str) -> GrantCaller: ...
    async def serve(self, host: str = "127.0.0.1", port: int = 0) -> Server: ...
    async def flush(self) -> None: ...
