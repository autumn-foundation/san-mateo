"""Shared helpers of the binding tests. Each test runs its own event loop
with ``asyncio.run``, so the tests need no pytest plugin."""

from __future__ import annotations

import asyncio
from typing import Any, Awaitable, Callable

import pytest

import san_mateo

# A provider with an API key, in the Nango format. The fake network answers
# for its host.
CATALOG = """
acme:
    display_name: Acme
    auth_mode: API_KEY
    proxy:
        base_url: https://api.acme.example.com
        headers:
            authorization: Bearer ${apiKey}
"""

API = "https://api.acme.example.com"
SECRET_KEY = "sk_test_python_bindings_0123456789"
# A fake key of the fake provider. The tests check that no output shows it.
API_KEY = "acme-key-not-real"


def run(make: Callable[[], Awaitable[Any]]) -> Any:
    """Runs one async scenario to its end."""
    return asyncio.run(make())


async def open_san(fake: san_mateo.FakeTransport, **kwargs: Any) -> san_mateo.SanMateo:
    """Opens a San Mateo with the acme provider, its integration and one
    connection of the end user ``u1``."""
    san = await san_mateo.SanMateo.open(
        server_url="http://127.0.0.1:3003",
        secret_key=SECRET_KEY,
        key=san_mateo.generate_key(),
        catalog_yaml=CATALOG,
        transport=fake,
        **kwargs,
    )
    settings = san_mateo.Settings.from_toml('[[integration]]\nkey = "acme"\nprovider = "acme"\n')
    await san.apply_integrations(settings)
    await san.import_connection(
        "acme",
        {"type": "API_KEY", "apiKey": API_KEY},
        connection_id="c1",
        end_user_id="u1",
    )
    return san


@pytest.fixture
def fake() -> san_mateo.FakeTransport:
    return san_mateo.FakeTransport()
