"""The app side of an embedded San Mateo: connections, connect sessions,
the app proxy, the SQLite store and the HTTP server."""

from __future__ import annotations

import json
import pathlib
import urllib.error
import urllib.request

import pytest

import san_mateo
from conftest import API, API_KEY, CATALOG, SECRET_KEY, open_san, run

SETTINGS = """
[san_mateo]
environment = "prod"

[[san_mateo.integration]]
key = "gh"
provider = "github"
client_id = "Iv1.0123456789abcdef"
client_secret_env = "GH_SECRET"
"""


def test_connections_list_and_delete(fake: san_mateo.FakeTransport) -> None:
    async def scenario() -> None:
        san = await open_san(fake)
        listed = await san.list_connections(integration="acme")
        assert [(c["connection_id"], c["end_user_id"]) for c in listed] == [("c1", "u1")]
        assert API_KEY not in json.dumps(listed, default=str)
        assert await san.list_connections(end_user_id="u2") == []
        await san.delete_connection("acme", "c1")
        assert await san.list_connections() == []
        with pytest.raises(san_mateo.NotFound):
            await san.delete_connection("acme", "c1")

    run(scenario)


def test_bad_credentials_are_invalid_input(fake: san_mateo.FakeTransport) -> None:
    async def scenario() -> None:
        san = await open_san(fake)
        with pytest.raises(san_mateo.InvalidInput):
            await san.import_connection("acme", {"type": "NOPE"})
        with pytest.raises(san_mateo.InvalidInput):
            await san.import_connection("acme", {"type": "BASIC", "username": "a", "password": "b"})
        with pytest.raises(san_mateo.NotFound):
            await san.import_connection("other", {"type": "API_KEY", "apiKey": "x"})

    run(scenario)


def test_the_app_proxy_calls_one_connection(fake: san_mateo.FakeTransport) -> None:
    async def scenario() -> None:
        san = await open_san(fake)
        fake.reply("GET", f"{API}/me", json={"ok": True})
        reply = await san.proxy("acme", "c1", "GET", "/me", headers={"x-trace": "1"})
        assert reply.json() == {"ok": True}
        assert ("x-trace", "1") in fake.requests()[-1]["headers"]
        fake.fail("GET", f"{API}/down", "refused")
        with pytest.raises(san_mateo.UpstreamError):
            await san.proxy("acme", "c1", "GET", "/down")

    run(scenario)


def test_a_connect_session_gives_a_link(fake: san_mateo.FakeTransport) -> None:
    async def scenario() -> None:
        san = await open_san(fake)
        s = await san.create_connect_session("u1", allowed_integrations=["acme"], email="a@example.com")
        assert s["token"]
        assert s["connect_link"].startswith("http://127.0.0.1:3003/connect")
        assert s["expires_at"].tzinfo is not None

    run(scenario)


def test_the_sqlite_store_keeps_grants_across_opens(
    fake: san_mateo.FakeTransport, tmp_path: pathlib.Path
) -> None:
    db = tmp_path / "sm.db"
    key = san_mateo.generate_key()

    async def first() -> str:
        san = await san_mateo.SanMateo.open(
            server_url="http://127.0.0.1:3003",
            secret_key=SECRET_KEY,
            key=key,
            sqlite=db,
            catalog_yaml=CATALOG,
            transport=fake,
        )
        await san.apply_integrations(
            san_mateo.Settings.from_toml('[[integration]]\nkey = "acme"\nprovider = "acme"\n')
        )
        made = await san.create_grant("u1", {"acme": "read"}, display_name="agent", expires_in=600)
        await san.flush()
        return made.grant.id

    grant_id = run(first)

    async def second() -> None:
        san = await san_mateo.SanMateo.open(
            server_url="http://127.0.0.1:3003",
            secret_key=SECRET_KEY,
            key=key,
            sqlite=str(db),
            catalog_yaml=CATALOG,
        )
        assert [g.id for g in await san.list_grants()] == [grant_id]

    run(second)
    assert db.exists()


def test_from_settings_applies_the_integrations(fake: san_mateo.FakeTransport) -> None:
    settings = san_mateo.Settings.from_document(SETTINGS)

    async def scenario() -> None:
        san = await san_mateo.SanMateo.from_settings(
            settings,
            server_url="http://127.0.0.1:3003",
            secret_key=SECRET_KEY,
            key=san_mateo.generate_key(),
            env={"GH_SECRET": "gh-secret-not-real"},
            transport=fake,
        )
        assert san.environment == "prod"
        again = await san.apply_integrations(settings, env={"GH_SECRET": "gh-secret-2"})
        assert again == [("updated", "gh")]

    run(scenario)


def test_from_settings_names_a_missing_variable(fake: san_mateo.FakeTransport) -> None:
    settings = san_mateo.Settings.from_document(SETTINGS)

    async def scenario() -> None:
        with pytest.raises(san_mateo.InvalidInput, match="GH_SECRET"):
            await san_mateo.SanMateo.from_settings(
                settings,
                server_url="http://127.0.0.1:3003",
                secret_key=SECRET_KEY,
                key=san_mateo.generate_key(),
                env={},
            )

    run(scenario)


def test_from_settings_refuses_remote_settings() -> None:
    settings = san_mateo.Settings.from_document(
        '[san_mateo]\nremote = { url = "https://sm.example.com", token_env = "T" }\n'
    )
    with pytest.raises(san_mateo.InvalidInput, match="RemoteClient"):
        san_mateo.SanMateo.from_settings(
            settings, server_url="http://x", secret_key=SECRET_KEY, key=san_mateo.generate_key()
        )


def test_a_bad_key_is_invalid_input() -> None:
    async def scenario() -> None:
        with pytest.raises(san_mateo.InvalidInput):
            await san_mateo.SanMateo.open(server_url="http://x", secret_key=SECRET_KEY, key="short")

    run(scenario)


CATALOG_TOML = """
[acme-toml]
display_name = "Acme TOML"
auth_mode = "API_KEY"
proxy = { base_url = "https://api.acme.example.com" }
"""


def test_a_toml_catalog_joins_the_builtin_one(tmp_path: pathlib.Path) -> None:
    path = tmp_path / "providers.toml"
    path.write_text(CATALOG_TOML)
    settings = san_mateo.Settings.from_toml(
        '[[integration]]\nkey = "a"\nprovider = "acme-toml"\n'
    )

    async def scenario() -> None:
        for kwargs in ({"catalog_toml": CATALOG_TOML}, {"catalog": path}):
            san = await san_mateo.SanMateo.open(
                server_url="http://127.0.0.1:3003",
                secret_key=SECRET_KEY,
                key=san_mateo.generate_key(),
                **kwargs,
            )
            await san.apply_integrations(settings)
        with pytest.raises(san_mateo.InvalidInput):
            await san_mateo.SanMateo.open(
                server_url="http://127.0.0.1:3003",
                secret_key=SECRET_KEY,
                key=san_mateo.generate_key(),
                catalog_toml="[broken",
            )

    run(scenario)


def test_the_server_serves_the_rest_api(fake: san_mateo.FakeTransport) -> None:
    async def scenario() -> None:
        san = await open_san(fake)
        made = await san.create_grant("u1", {"acme": "read"}, display_name="agent", expires_in=600)
        server = await san.serve()
        try:
            assert server.url == f"http://127.0.0.1:{server.port}"
            with urllib.request.urlopen(f"{server.url}/health") as r:
                assert json.load(r) == {"status": "ok"}
            req = urllib.request.Request(
                f"{server.url}/grants", headers={"Authorization": f"Bearer {SECRET_KEY}"}
            )
            with urllib.request.urlopen(req) as r:
                ids = [g["id"] for g in json.load(r)["data"]]
            assert ids == [made.grant.id]
            with pytest.raises(urllib.error.HTTPError) as info:
                urllib.request.urlopen(f"{server.url}/grants")
            assert info.value.headers["San-Mateo-Error"] == "unauthorized"
        finally:
            await server.stop()
        # A second stop does nothing.
        await server.stop()

    run(scenario)


def test_the_server_answers_an_unknown_path_with_the_error_shape(
    fake: san_mateo.FakeTransport,
) -> None:
    async def scenario() -> None:
        san = await open_san(fake)
        server = await san.serve()
        try:
            req = urllib.request.Request(
                f"{server.url}/grants/", headers={"Authorization": f"Bearer {SECRET_KEY}"}
            )
            with pytest.raises(urllib.error.HTTPError) as info:
                urllib.request.urlopen(req)
            assert info.value.code == 404
            assert info.value.headers["San-Mateo-Error"] == "unknown_route"
            assert json.load(info.value)["error"]["code"] == "unknown_route"
        finally:
            await server.stop()

    run(scenario)
