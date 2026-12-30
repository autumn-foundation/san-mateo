"""``RemoteClient``: the same calls against a hosted San Mateo (ADR 0017)."""

from __future__ import annotations

import pytest

import san_mateo
from conftest import run

REMOTE = "https://sm.example.com"
TOKEN = "smg_remote_token_not_real"


def test_a_call_goes_to_the_grant_proxy_route(fake: san_mateo.FakeTransport) -> None:
    async def scenario() -> None:
        client = san_mateo.RemoteClient(REMOTE + "/", TOKEN, transport=fake)
        assert client.url == REMOTE
        assert isinstance(client, san_mateo.ProviderCaller)
        fake.reply("GET", f"{REMOTE}/grant/proxy/acme/me?limit=1", json={"name": "Ada"})
        reply = await client.call("acme", "GET", "/me", params={"limit": "1"}, headers={"x-trace": "1"})
        assert reply.json() == {"name": "Ada"}
        sent = fake.requests()[-1]
        assert ("authorization", f"Bearer {TOKEN}") in sent["headers"]
        assert ("san-mateo-proxy-x-trace", "1") in sent["headers"]
        assert TOKEN not in repr(client)

    run(scenario)


@pytest.mark.parametrize(
    ("code", "status", "kind"),
    [
        ("grant_read_only", 403, san_mateo.GrantRefused),
        ("grant_expired", 401, san_mateo.GrantRefused),
        ("grant_path", 403, san_mateo.GrantRefused),
        ("grant_rate_limited", 429, san_mateo.GrantRefused),
        ("unknown_grant", 401, san_mateo.UnknownGrant),
        ("connection_refresh_exhausted", 409, san_mateo.RefreshExhausted),
        ("unauthorized", 401, san_mateo.Unauthorized),
        ("forbidden_host", 403, san_mateo.Forbidden),
        ("connection_refresh_backoff", 409, san_mateo.ProviderError),
        ("invalid_body", 400, san_mateo.InvalidInput),
        ("invalid_template", 400, san_mateo.InvalidInput),
        ("refresh_failed", 502, san_mateo.ProviderError),
        ("token_exchange_failed", 502, san_mateo.ProviderError),
    ],
)
def test_a_refusal_has_the_same_class_as_in_process(
    fake: san_mateo.FakeTransport, code: str, status: int, kind: type[Exception]
) -> None:
    async def scenario() -> None:
        client = san_mateo.RemoteClient(REMOTE, TOKEN, transport=fake)
        fake.reply(
            "POST",
            f"{REMOTE}/grant/proxy/acme/me",
            status=status,
            json={"error": {"code": code, "message": "m"}},
            headers={"San-Mateo-Error": code},
        )
        with pytest.raises(kind) as info:
            await client.call("acme", "POST", "/me", body="x")
        assert info.value.code == code

    run(scenario)


def test_a_held_call_is_not_a_grant_refused(fake: san_mateo.FakeTransport) -> None:
    """The README tells an agent to look for the code `approval_pending`."""

    async def scenario() -> None:
        client = san_mateo.RemoteClient(REMOTE, TOKEN, transport=fake)
        ticket = {
            "id": "00000000-0000-0000-0000-000000000001",
            "grant_id": "00000000-0000-0000-0000-000000000002",
            "expires_at": "2099-01-01T00:00:00Z",
            "approval_url": None,
        }
        fake.reply(
            "POST",
            f"{REMOTE}/grant/proxy/acme/me",
            status=403,
            json={"error": {"code": "approval_pending", "message": "m", "approval": ticket}},
            headers={"San-Mateo-Error": "approval_pending"},
        )
        with pytest.raises(san_mateo.SanMateoError) as info:
            await client.call("acme", "POST", "/me", body="x")
        assert (info.value.code, info.value.status) == ("approval_pending", 403)
        assert not isinstance(info.value, san_mateo.GrantRefused)

    run(scenario)


def test_a_provider_status_without_the_header_is_a_response(fake: san_mateo.FakeTransport) -> None:
    async def scenario() -> None:
        client = san_mateo.RemoteClient(REMOTE, TOKEN, transport=fake)
        fake.reply("GET", f"{REMOTE}/grant/proxy/acme/me", status=403, body=b"provider says no")
        reply = await client.call("acme", "GET", "/me")
        assert reply.status == 403
        assert reply.body == b"provider says no"

    run(scenario)


def test_a_network_failure_is_an_upstream_error(fake: san_mateo.FakeTransport) -> None:
    async def scenario() -> None:
        client = san_mateo.RemoteClient(REMOTE, TOKEN, transport=fake)
        fake.fail("GET", f"{REMOTE}/grant/proxy/acme/me", "refused")
        with pytest.raises(san_mateo.UpstreamError):
            await client.call("acme", "GET", "/me")

    run(scenario)


def test_narrow_posts_to_the_remote(fake: san_mateo.FakeTransport) -> None:
    async def scenario() -> None:
        client = san_mateo.RemoteClient(REMOTE, TOKEN, transport=fake)
        fake.reply("POST", f"{REMOTE}/grants/narrow", json={"data": {"token": "smg_child"}})
        child = await client.narrow(display_name="helper", integrations={"acme": "read"}, expires_in=60)
        assert isinstance(child, san_mateo.RemoteClient)
        assert child.token == "smg_child"
        assert child.url == REMOTE
        body = fake.requests()[-1]["body"]
        assert b'"expires_in_ms":60000' in body
        assert b'"write":false' in body

    run(scenario)


def test_the_client_checks_its_input(fake: san_mateo.FakeTransport) -> None:
    with pytest.raises(san_mateo.InvalidInput):
        san_mateo.RemoteClient("http://sm.example.com", TOKEN)
    with pytest.raises(san_mateo.InvalidInput):
        san_mateo.RemoteClient("https://u:p@sm.example.com", TOKEN)

    async def scenario() -> None:
        client = san_mateo.RemoteClient(REMOTE, TOKEN, transport=fake)
        with pytest.raises(san_mateo.InvalidInput):
            await client.call("bad key!", "GET", "/me")
        with pytest.raises(san_mateo.InvalidInput):
            await client.call("acme", "GET", "//evil.example.com/x")
        assert fake.requests() == []

    run(scenario)


def test_from_settings_reads_the_token_variable(fake: san_mateo.FakeTransport) -> None:
    settings = san_mateo.Settings.from_document(
        f'[san_mateo]\nremote = {{ url = "{REMOTE}", token_env = "SM_GRANT_TOKEN" }}\n'
    )
    client = san_mateo.RemoteClient.from_settings(
        settings, env={"SM_GRANT_TOKEN": f" {TOKEN} "}, transport=fake
    )
    assert client.token == TOKEN
    with pytest.raises(san_mateo.InvalidInput, match="SM_GRANT_TOKEN"):
        san_mateo.RemoteClient.from_settings(settings, env={"SM_GRANT_TOKEN": " "})


def test_from_settings_reads_os_environ(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = san_mateo.Settings.from_document(
        f'[san_mateo]\nremote = {{ url = "{REMOTE}", token_env = "SM_TEST_TOKEN" }}\n'
    )
    monkeypatch.setenv("SM_TEST_TOKEN", TOKEN)
    assert san_mateo.RemoteClient.from_settings(settings).token == TOKEN


def test_from_settings_needs_a_remote() -> None:
    settings = san_mateo.Settings.from_toml("")
    with pytest.raises(san_mateo.InvalidInput, match="remote"):
        san_mateo.RemoteClient.from_settings(settings, env={})
