"""Grants and ``GrantCaller`` on an embedded San Mateo (ADR 0014)."""

from __future__ import annotations

import datetime

import pytest

import san_mateo
from conftest import API, API_KEY, open_san, run


def test_a_read_grant_calls_the_provider_for_its_end_user(fake: san_mateo.FakeTransport) -> None:
    async def scenario() -> None:
        san = await open_san(fake)
        made = await san.create_grant("u1", {"acme": "read"}, display_name="agent", expires_in=600)
        assert made.token.startswith(san_mateo.GRANT_TOKEN_PREFIX)
        assert made.grant.integrations == {"acme": "read"}
        assert made.grant.end_user_id == "u1"
        assert made.grant.parent_id is None

        fake.reply("GET", f"{API}/me?limit=1", json={"name": "Ada"})
        caller = san.caller(made.token)
        assert isinstance(caller, san_mateo.ProviderCaller)
        reply = await caller.call("acme", "GET", "/me", params={"limit": "1"})
        assert reply.ok
        assert reply.status == 200
        assert reply.json() == {"name": "Ada"}
        sent = fake.requests()[-1]
        assert sent["url"] == f"{API}/me?limit=1"
        assert ("authorization", f"Bearer {API_KEY}") in sent["headers"]

    run(scenario)


def test_a_read_grant_refuses_a_write(fake: san_mateo.FakeTransport) -> None:
    async def scenario() -> None:
        san = await open_san(fake)
        made = await san.create_grant("u1", {"acme": "read"}, display_name="agent", expires_in=600)
        with pytest.raises(san_mateo.GrantRefused) as info:
            await san.caller(made.token).call("acme", "POST", "/me", json={"name": "Bob"})
        assert info.value.code == "grant_read_only"
        assert info.value.status == 403
        # The refused call did not go out.
        assert fake.requests() == []

    run(scenario)


def test_a_write_grant_sends_the_json_body(fake: san_mateo.FakeTransport) -> None:
    async def scenario() -> None:
        san = await open_san(fake)
        made = await san.create_grant(
            "u1", {"acme": "write"}, display_name="agent", expires_in=datetime.timedelta(minutes=5)
        )
        fake.reply("POST", f"{API}/notes", status=201, body="created")
        reply = await san.caller(made.token).call("acme", "POST", "/notes", json={"text": "hi"})
        assert reply.status == 201
        assert reply.text() == "created"
        sent = fake.requests()[-1]
        assert sent["body"] == b'{"text":"hi"}'
        assert ("content-type", "application/json") in sent["headers"]

    run(scenario)


def test_a_provider_error_status_is_a_response(fake: san_mateo.FakeTransport) -> None:
    async def scenario() -> None:
        san = await open_san(fake)
        made = await san.create_grant("u1", {"acme": "read"}, display_name="agent", expires_in=600)
        fake.reply("GET", f"{API}/missing", status=404, json={"error": "no"}, headers={"x-id": "7"})
        reply = await san.caller(made.token).call("acme", "GET", "/missing")
        assert not reply.ok
        assert reply.status == 404
        assert reply.header("X-Id") == "7"
        assert reply.header("x-none") is None

    run(scenario)


def test_another_end_user_and_a_missing_integration_look_the_same(
    fake: san_mateo.FakeTransport,
) -> None:
    async def scenario() -> None:
        san = await open_san(fake)
        other = await san.create_grant("u2", {"acme": "read"}, display_name="agent", expires_in=600)
        with pytest.raises(san_mateo.GrantRefused) as info:
            await san.caller(other.token).call("acme", "GET", "/me")
        assert info.value.code == "unknown_provider_config"
        mine = await san.create_grant("u1", {"acme": "read"}, display_name="agent", expires_in=600)
        with pytest.raises(san_mateo.GrantRefused) as info:
            await san.caller(mine.token).call("github", "GET", "/me")
        assert info.value.code == "unknown_provider_config"

    run(scenario)


def test_a_child_grant_narrows_and_cannot_widen(fake: san_mateo.FakeTransport) -> None:
    async def scenario() -> None:
        san = await open_san(fake)
        root = await san.create_grant("u1", {"acme": "write"}, display_name="lead", expires_in=600)
        caller = san.caller(root.token)
        child = await caller.narrow(display_name="helper", integrations={"acme": "read"}, max_uses=1)
        assert isinstance(child, san_mateo.GrantCaller)
        assert child.token != root.token

        fake.reply("GET", f"{API}/me", json={})
        assert (await child.call("acme", "GET", "/me")).ok
        with pytest.raises(san_mateo.GrantRefused) as info:
            await child.call("acme", "GET", "/me")
        assert info.value.code == "grant_exhausted"
        assert info.value.status == 429

        # A child that asks for more than its parent gets the parent limit.
        reader = await caller.narrow(integrations={"acme": "read"})
        wider = await reader.narrow(integrations={"acme": "write"})
        with pytest.raises(san_mateo.GrantRefused) as info:
            await wider.call("acme", "POST", "/me")
        assert info.value.code == "grant_read_only"
        with pytest.raises(san_mateo.InvalidInput):
            await reader.narrow(integrations={"github": "read"})

        grants = await san.list_grants()
        assert len(grants) == 4
        kids = [g for g in grants if g.parent_id == root.grant.id]
        assert {g.display_name for g in kids} == {"helper", "lead"}
        assert {g.integrations["acme"] for g in grants} == {"read", "write"}

    run(scenario)


def test_a_revoke_stops_the_grant_and_its_children(fake: san_mateo.FakeTransport) -> None:
    async def scenario() -> None:
        san = await open_san(fake)
        root = await san.create_grant("u1", {"acme": "read"}, display_name="lead", expires_in=600)
        child = await san.caller(root.token).narrow()
        await san.revoke_grant(root.grant.id)
        assert (await san.get_grant(root.grant.id)).revoked_at is not None
        for caller in (san.caller(root.token), child):
            with pytest.raises(san_mateo.GrantRefused) as info:
                await caller.call("acme", "GET", "/me")
            assert info.value.code == "grant_revoked"

    run(scenario)


def test_an_unknown_token_is_refused(fake: san_mateo.FakeTransport) -> None:
    async def scenario() -> None:
        san = await open_san(fake)
        caller = san_mateo.GrantCaller(san, "smg_not_a_real_token")
        with pytest.raises(san_mateo.SanMateoError) as info:
            await caller.call("acme", "GET", "/me")
        assert info.value.status == 401

    run(scenario)


def test_the_call_log_records_each_call_without_the_query(fake: san_mateo.FakeTransport) -> None:
    async def scenario() -> None:
        san = await open_san(fake)
        made = await san.create_grant("u1", {"acme": "read"}, display_name="agent", expires_in=600)
        fake.reply("GET", f"{API}/me?q=secret", json={})
        caller = san.caller(made.token)
        await caller.call("acme", "GET", "/me", params=[("q", "secret")])
        with pytest.raises(san_mateo.GrantRefused):
            await caller.call("acme", "DELETE", "/me")
        calls = await san.grant_calls(made.grant.id)
        assert [(c["method"], c["path"], c["status"]) for c in calls] == [
            ("DELETE", "/me", None),
            ("GET", "/me", 200),
        ]
        assert all(c["grant_id"] == made.grant.id for c in calls)
        assert (await san.get_grant(made.grant.id)).uses == 1

    run(scenario)


@pytest.mark.parametrize(
    ("integrations", "expires_in"),
    [({"acme": "admin"}, 60), ({"acme": "read"}, 0), ({"acme": "read"}, -5), ({"acme": "read"}, float("nan"))],
)
def test_bad_grant_arguments_raise_invalid_input(
    fake: san_mateo.FakeTransport, integrations: dict[str, str], expires_in: float
) -> None:
    async def scenario() -> None:
        san = await open_san(fake)
        with pytest.raises(san_mateo.InvalidInput):
            await san.create_grant("u1", integrations, display_name="agent", expires_in=expires_in)

    run(scenario)


def test_a_bad_grant_id_raises_invalid_input(fake: san_mateo.FakeTransport) -> None:
    async def scenario() -> None:
        san = await open_san(fake)
        with pytest.raises(san_mateo.InvalidInput):
            await san.get_grant("not-a-uuid")
        with pytest.raises(san_mateo.UnknownGrant):
            await san.get_grant("00000000-0000-4000-8000-000000000000")

    run(scenario)


def test_body_and_json_together_are_refused(fake: san_mateo.FakeTransport) -> None:
    async def scenario() -> None:
        san = await open_san(fake)
        made = await san.create_grant("u1", {"acme": "write"}, display_name="agent", expires_in=600)
        with pytest.raises(san_mateo.InvalidInput):
            await san.caller(made.token).call("acme", "POST", "/x", body=b"a", json={})
        with pytest.raises(san_mateo.InvalidInput):
            await san.caller(made.token).call("acme", "GET", "/x", retries=99)

    run(scenario)


def test_reprs_hide_the_tokens(fake: san_mateo.FakeTransport) -> None:
    async def scenario() -> None:
        san = await open_san(fake)
        made = await san.create_grant("u1", {"acme": "read"}, display_name="agent", expires_in=600)
        caller = san.caller(made.token)
        child = await caller.narrow()
        for thing in (made, made.grant, caller, child, san):
            assert made.token not in repr(thing)
            assert child.token not in repr(thing)
            assert API_KEY not in repr(thing)

    run(scenario)


def test_the_goal_and_the_intent_reach_the_log_and_can_be_required(fake: san_mateo.FakeTransport) -> None:
    async def scenario() -> None:
        san = await open_san(fake)
        made = await san.create_grant(
            "u1", {"acme": "read"}, display_name="agent", expires_in=600, require_purpose=True
        )
        assert made.grant.require_purpose
        caller = san.caller(made.token)
        with pytest.raises(san_mateo.GrantRefused) as info:
            await caller.call("acme", "GET", "/me", goal="plan the week")
        assert info.value.code == "grant_no_purpose"
        assert info.value.status == 400
        assert fake.requests() == []

        fake.reply("GET", f"{API}/me", json={})
        reply = await caller.call("acme", "GET", "/me", goal="plan the week", intent="read the profile")
        assert reply.ok
        sent = fake.requests()[-1]
        assert all("plan the week" not in value for _, value in sent["headers"])
        calls = await san.grant_calls(made.grant.id)
        assert [(c["verdict"], c["goal"], c["intent"]) for c in calls] == [
            (0, "plan the week", "read the profile"),
            (7, "plan the week", None),
        ]

        child = await caller.narrow(display_name="helper")
        with pytest.raises(san_mateo.GrantRefused):
            await child.call("acme", "GET", "/me")
        free = await san.create_grant("u1", {"acme": "read"}, display_name="free", expires_in=600)
        assert not free.grant.require_purpose
        strict = await san.caller(free.token).narrow(require_purpose=True)
        with pytest.raises(san_mateo.GrantRefused):
            await strict.call("acme", "GET", "/me")
        with pytest.raises(san_mateo.InvalidInput):
            await san.caller(free.token).call("acme", "GET", "/me", goal="a\nb")

    run(scenario)


def test_a_grant_can_require_dpop_and_name_a_key(fake: san_mateo.FakeTransport) -> None:
    jkt = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"

    async def scenario() -> None:
        san = await open_san(fake)
        bound = await san.create_grant("u1", {"acme": "read"}, display_name="agent", expires_in=600, dpop_jkt=jkt)
        assert bound.grant.require_dpop
        assert bound.grant.dpop_jkt == jkt
        open_grant = await san.create_grant(
            "u1", {"acme": "read"}, display_name="agent", expires_in=600, require_dpop=True
        )
        assert open_grant.grant.require_dpop
        assert open_grant.grant.dpop_jkt is None
        plain = await san.create_grant("u1", {"acme": "read"}, display_name="plain", expires_in=600)
        assert not plain.grant.require_dpop
        with pytest.raises(san_mateo.InvalidInput):
            await san.create_grant("u1", {"acme": "read"}, display_name="bad", expires_in=600, dpop_jkt="short")

        # A child of a bearer grant can require DPoP for a sub-agent key.
        await san.caller(plain.token).narrow(display_name="sub", dpop_jkt=jkt)
        child = next(g for g in await san.list_grants() if g.display_name == "sub")
        assert child.require_dpop
        assert child.dpop_jkt == jkt

    run(scenario)


PDP = "https://pdp.example.com/access/v1/evaluation"


def test_an_authzen_engine_can_refuse_a_grant_call(fake: san_mateo.FakeTransport) -> None:
    async def scenario() -> None:
        san = await open_san(fake, authzen_url=PDP, authzen_token="pdp-token-1")
        made = await san.create_grant("u1", {"acme": "read"}, display_name="agent", expires_in=600)
        caller = san.caller(made.token)

        fake.reply("POST", PDP, json={"decision": False})
        with pytest.raises(san_mateo.GrantRefused) as info:
            await caller.call("acme", "GET", "/me", goal="plan the week", intent="read the profile")
        assert info.value.code == "grant_policy_denied"
        assert info.value.status == 403
        asked = fake.requests()[-1]
        assert asked["url"] == PDP
        assert ("authorization", "Bearer pdp-token-1") in asked["headers"]
        assert all(not r["url"].startswith(API) for r in fake.requests())

        fake.reply("POST", PDP, json={"decision": True})
        fake.reply("GET", f"{API}/me", json={})
        assert (await caller.call("acme", "GET", "/me")).ok

        fake.reply("POST", PDP, status=500, body=b"down")
        with pytest.raises(san_mateo.GrantRefused) as info:
            await caller.call("acme", "GET", "/me")
        assert info.value.code == "grant_policy_unavailable"
        assert info.value.status == 503

        calls = await san.grant_calls(made.grant.id)
        assert [c["verdict"] for c in calls] == [9, 0, 8]

    run(scenario)


def test_an_authzen_token_needs_a_url(fake: san_mateo.FakeTransport) -> None:
    with pytest.raises(san_mateo.InvalidInput):
        run(lambda: open_san(fake, authzen_token="pdp-token-1"))
