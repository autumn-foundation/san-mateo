# san-mateo for Python

San Mateo keeps the OAuth tokens and API keys of your users and calls
provider APIs for them. This package gives a Python agent the parts it
needs: grants that narrow, expire and can be revoked, one caller for an
embedded and a hosted San Mateo, the shared `[san_mateo]` TOML settings,
and an embedded SQLite store.

The package wraps the Rust crates of
[San Mateo](https://github.com/autumn-foundation/san-mateo) with PyO3. One
abi3 wheel for each platform serves CPython 3.10 and later.

```sh
pip install san-mateo
# Before the first release on PyPI, or for the code on main (needs Rust):
# pip install "san-mateo @ git+https://github.com/autumn-foundation/san-mateo#subdirectory=crates/san-mateo-python"
```

## Embedded: grants for an agent

The app opens a San Mateo, makes a grant for one end user, and gives the
agent a caller. The agent never sees a provider token.

Set the two secrets. Keep them in a secret store; the store cannot open
its data without the same `SAN_MATEO_KEY`.

```sh
export SAN_MATEO_SECRET_KEY="$(python -c 'import secrets; print("sk_dev_" + secrets.token_hex(16))')"
export SAN_MATEO_KEY="$(python -c 'import san_mateo; print(san_mateo.generate_key())')"
```

Name the integrations in `agent.toml`:

```toml
[san_mateo]

[[san_mateo.integration]]
key = "github"
provider = "github"

[[san_mateo.integration]]
key = "linear"
provider = "linear"
```

Then run `main.py`. This first run uses a fake network and an imported
token, so it needs no GitHub account. For real calls, remove the
`fake` lines and `transport=fake`, and let the end user connect on the
connect page. Until the end user connects, the grant refuses each call
with `unknown_provider_config`.

```python
import asyncio
import os

import san_mateo


async def main() -> None:
    settings = san_mateo.Settings.load("agent.toml")
    # A fake network for the first run.
    fake = san_mateo.FakeTransport()
    fake.reply("GET", "https://api.github.com/user/repos", json=[{"name": "app"}])
    san = await san_mateo.SanMateo.from_settings(
        settings,
        server_url="http://127.0.0.1:3003",
        secret_key=os.environ["SAN_MATEO_SECRET_KEY"],
        key=os.environ["SAN_MATEO_KEY"],
        sqlite="san-mateo.db",
        transport=fake,
    )
    # The REST API, the connect pages and the OAuth callback.
    server = await san.serve(port=3003)

    # The end user connects GitHub on the connect page. A token that you
    # have already comes in with import_connection.
    await san.import_connection(
        "github", {"type": "OAUTH2", "access_token": "gho_example"}, end_user_id="user-42"
    )
    made = await san.create_grant(
        "user-42",
        {"github": "read", "linear": "write"},
        display_name="triage-agent",
        expires_in=3600,
    )
    caller = san.caller(made.token)
    reply = await caller.call("github", "GET", "/user/repos", params={"per_page": "10"})
    print(reply.status, reply.json())

    # A sub-agent gets a narrower grant: read only, ten calls.
    helper = await caller.narrow(integrations={"github": "read"}, max_uses=10)
    print(await san.grant_calls(made.grant.id))
    await server.stop()


asyncio.run(main())
```

## Hosted: the same agent code

A client of a hosted San Mateo names the remote in the same TOML table.
`RemoteClient` has the same `call`, `narrow` and `token` as `GrantCaller`,
so code that takes a `san_mateo.ProviderCaller` does not change.

```toml
[san_mateo]
remote = { url = "https://sm.example.com", token_env = "SM_GRANT_TOKEN" }

[[san_mateo.integration]]
key = "github"
provider = "github"
```

```python
async def triage(caller: san_mateo.ProviderCaller) -> None:
    issues = await caller.call("github", "GET", "/repos/acme/app/issues")
    ...

client = san_mateo.RemoteClient.from_settings(san_mateo.Settings.load("agent.toml"))
asyncio.run(triage(client))
```

## Errors

A reply of the provider is a `Response`, also with a 4xx or a 5xx status.
A refusal of San Mateo raises a `san_mateo.SanMateoError` with the `code`
and the `status` of the REST API:

| Exception | When |
|---|---|
| `GrantRefused` | The grant refuses the call. `code` tells why. [Each code and what to do](https://github.com/autumn-foundation/san-mateo#when-a-grant-refuses-a-call). |
| `SanMateoError` with the code `approval_pending` | A person must approve the call. It is not a `GrantRefused`. |
| `UnknownGrant` | No grant has this id. |
| `Unauthorized` | A key or a token is wrong. |
| `RefreshExhausted` | The token refresh stopped. The end user must connect again. |
| `UpstreamError` | The provider or the remote gave no HTTP reply. |
| `InvalidInput` | An argument or a setting is wrong. It is also a `ValueError`. |
| `NotFound`, `Forbidden`, `Conflict`, `ProviderError` | The other refusals. |

## Tests of your app

`FakeTransport` is a fake network. Queue a reply for each request, then
read the requests that went out:

```python
fake = san_mateo.FakeTransport()
fake.reply("GET", "https://api.github.com/user", json={"login": "ada"})
san = await san_mateo.SanMateo.open(
    server_url="http://127.0.0.1:3003",
    secret_key="sk_test_0123456789",
    key=san_mateo.generate_key(),
    transport=fake,
)
```

## Notes

- Each method that waits gives an asyncio awaitable. The work runs on a
  tokio runtime, without the GIL.
- A repr never shows a token. Read `token` only to hand it on.
- A secret never sits in the TOML file. A `*_env` key names the variable
  that holds it.
- Not in this package yet: syncs and actions, the Postgres store and MCP
  sign-in. Use the Rust crates or the server for those.

Apache-2.0. See [ADR 0019](https://github.com/autumn-foundation/san-mateo/blob/main/docs/adr/0019-python-bindings.md).
