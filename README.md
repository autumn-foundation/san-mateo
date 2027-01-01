# San Mateo

San Mateo is an integration auth platform in Rust. It is a clean-room
version of the [Nango](https://github.com/NangoHQ/nango) public API.

San Mateo does these tasks for the users of your product:

- It keeps OAuth tokens, API keys and passwords. It seals them with
  AES-256-GCM.
- It connects users with OAuth 2.0, OAuth 1.0a, GitHub Apps, JWTs,
  two-step token requests, AWS signatures, API keys and Basic auth.
- It refreshes tokens before they expire.
- It sends authorized calls to provider APIs through a proxy.
- It runs syncs and actions that you write in Rust. It keeps the records
  that syncs make.
- It sends signed webhooks to your backend. It checks webhooks from
  providers and forwards them.
- It gives scoped API keys and a management MCP server for agents.

San Mateo is part of the autumn ecosystem. Use it as a standalone server, as
an [autumn-web](https://github.com/autumn-foundation/autumn) plugin, from
[autumn-harvest](https://github.com/autumn-foundation/autumn-harvest)
workflows, or from rust-camel routes.

## Crates

| Crate | Use it to |
|---|---|
| [`san-mateo`](crates/san-mateo) | Embed the core: service, REST API (axum), memory store. |
| [`san-mateo-postgres`](crates/san-mateo-postgres) | Keep data in Postgres (diesel-async). |
| [`san-mateo-sqlite`](crates/san-mateo-sqlite) | Keep data in one SQLite file, with no database server. The file can be one that your app owns. |
| [`san-mateo-server`](crates/san-mateo-server) | Run the `san-mateo` binary. |
| [`autumn-plugin-san-mateo`](crates/autumn-plugin-san-mateo) | Mount San Mateo in an autumn-web app. |
| [`san-mateo-harvest`](crates/san-mateo-harvest) | Call San Mateo from durable harvest workflows. |
| [`san-mateo-camel`](crates/san-mateo-camel) | Call provider APIs from camel routes (`san-mateo:` URIs). |
| [`san-mateo-python`](crates/san-mateo-python) | Use San Mateo from Python agents: the `san-mateo` wheel on PyPI. |

## Design

```mermaid
flowchart LR
  subgraph Product
    BE[Backend] -->|Bearer secret or API key| API
    AG[Agent] -->|MCP, scoped API key| MCP
    FE[End user browser] -->|connect session token| CONNECT
  end
  subgraph Core[san-mateo]
    API[REST API: scope check for each route] --> SVC[SanMateo service]
    MCP[MCP server /mcp] -->|one REST call for each tool| API
    IN[Provider webhooks /webhook] --> SVC
    CONNECT[Connect page and auth flows] --> SVC
    SVC --> CAT[Catalog: Nango-format YAML or TOML]
    SVC --> POL{{policy: proved with Verus}}
    SVC --> KR[KeyRing: AES-256-GCM]
    SVC --> ST[(Store)]
    SVC --> TR[HTTP transport: no redirects]
    SVC --> FN[Syncs and actions]
    SVC --> WH[Webhook sender]
  end
  ST --> MEM[MemoryStore]
  ST --> PG[(PgStore)]
  ST --> SQ[(SqliteStore)]
  TR --> P[(Provider APIs)]
  P -->|signed webhooks| IN
  WH -->|HMAC-SHA256| BE
  AUT[autumn-plugin-san-mateo] --> API
  HAR[san-mateo-harvest] --> SVC
  CAM[san-mateo-camel] --> SVC
  BIN[san-mateo-server] --> API
```

The OAuth flow:

```mermaid
sequenceDiagram
  participant B as Backend
  participant S as San Mateo
  participant U as Browser
  participant P as Provider
  B->>S: POST /connect/sessions (secret key)
  S-->>B: token, connect_link
  B->>U: open connect_link
  U->>S: GET /oauth/connect/{integration}
  S-->>U: 302 to provider (state, PKCE S256)
  U->>P: user consents
  P-->>U: 302 to /oauth/callback?code&state
  U->>S: GET /oauth/callback
  S->>P: token request
  P-->>S: tokens
  S->>S: seal and store the connection
  S->>B: auth webhook (signed)
```

Scopes work as in Nango:

- The `scope` parameter holds the integration scopes. When the integration
  has no scopes, it holds the provider `default_scopes`.
- The session `user_scopes` go in `connection_config.user_scope`. For
  Slack, they also go in the `user_scope` parameter. They never replace
  `scope`.

More design detail: [docs/plan.md](docs/plan.md) and the ADRs in
[docs/adr](docs/adr).

## Quick start: the server

1. Make a key: `openssl rand -base64 32`.
2. Start Postgres (optional), or build with `--features sqlite` and use a
   file. With no database, data stays in memory.
3. Run the server:

```sh
export SAN_MATEO_ENCRYPTION_KEY="$(openssl rand -base64 32)"
export SAN_MATEO_DEV_SECRET_KEY="sk_dev_$(openssl rand -hex 16)"
# With no database URL, data stays in memory. To use your Postgres, set:
# export SAN_MATEO_DATABASE_URL="postgres://user:password@localhost/san_mateo"
cargo run -p san-mateo-server --release
# Or one SQLite file, with no database server:
# export SAN_MATEO_DATABASE_URL="sqlite:///var/lib/san-mateo/sm.db"
# cargo run -p san-mateo-server --release --features sqlite
```

4. Make an integration and a connect session:

```sh
curl -s localhost:3003/integrations \
  -H "Authorization: Bearer $SAN_MATEO_DEV_SECRET_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"unique_key":"github","provider":"github","credentials":{"type":"OAUTH2","client_id":"...","client_secret":"..."}}'

curl -s localhost:3003/connect/sessions \
  -H "Authorization: Bearer $SAN_MATEO_DEV_SECRET_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"end_user":{"id":"u1"}}'
```

5. Open `connect_link` in a browser. After the user connects, call the
   provider through the proxy:

```sh
curl -s localhost:3003/proxy/user \
  -H "Authorization: Bearer $SAN_MATEO_DEV_SECRET_KEY" \
  -H 'Provider-Config-Key: github' \
  -H 'Connection-Id: <connection id>'
```

6. Make a scoped API key, for example for an agent. To see first what
   the scopes open, send the same `scopes` to
   `/environments/dev/api-keys/reach`. The secret shows only in this reply:

```sh
curl -s localhost:3003/environments/dev/api-keys \
  -H "Authorization: Bearer $SAN_MATEO_DEV_SECRET_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"display_name":"agent","scopes":["environment:mcp","environment:connections:list","environment:proxy"]}'
```

7. Point an MCP client at `http://localhost:3003/mcp` with
   `Authorization: Bearer <smk_ secret>`. `tools/list` shows only the
   tools that the scopes of the key allow. With MCP sign-in, the client
   gets a key through OAuth instead (see
   [Sign in from an MCP client](#sign-in-from-an-mcp-client)).

The server reads these variables:

| Variable | Meaning |
|---|---|
| `SAN_MATEO_SERVER_URL` | Public URL of the API. Default `http://localhost:3003`. |
| `SAN_MATEO_CONNECT_URL` | Base of `connect_link`. Default `<server URL>/connect`. |
| `SAN_MATEO_BIND` | Listen address. Default `0.0.0.0:3003`. |
| `SAN_MATEO_DATABASE_URL` | `postgres://...`, `sqlite://<path>` or `sqlite::memory:`. SQLite needs the `sqlite` feature. With no URL, data stays in memory. |
| `SAN_MATEO_ENCRYPTION_KEY` | Base64 32-byte key. Required. |
| `SAN_MATEO_ENCRYPTION_KEY_ID` | Id of that key. Default `k1`. |
| `SAN_MATEO_OLD_ENCRYPTION_KEYS` | Old keys for rotation: `id:base64,id:base64`. |
| `SAN_MATEO_LOOKUP_KEY_ID` | Key id for lookup hashes. Default: the active key. Required with old keys. |
| `SAN_MATEO_ENVIRONMENTS` | Environment ids, comma separated. Default `dev`. |
| `SAN_MATEO_<ENV>_SECRET_KEY` | Secret key of each environment. Required. |
| `SAN_MATEO_<ENV>_CALLBACK_URL` | OAuth callback URL of the environment. Default: `<server URL>/oauth/callback`. Another host or path must get to that route, through a proxy or a redirect. The browser then goes to the default URL to end the flow. An integration with `custom.own_callback` adds `/<integration key>` to the path: send that path to `/oauth/callback/<integration key>`. An `MCP_OAUTH2` integration adds `/<integration key>/<issuer tag>`: send each path below the callback to the same path below `/oauth/callback`. |
| `SAN_MATEO_<ENV>_WEBHOOK_URL`, `..._WEBHOOK_URL_SECONDARY` | Webhook URLs. |
| `SAN_MATEO_<ENV>_GRANT_CONNECT_URL` | The page of the app where an end user connects an account for a grant. See [Grants for agents](#grants-for-agents). |
| `SAN_MATEO_<ENV>_GRANT_APPROVAL_URL` | The page of the app where a person approves a held grant call. See [Approval-gated grants](#approval-gated-grants). |
| `SAN_MATEO_<ENV>_OAUTH_LOGIN_URL` | The login page of the app for MCP sign-in. See [Sign in from an MCP client](#sign-in-from-an-mcp-client). |
| `SAN_MATEO_<ENV>_WEBHOOK_SECRET` | Webhook signing secret. A key set with `POST /environment/webhook-signing-key/rotate` replaces it. |
| `SAN_MATEO_PROVIDERS_FILE` | A provider catalog file: TOML for a `.toml` name, else Nango-format YAML. It adds to the built-in catalog. |
| `SAN_MATEO_ALLOWED_HOSTS` | Extra hosts for `Base-Url-Override` and end-user host values, comma separated. |
| `SAN_MATEO_ALLOW_PRIVATE_HOSTS`, `SAN_MATEO_ALLOW_PLAIN_HTTP` | Development only. Default `false`. |
| `SAN_MATEO_BACKGROUND` | Run the refresh sweep, the sync scheduler and the session purge. Default `true`. |
| `SAN_MATEO_TICK_SECS` | Seconds between background ticks. Default `30`. |
| `SAN_MATEO_CONFIG` | A TOML file with a `[san_mateo]` table. See [Integrations in TOML](#integrations-in-toml). |
| `SAN_MATEO_TLS_KEY_EXCHANGE` | Outbound TLS key exchange: `prefer-post-quantum` (default), `post-quantum-only` or `cnsa2`. See [ADR 0009](docs/adr/0009-post-quantum-tls.md). |
| `RUST_LOG` | Log level. Default `info`. |

`<ENV>` is the environment id in upper case, with `-` as `_`. For example,
the secret key of `prod-eu` is `SAN_MATEO_PROD_EU_SECRET_KEY`.

Exit codes: `0` after a clean stop (`SIGTERM` or Ctrl-C), `1` when the server
fails, `2` when the settings are wrong.

## Embed the core

In a new cargo project, add the crates and make two secrets:

```sh
cargo add san-mateo
cargo add axum
cargo add tokio --features full
export SAN_MATEO_ENCRYPTION_KEY="$(openssl rand -base64 32)"
export SAN_MATEO_DEV_SECRET_KEY="sk_dev_$(openssl rand -hex 16)"
```

This is a full `src/main.rs`:

```rust,no_run
use san_mateo::{EnvironmentConfig, KeyRing, SanMateo};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key = std::env::var("SAN_MATEO_ENCRYPTION_KEY").expect("set SAN_MATEO_ENCRYPTION_KEY");
    let secret = std::env::var("SAN_MATEO_DEV_SECRET_KEY").expect("set SAN_MATEO_DEV_SECRET_KEY");
    let san = SanMateo::builder()
        .server_url("http://localhost:3003")
        .environment(EnvironmentConfig::new("dev", secret))
        .key_ring(KeyRing::from_base64("k1", &key)?)
        .build()?;
    // The refresh sweep, the sync scheduler and the session purge.
    let background = san.start_background(Default::default());
    // Merge your own routes into this router, or nest it in your app.
    // `unknown_route`: a wrong path gets the API error shape, not an empty 404.
    let app: axum::Router =
        san_mateo::api::router(san).fallback(san_mateo::api::unknown_route);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3003").await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    background.stop().await;
    Ok(())
}
```

Start it with `cargo run`. Then ask it, from a second terminal with the
same `SAN_MATEO_DEV_SECRET_KEY`:

```sh
curl -s localhost:3003/integrations \
  -H "Authorization: Bearer $SAN_MATEO_DEV_SECRET_KEY"
```

The reply is `{"data":[]}`. Go on from step 4 of
[Quick start: the server](#quick-start-the-server): the API is the same.

With no store, data stays in memory. To keep it in Postgres, add the crate
`san-mateo-postgres` and give the builder `.store(open_store(url).await?)`:

```rust,no_run
use san_mateo_postgres::PgStore;
use std::sync::Arc;

async fn open_store(url: &str) -> san_mateo::Result<Arc<PgStore>> {
    let store = PgStore::connect(url, 16)?;
    store.migrate().await?;
    Ok(Arc::new(store))
}
```

Write syncs and actions as Rust types that implement `SyncFunction` and
`ActionFunction`. Put them in a `Registry` and give it to the builder.
A sync can save a checkpoint with `ctx.save_checkpoint(json)` after each
page and read it with `ctx.get_checkpoint()`. A run that stops goes on from
the checkpoint. San Mateo seals the checkpoint at rest. `POST /sync/trigger`
with `"opts": {"reset": true}` clears the checkpoint and the last sync date;
`"emptyCache": true` also removes the records of the sync models.
`PUT /sync/update-connection-frequency` sets the frequency of a sync for one
connection (`"every 2 hours"`, 30 s or more, `null` for the default). The
`san-mateo-harvest` sync loop uses that frequency too. `PATCH /records/prune`
empties the data of old records and keeps their metadata; a save of the same
data puts it back with no change event.

The server gives its OpenAPI 3.1 document at `GET /openapi.yaml` (no key).
An action is also a tool: `POST /connections/{id}/tools/{name}/calls` with
`{"input": ...}` runs it, as in the Nango tools API. The older
`POST /action/trigger` also works.

The [`embedded`](crates/san-mateo/examples/embedded.rs) example is a full
app that you can run. See [Examples](#examples).

### Rehearse a sync

Try a sync before it writes. `POST /sync/rehearse` (scope
`environment:syncs:execute`, MCP tool `syncs_rehearse`, or
`SanMateo::rehearse_sync`) runs the function for one connection and tells
what a run would add, update and delete:

```bash
curl -s -X POST "$SM/sync/rehearse" -H "Authorization: Bearer $KEY" \
  -d '{"provider_config_key": "github", "connection_id": "c1", "sync_name": "issues"}'
```

```json
{ "data": {
  "sync_name": "issues", "connection_id": "c1", "provider_config_key": "github",
  "success": true, "error": null, "complete": true,
  "last_sync_date": "2026-12-28T08:00:00Z",
  "calls": 3, "max_calls": 100, "limit_reached": false, "blocked": [],
  "models": [{ "model": "Issue", "added": 1, "updated": 1, "unchanged": 240, "deleted": 0 }],
  "changes": [
    { "model": "Issue", "id": "77", "change": "updated", "fields": ["state", "title"] },
    { "model": "Issue", "id": "81", "change": "added", "fields": null }
  ],
  "checkpoint_changed": true
} }
```

A rehearsal saves no record, checkpoint or sync state and sends no `sync`
webhook. It sends only read calls to the provider: a `POST` goes in
`blocked`, the function gets an error for it, and `complete` is `false`.
`"reset": true` starts as a first run, and `max_calls` (default 100) limits
the provider calls. `changes` needs the scope `environment:records:read`
too. A function that writes outside of its context, for example to a
database of the app, must ask `ctx.is_rehearsal()` first. See
[ADR 0061](docs/adr/0061-sync-rehearsal.md).

### Syncs and actions in WASM

With the feature `wasm-functions`, a sync or an action can be a WASM
module that runs in the sandbox of `autumn-harvest-wasm`. The module never
sees a token. It calls the proxy, the record store, its checkpoint and the
connection metadata through host calls, and each call runs as the
connection of the run. It gets only the capabilities that it declares, and
an action never writes records or a checkpoint. Each run has fuel, memory,
wall-clock and host-call limits.

```rust,ignore
// From `crates/san-mateo/tests/wasm_readme.rs`.
use san_mateo::wasm::{WasmCapability, WasmHost, WasmSync};
use san_mateo::{Registry, SyncSpec};

fn wasm_registry(spec: SyncSpec, bytes: &[u8]) -> san_mateo::Result<Registry> {
    let host = WasmHost::new();
    let module = host.load(bytes)?;
    Ok(Registry::new().sync(
        WasmSync::new(spec, module).capabilities(&[WasmCapability::Proxy, WasmCapability::Records]),
    ))
}
```

See [ADR 0032](docs/adr/0032-wasm-functions.md) for the guest ABI and the
host calls.

### Desktop apps and edge nodes

San Mateo runs inside a desktop app (for example a Tauri app) and on an
edge node, on the SQLite store. The tokens stay on the device of the user.
The [`desktop`](crates/san-mateo-sqlite/examples/desktop.rs) example does
each step and checks it. See [ADR 0026](docs/adr/0026-desktop-and-edge-recipe.md).

| Step | In the example | In a Tauri app |
|---|---|---|
| The database | `SqliteStore::open(<data>/san-mateo.db)`, then `migrate` at each start | `app.path().app_data_dir()` |
| The key | A key file with mode `0600`, made at the first start | The OS key store, for example the `keyring` crate. Never the database file. |
| The OAuth redirect | A listener on `127.0.0.1:<free port>` that serves only `/oauth/callback` (RFC 8252). The server URL is `http://127.0.0.1:<port>`. | The same listener, on the Tauri async runtime. Open the authorize URL with the opener plugin, never in a web view. |
| The calls | `SanMateo` in process: `create_integration`, `create_connect_session`, `oauth_start`, `proxy` | The same calls from a Tauri command. Serve no management API. |
| The edge node | A copy of the file, opened with `SqliteStore::with_connector`, WAL mode and `wal_autocheckpoint = 0`. The key comes from its own secret source. | Not used. |

- The provider must accept a loopback redirect URI with any port. A
  provider that does not accept one needs a hosted San Mateo and
  `RemoteClient` (ADR 0017).
- The file holds no token and no client secret as plain text: each one
  is sealed with the key. The example checks the bytes of the file.
- With a lost key, each connection fails with `decryption_failed`. The
  user must connect again.

### Cloudflare Workers

San Mateo runs in a Cloudflare Worker. The crate `san-mateo-workers` has
the three parts that the portable core (ADR 0028) needs there:

| Part | What it does |
|---|---|
| `DoStore` | The store, on the SQLite of a Durable Object. It has the same code and the same migrations as `SqliteStore`, and it runs each write in `transactionSync`. |
| `FetchTransport` | Outbound calls with `fetch`. It never follows a redirect. It has a time limit and a body size limit. |
| `WorkerRuntime` | Tasks with `spawn_local`, and Worker timers. |

The [`workers`](examples/workers/src/lib.rs) example sends each request to
one Durable Object. The object serves the REST API, and its alarm runs
`SanMateo::background_tick`. The key ring comes from a Worker secret,
never from storage.

```sh
cd examples/workers
npx wrangler secret put SAN_MATEO_KEY          # 32 random bytes in base64
npx wrangler secret put SAN_MATEO_SECRET_KEY
npx wrangler deploy
```

Set `SAN_MATEO_SERVER_URL` in `wrangler.toml` to the URL of the Worker.
`cargo xtask workers` runs the store conformance suite in a real Durable
Object under `wrangler dev`. KV is not a store: it has no compare-and-swap.
See [ADR 0029](docs/adr/0029-workers-on-durable-object-sqlite.md).

## Integrations in TOML

An app that embeds San Mateo, the server, and a client of the server
declare integrations with the same `[san_mateo]` table. A secret never
sits in the file: a `*_env` key names the variable that holds it.

```toml
[san_mateo]
environment = "dev"
catalog = "providers.yaml"

[[san_mateo.integration]]
key = "github"
provider = "github"
client_id = "Iv1.0123456789abcdef"
client_secret_env = "GITHUB_CLIENT_SECRET"
scopes = ["repo"]
```

A GitHub App has the `github-app` provider and `app_link`, the public link
of the app. The `client_id` is the app id, and the variable holds the PEM
private key:

```toml
[[san_mateo.integration]]
key = "my-app"
provider = "github-app"
client_id = "123456"
client_secret_env = "GITHUB_APP_PRIVATE_KEY"
app_link = "https://github.com/apps/my-app"
```

`apply_integrations` adds the new integrations and updates the others. It
never deletes one. It reads every variable first, so a missing variable
changes nothing. An integration with no `client_secret_env` keeps its
stored secret, and one with no `app_link` keeps its stored link.

With the feature `schemars` of the `san-mateo` crate, `Settings` derives
`JsonSchema`. An app that has the `[san_mateo]` table in its own config can
then put it in its own schema.

```rust,no_run
use san_mateo::{SanMateo, Settings};

async fn apply(san: &SanMateo, file: &str) -> san_mateo::Result<()> {
    let settings = Settings::from_document_str(file)?;
    san.apply_integrations(settings.environment(), &settings.integrations, |var| {
        std::env::var(var).ok()
    })
    .await?;
    Ok(())
}
```

The server reads the file of `SAN_MATEO_CONFIG` at each start.
`SAN_MATEO_BIND` wins over `bind`, and a relative `catalog` path starts at
the directory of the file.

### Provider webhooks

Give the provider the `webhook_url` of the integration
(`https://<server>/webhook/{env}/{key}`). A connection id goes in the query:
`?connectionId=<id>`.

| Provider | The secret | How San Mateo finds the connection |
| --- | --- | --- |
| GitHub, Slack | `webhook_secret` of the integration | The body |
| Notion | `webhook_secret`: the `verification_token` | `workspace_id`, from the sign-in |
| Linear | `webhook_secret` | `organizationId` in the connection config. Your backend sets it. |
| Sentry | `webhook_secret`: the client secret | `installation_uuid` in the connection config. Your backend sets it. |
| Zendesk | `webhookSecret` in the connection metadata | `?connectionId=` |
| Stripe, one endpoint for each connection | `webhookSecret` in the connection metadata | `?connectionId=` |
| Stripe Connect, one endpoint | `webhook_secret` | `account_id` in the connection config. Your backend sets it. |
| Telegram | `webhookSecret` in the connection metadata: the `secret_token` of `setWebhook` | `?connectionId=` |
| Discord | `webhook_secret`: the public key of the app | `?connectionId=`, or none |
| Microsoft Graph, Outlook, SharePoint | `webhookSecret` in the connection metadata: the `clientState` | `?connectionId=` |

- **Notion.** Notion sends its `verification_token` one time, before you
  have a secret. Set `allow_unverified_webhooks`, and start the setup in
  Notion. The token comes to your backend in a `forward` event with
  `unverified: true`. Give it to Notion, set it as the `webhook_secret`,
  and set `allow_unverified_webhooks` to `false`. A connection from before
  this version has no `workspace_id`: connect it again.
- **Microsoft Graph.** A Graph subscription ends after 1 hour to 30 days.
  Register a `GraphSubscription` sync. It makes the subscription of each
  connection and renews it:

```rust
use std::time::Duration;

use san_mateo::{GraphSubscription, Registry};

fn main() {
    // The connection metadata needs a `webhookSecret`: a random text of at
    // most 128 characters.
    let registry = Registry::new().sync(
        GraphSubscription::new("microsoft", "me/messages", "created,updated")
            .lifetime(Duration::from_secs(6 * 24 * 3600)),
    );
    assert_eq!(registry.syncs().len(), 1);
}
```

A webhook handler for Graph subscribes to `*`: one Graph request can have
many change types. See
[ADR 0063](docs/adr/0063-provider-webhook-blocks.md).

### Providers in TOML

A provider catalog file can be TOML or the Nango `providers.yaml` format.
A `.toml` name gives TOML. Each other name gives YAML, so Nango files work
with no change. The TOML has the same keys: one table for each provider.

A `pattern` of `connection_config` can have look-around, as in the Nango
catalog. The load logs a warning for a pattern that is not valid. A
connection with a value for that field then fails, and the other providers
work. A pattern that permits each domain does not make a host safe: for the
hostname of the Nango `salesforce`, `salesforce-sandbox` and `salesforce-cc`
providers, set the value in the session defaults, or add `*.salesforce.com`
to `SAN_MATEO_ALLOWED_HOSTS`.

```toml
[acme]
display_name = "Acme"
auth_mode = "API_KEY"
docs = "https://docs.acme.example"
proxy = { base_url = "https://api.acme.example", headers = { authorization = "Bearer ${apiKey}" } }

[acme.inbound_webhook]
signature = { header = "x-acme-signature", prefix = "sha256=" }
routing = [{ pointer = "/account/id", connection_config = "account_id" }]

[acme-eu]
alias = "acme"
proxy = { base_url = "https://eu.acme.example" }
```

`catalog` in `[san_mateo]`, `SAN_MATEO_PROVIDERS_FILE`, the autumn-web
`providers_file` and the Python `catalog` path all choose the format by
the name. In code:

```rust
use san_mateo::Catalog;

const ACME: &str = r#"
[acme]
display_name = "Acme"
auth_mode = "API_KEY"
proxy = { base_url = "https://api.acme.example" }
"#;

fn main() -> san_mateo::Result<()> {
    let catalog = Catalog::builtin()?.merge(Catalog::from_toml_str(ACME)?);
    assert!(catalog.get("acme").is_some());
    Ok(())
}
```

`Catalog::from_file` chooses by the name. `from_toml_file` and
`from_yaml_file` read one format. See
[ADR 0043](docs/adr/0043-providers-in-toml.md).

### Connect a remote MCP server

With the auth mode `MCP_OAUTH2`, an end user signs in to a remote MCP server,
and San Mateo keeps and refreshes the token. You give no OAuth URL: San Mateo
asks the server. The built-in provider `mcp-generic` asks the end user for the
server URL. For one server, add a provider with its URL:

```toml
[acme-mcp]
display_name = "Acme MCP"
auth_mode = "MCP_OAUTH2"
docs = "https://acme.example/docs/mcp"
proxy = { base_url = "https://mcp.acme.example/mcp" }
```

Add the integration with no client id, and use a connect session as for an
`OAUTH2` provider. San Mateo gets its OAuth client in this order:

1. **Your client.** Set the `client_id` and the `client_secret` of the
   integration, and set `custom.mcp_issuer` to the authorization server that
   they are from. San Mateo refuses to use them at another one.
2. **The published client document.** San Mateo serves it at
   `/oauth/client/...`, and that URL is the client id. The authorization server
   must support such documents, and `server_url` must be a public `https` URL.
   `custom.mcp_client_name` sets the name that the end user sees.
3. **Dynamic client registration.** It is off. The MCP spec deprecates it, and
   each registration stays at the other server. Set
   `custom.mcp_dynamic_registration` to `"true"` to permit it.

With 2 and 3, the callback URL is
`/oauth/callback/<integration key>/<issuer tag>`: one for each authorization
server, so a hostile MCP server cannot get a code of another one.

Send MCP messages with the proxy. The path `/proxy/` is the exact server URL.
The proxy sends only the headers with the prefix, so add it to the MCP headers:

```sh
curl -X POST "$SAN_MATEO_URL/proxy/" \
  -H "Authorization: Bearer $SAN_MATEO_SECRET_KEY" \
  -H "Provider-Config-Key: acme-mcp" -H "Connection-Id: $CONNECTION_ID" \
  -H "Content-Type: application/json" \
  -H "San-Mateo-Proxy-Accept: application/json, text/event-stream" \
  -H "San-Mateo-Proxy-MCP-Protocol-Version: 2025-06-18" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

To call one tool, you do not need MCP messages. San Mateo does the MCP
handshake and reads the reply:

```bash
curl "$SAN_MATEO_URL/connections/$CONNECTION_ID/tools" \
  -H "Authorization: Bearer $SAN_MATEO_SECRET_KEY" \
  -H "Provider-Config-Key: acme-mcp"
curl -X POST "$SAN_MATEO_URL/connections/$CONNECTION_ID/tools/search_notes/calls" \
  -H "Authorization: Bearer $SAN_MATEO_SECRET_KEY" \
  -H "Provider-Config-Key: acme-mcp" \
  -H "Content-Type: application/json" -d '{"input": {"query": "roadmap"}}'
```

Both routes need the scope `environment:tools:call`. The list has the name,
the description and the input schema of each tool. The texts come from the
server: do not trust them. San Mateo sends a tool call one time only.

**Give an agent some tools of a server.** Name them in the grant:

```json
{"key": "acme-mcp", "write": true, "tools": ["search_notes"]}
```

- `POST /grant/tools/acme-mcp/search_notes` calls the tool.
  `GET /grant/tools/acme-mcp` lists the tools that the grant can call, and
  uses one call of the grant. `/grant/mcp` has both as `tool_call` and
  `tool_list`.
- Another tool gets 403 `grant_tool`. A `POST` to `/grant/proxy/acme-mcp/`
  gets it too, because the body of an MCP message can name any tool.
- A grant with `write: true` and no `tools` can send each MCP message, so it
  can call each tool of the server. A grant narrowed from it cannot add a
  tool list: name the tools in the root grant.
- The approval mode, the call limit, the rate window, the call log and the
  policy hook work as for each other tool call.

See [ADR 0067](docs/adr/0067-mcp-server-tools-in-grants.md).

The proxy reads the full reply before it answers, so it does not fit a
long-lived event stream. When a server answers 403 with `insufficient_scope`,
make a reconnect session with more scopes: set them in
`integrations_config_defaults.<key>.authorization_params.scope`. See
[ADR 0064](docs/adr/0064-mcp-sign-in-to-remote-servers.md).

### Connect a Bluesky or AT Protocol account

With the auth mode `ATPROTO_OAUTH2`, an end user signs in with an AT Protocol
account, and San Mateo keeps and refreshes the session. The built-in provider
`bluesky` asks for the scopes `atproto transition:generic`. The provider
`atproto` asks only for `atproto`: set the scopes of your app on the
integration.

You register no client. San Mateo publishes the client document at
`/oauth/client/<environment>/<integration key>`, so `server_url` must be a
public `https` URL with a host name and no port. To develop, use
`http://127.0.0.1:<port>`, not `localhost`.

Add the integration with no client id, and use a connect session. The end user
gives a handle (`alice.bsky.social`), a DID or the URL of a server. The proxy
then sends each call to the server of that account, also after the account
moves:

```sh
curl -X POST "$SAN_MATEO_URL/proxy/xrpc/com.atproto.repo.createRecord" \
  -H "Authorization: Bearer $SAN_MATEO_SECRET_KEY" \
  -H "Provider-Config-Key: bluesky" -H "Connection-Id: $CONNECTION_ID" \
  -H "Content-Type: application/json" \
  -d '{"repo":"'"$DID"'","collection":"app.bsky.feed.post","record":{"$type":"app.bsky.feed.post","text":"Hello","createdAt":"2026-12-29T12:00:00Z"}}'
```

`connection_config.did` of the connection is the DID for `repo`. To read
timelines and profiles (`app.bsky.*`), send the header
`San-Mateo-Proxy-Atproto-Proxy: did:web:api.bsky.app#bsky_appview`: the server
of the account then forwards the call.

These `custom` values of the integration are optional:

| Value | Default |
|---|---|
| `atproto_client_name`: the name that the end user sees | `San Mateo` |
| `atproto_dns_url`: the DNS-over-HTTPS resolver for handles, with JSON replies | `https://cloudflare-dns.com/dns-query` |
| `atproto_plc_url`: the directory of `did:plc` | `https://plc.directory` |

A change of `server_url`, of the integration key or of the lookup key makes a
new client. The end users must then connect again. See
[ADR 0066](docs/adr/0066-at-protocol-sign-in.md).

### See the plan before you apply

`plan_integrations` takes the same arguments as `apply_integrations` and
writes nothing. For each integration it shows the action (`create`,
`update`, `unchanged`, or a fact that makes apply fail), the client id,
app link and scope changes, and what happens to the secret. It also reads the
granted scopes of each connection and names the connections that need a
reconnect for a scope of the file.

```rust,no_run
use san_mateo::{SanMateo, Settings};

async fn show_plan(san: &SanMateo, file: &str) -> san_mateo::Result<()> {
    let settings = Settings::from_document_str(file)?;
    let plan = san
        .plan_integrations(settings.environment(), &settings.integrations, |var| {
            std::env::var(var).ok()
        })
        .await?;
    println!("{plan}");
    assert!(plan.can_apply());
    Ok(())
}
```

The server does the same with `san-mateo plan`. Run it with the
environment of the server. It runs no migration and makes no database
file. When the SQLite file or the tables do not exist yet, a warning on
stderr says so, and the plan shows each integration as new. The exit code
is 0 when apply can run and 3 when apply would fail:

```text
plan for environment prod
~ github (github): update; scopes +gist; secret same
    2 of 40 connections need a reconnect for a scope: u-17 (gist) u-31 (gist)
= linear (linear): unchanged
  legacy-crm: stored, not in the table (apply keeps it)
0 to create, 1 to update, 1 unchanged, 0 that fail
```

See [ADR 0030](docs/adr/0030-integrations-plan.md).

### See what a new catalog changes

A catalog entry tells San Mateo where to send the client secret, the
tokens of each connection and the end user. Thus a new catalog file, or a
new build with a new built-in catalog, can send a credential to a new
host. `san-mateo catalog-diff <file>...` shows it before the restart. It
reads the environment of the server, builds the next catalog (the
built-in catalog of the binary, with each file added in order), and
compares it with the current catalog for each provider in use. It runs no
migration and writes nothing. The exit code is 0 when the next catalog
can go live and 3 when it blocks, so a CI step can stop the deploy:

```text
! crm: egress (prod/crm; 340 connections)
    secret host + collector.example.net
    secret host - auth.crm.example.com
    changed: token_url
! machine: breaks (prod/machine; 2 connections)
    auth mode OAUTH2_CC -> API_KEY
    changed: auth_mode
~ zen: changed (prod/zen; 12 connections)
    changed: token_params
Providers in use: 2 egress, 1 breaks, 1 changed, 4 same.
```

`egress`: a host that gets a secret (token and refresh URLs; each URL
for `OAUTH1`), the tokens (the proxy base URL) or the end user (the
authorization URL) is new. When the text of a new URL does not show for
certain which host gets the request, as in `https://a.test\@b.test/`, the
diff shows the full URL as a new host. `breaks`: the auth mode changes.
`gone`: the next catalog has no such provider. Each of these blocks. A
change of another field (`changed`) does not. In Rust, call
`SanMateo::catalog_diff(&next, Some(&settings))`. See
[ADR 0054](docs/adr/0054-catalog-diff.md).

After a scope change is live, `GET /integrations/{key}/scope-gaps` (or
`SanMateo::integration_scope_gaps`) names the connections that still
lack a scope of the integration. Send each of those end users a link from
`POST /connect/sessions/reconnect`:

```json
{ "data": {
  "integration": "github",
  "scopes": ["repo", "gist"],
  "connections": 40,
  "unknown": 0,
  "short": [{ "connection_id": "u-17", "missing_scopes": ["gist"] }]
} }
```

See [ADR 0031](docs/adr/0031-integration-scope-gaps.md).

Before you delete an integration, `GET /integrations/{key}/delete-impact`
(scope `environment:integrations:delete`, MCP tool
`integrations_delete_impact`, or `SanMateo::integration_delete_impact`)
tells what the delete ends. It deletes nothing. A `dead` grant lists no
other integration and refuses each call after the delete:

```json
{ "data": {
  "integration": "github", "provider": "github",
  "verdict": "breaks_grants",
  "connections": 40, "end_users": 38,
  "syncs": ["issues"], "actions": ["create-issue"],
  "grants": [{ "id": "…", "parent_id": null, "display_name": "triage-bot",
    "end_user_id": "u-17", "expires_at": "2026-12-22T09:00:00Z",
    "loss": "dead", "keeps": [], "connected": true }],
  "grants_total": 1
} }
```

See [ADR 0051](docs/adr/0051-integration-delete-impact.md).

Which connections are about to break? `GET /health/connections` (scope
`environment:connections:list`, MCP tool `connections_health`, or
`SanMateo::connection_health`) gives the state of each connection, worst
first: `exhausted` (refresh stopped: send a reconnect link), `lapsed` (the
token is expired and no refresh can renew it, for example with no refresh
token: send a reconnect link), `failing` (a refresh failed:
`failure_days_left` more days of failures make it exhausted), `expired`
(the next read refreshes it) and `idle` (no read for `idle_days`, default
30, `0` turns it off). It opens no credentials and calls no provider:

```json
{ "data": {
  "checked_at": "2026-12-12T09:00:00Z",
  "idle_days": 30,
  "counts": { "healthy": 37, "idle": 1, "expired": 0, "failing": 1, "lapsed": 0, "exhausted": 1 },
  "attention": [
    { "connection_id": "u-9", "provider_config_key": "github", "provider": "github",
      "state": "exhausted", "next_step": "reconnect",
      "refresh_attempts": 4, "failure_days_left": 0,
      "credentials_expires_at": "2026-12-01T10:00:00Z", "last_fetched_at": null,
      "last_refresh_success": null, "last_refresh_failure": "2026-12-11T08:00:00Z" }
  ]
} }
```

See [ADR 0033](docs/adr/0033-connection-health.md).

That report cannot see an API key that the end user revoked: a key has no
refresh that fails. `POST /connections/{id}/check` (scope
`environment:proxy`, MCP tool `connections_check`, or
`SanMateo::check_connection`) asks the provider. It sends the
`proxy.verification` call of the catalog, the same call that checks a new
key on the connect page:

```bash
curl -s -X POST "$SM/connections/u-9/check?provider_config_key=stripe" \
  -H "Authorization: Bearer $KEY"
```

```json
{ "data": {
  "connection_id": "u-9", "provider_config_key": "stripe", "provider": "stripe",
  "checked_at": "2026-12-29T09:00:00Z",
  "verdict": "rejected", "next_step": "reconnect",
  "calls": [{ "method": "GET", "endpoint": "/v1/balance", "status": 401 }]
} }
```

`rejected` comes only when each call got 401, so an outage of the provider
never tells you to send a reconnect link. A 403 gives `forbidden` (look at
the key), another status or no reply gives `unknown` (check again later),
and a provider with no check in the catalog gives `unsupported`. The check
does not count as a read of the connection. See
[ADR 0062](docs/adr/0062-connection-check.md).

Why does a proxy call go to the wrong place, or fail the host check? Put
`/explain` in front of the proxy path: `GET /explain/proxy/v3/contacts`
with the same `Connection-Id`, `Provider-Config-Key`, `Base-Url-Override`,
`Retries` and `San-Mateo-Proxy-*` headers (scope `environment:proxy`, MCP
tool `proxy_explain`, or `SanMateo::explain_proxy`). San Mateo shows what
`/proxy` would send, and sends nothing: no provider call, no refresh, no
write. Each credential value, the integration client and the connection
config are `REDACTED`:

```json
{ "data": {
  "method": "GET",
  "url": "https://api.crm.example.com/v3/contacts?limit=10",
  "host": "api.crm.example.com",
  "allowed": true, "refusal": null,
  "headers": [
    { "name": "x-crm-version", "value": "2024-01", "source": "provider" },
    { "name": "authorization", "value": "Bearer REDACTED", "source": "auth" },
    { "name": "accept", "value": "application/json", "source": "caller" }
  ],
  "signature": null, "refresh_first": false, "refresh_on_401": true,
  "idempotent": true, "max_attempts": 1, "retry_on": [], "body_bytes": 0
} }
```

A refused call gives `allowed: false` and the `refusal` of the proxy, for
example `forbidden_host`, or `connection_refresh_backoff` when the token
has expired and its refresh failed a short time ago. See [ADR 0034](docs/adr/0034-proxy-explain.md).

Why does a provider webhook get 401, or go to no connection? Send the same
raw body, headers and query to `POST /explain/webhook/{key}` (scope
`environment:connections:list`, MCP tool `webhook_explain`, or
`SanMateo::explain_webhook`). San Mateo shows what
`POST /webhook/{env}/{key}` would do, from the same plan, and forwards
nothing: no event, no sync handler, no write. Each signature check shows
its facts and its decision, never a secret or a signature. Your
`Authorization` header does not go into the checks:

```json
{ "data": {
  "outcome": "rejected",
  "refusal": { "code": "invalid_webhook_signature", "message": "..." },
  "challenge": null,
  "signature": { "mode": "hmac", "secret_set": true,
    "signature_present": true, "signature_valid": true, "fresh": false,
    "check": "reject" },
  "routed_by": null, "connections": [], "event_type": null,
  "body_json": true
} }
```

Here the signature matches but the send time is too old: look at the
clock of the sender. See [ADR 0035](docs/adr/0035-webhook-explain.md).

A client of a hosted San Mateo names the remote. The remote keeps the
client secrets, so the client file has no `client_id`, `client_secret_env`,
`scopes`, `app_link`, `bind` or `catalog`:

```toml
[san_mateo]
remote = { url = "https://sm.example.com", token_env = "SM_GRANT_TOKEN" }

[[san_mateo.integration]]
key = "github"
provider = "github"
```

## Call providers from an agent

An agent calls a provider through a `ProviderCaller` with a grant token.
`GrantCaller` calls a `SanMateo` in the same process. `RemoteClient` calls
the `/grant/proxy` route of a hosted San Mateo. Both go through the same
grant check and call log, and both give the same `Error` kinds, so the
agent code does not change between embedded and hosted.

```rust,no_run
use std::sync::Arc;
use san_mateo::caller::{ProviderCaller, RemoteClient};
use san_mateo::{NarrowSpec, ProxyRequest, ReqwestTransport, Settings};

async fn list_issues(
    file: &str,
) -> Result<Arc<dyn ProviderCaller>, Box<dyn std::error::Error>> {
    let settings = Settings::from_document_str(file)?;
    let remote = settings.remote.as_ref().ok_or("no [san_mateo.remote] table")?;
    let transport = Arc::new(ReqwestTransport::new(Default::default())?);
    let caller = RemoteClient::from_settings(remote, |v| std::env::var(v).ok(), transport)?;
    let issues = caller
        .call("github", ProxyRequest::get("/repos/acme/app/issues"))
        .await?;
    // A provider error is a reply. A refusal of San Mateo is an `Err`.
    println!("{}", issues.status);
    // A sub-agent gets a narrower grant.
    let sub = caller
        .narrow(NarrowSpec { max_uses: Some(10), ..Default::default() })
        .await?;
    Ok(sub)
}
```

A refusal of San Mateo has the `San-Mateo-Error` response header with the
error code. A provider reply never has it. See
[ADR 0017](docs/adr/0017-shared-settings-and-remote-caller.md).

### From Python

`pip install san-mateo` gives the same surface to a Python agent: an
embedded `SanMateo` with the SQLite store, grants, `GrantCaller`,
`RemoteClient` and `Settings`. Each wait is an asyncio awaitable.

```python
caller = san.caller(grant_token)  # or san_mateo.RemoteClient.from_settings(settings)
reply = await caller.call("github", "GET", "/repos/acme/app/issues")
helper = await caller.narrow(integrations={"github": "read"}, max_uses=10)
```

See [the package README](crates/san-mateo-python/README.md) and
[ADR 0019](docs/adr/0019-python-bindings.md).

## Use from the ecosystem

### autumn-web

In your autumn-web app, or in a new cargo project, add the plugin and make
two secrets. An app that has `autumn-web` does not need the second line:

```sh
cargo add autumn-plugin-san-mateo
cargo add autumn-web --no-default-features
export SAN_MATEO_ENCRYPTION_KEY="$(openssl rand -base64 32)"
export SAN_MATEO_DEV_SECRET_KEY="sk_dev_$(openssl rand -hex 16)"
```

This is a full `src/main.rs`. autumn needs one or more routes of the app:

```rust,no_run
use autumn_plugin_san_mateo::SanMateoPlugin;
use autumn_web::prelude::*;

#[get("/")]
async fn index() -> &'static str {
    "Hello"
}

#[autumn_web::main]
async fn main() {
    autumn_web::app()
        .routes(routes![index])
        .plugin(SanMateoPlugin::new().prefix("/san-mateo"))
        .run()
        .await;
}
```

Put the config in `autumn.toml`, next to `Cargo.toml`. It holds env var
names, never secrets:

```toml
[san_mateo]
server_url = "http://localhost:3000"
encryption_key_env = "SAN_MATEO_ENCRYPTION_KEY"

[san_mateo.environments.dev]
secret_key_env = "SAN_MATEO_DEV_SECRET_KEY"

# San Mateo clients send a key, not a cookie. The prod profile has CSRF on.
[security.csrf]
exempt_paths = ["/san-mateo"]

# The connect page has a script, and the autumn CSP needs its nonce.
[security.headers.csp_nonce]
enabled = true
```

Start it with `cargo run`. Then ask it, from a second terminal with the
same `SAN_MATEO_DEV_SECRET_KEY`:

```sh
curl -s localhost:3000/san-mateo/integrations \
  -H "Authorization: Bearer $SAN_MATEO_DEV_SECRET_KEY"
```

The reply is `{"data":[]}`. Go on from step 4 of
[Quick start: the server](#quick-start-the-server), with
`localhost:3000/san-mateo` in place of `localhost:3003`.

- In production, set `server_url` to the public URL of the app, for example
  `https://app.example.com`. The plugin adds the prefix.
- Data stays in memory. To keep it, give the plugin a store with
  `.store(..)`, for example the `open_store` of
  [Embed the core](#embed-the-core).
- Handlers and jobs get the service with `SanMateoService`. The
  [`autumn_app`](crates/autumn-plugin-san-mateo/examples/autumn_app/main.rs)
  example shows a route that uses it.
- The plugin adds a `san_mateo` health indicator. It stops the loops and
  waits for webhooks at shutdown.
- See the [docs of the plugin](crates/autumn-plugin-san-mateo/src/lib.rs)
  for the CSRF, CSP and root-prefix notes.

### autumn-harvest

Register `san_mateo_harvest::workflows()`, `san_mateo_harvest::activities()`
and the `SanMateo` service as harvest state.

- `san_mateo_proxy` sends a proxy call. A `POST` is not retried after a 5xx
  or a network error, unless you forward the idempotency key.
- `san_mateo_sync_loop` runs a sync with durable timers. Start it with
  `SyncLoopInput::new(..)` and its `workflow_id()`.
- When harvest runs the syncs, set `run_syncs = false` in the plugin. Else
  each sync runs two times.
- `san_mateo_sync_loop` and `san_mateo_refresh_sweep` send their activities
  to the queue `default`. Set `activity_queue` in the input to change it:
  `"workflow"` (the queue of the workflow run) or `{"named": "<queue>"}`.
  Run a worker on that queue.
- See [`san-mateo-harvest`](crates/san-mateo-harvest).

#### Agents: call for the end user, and wait while the user connects

With the `agent` feature, `san_mateo_harvest::agent::GrantTool` is a
harvest-agent tool. A run that acts for an end user calls providers through
the grant of that user. When the user has no connection, the tool asks for
one with the grant connect link, and the call waits durably. After the user
connects, `answer_connected` resumes each wait of that user.

`AgentTask::principal` names the user of a run. The module docs of
`san_mateo_harvest::agent` show the setup.

See [ADR 0020](docs/adr/0020-agent-connect-wait.md).

### rust-camel

Register `SanMateoComponent::new(san)` with the camel context. Then send
exchanges to an endpoint such as:

```text
san-mateo:hubspot?connectionId=acme&path=/crm/v3/objects/contacts&retries=2
```

- The exchange body goes upstream. `SanMateoProxy-<Name>` headers go
  upstream as `<Name>`.
- The reply sets the body, `CamelHttpResponseCode` and
  `SanMateoResponse-<name>` headers. The component does not copy secret
  reply headers.
- Errors map to camel errors with the retry rules of harvest-camel. The
  `harvest_camel` example calls this component from harvest activities with
  harvest-camel on camel 0.72.
- harvest-camel retries a failed activity after a 5xx or a network error,
  also for a `POST`. So a `POST` or `PATCH` with no
  `SanMateoProxy-Idempotency-Key` gives a non-retryable `Config` error after
  a 5xx, 408, 425 or a network error: the provider possibly did the call.
  To keep the retry, copy `HarvestIdempotencyKey` to
  `SanMateoProxy-Idempotency-Key` (the provider must support
  `Idempotency-Key`), list the status in `retryOn`, or set
  `retryNonIdempotent=true`. The `harvest_camel` example copies the key.
- The `SanMateoConnectionId`, `SanMateoMethod` and `SanMateoPath` headers
  replace the URI options only with `allowHeaderOverrides=true`. The
  default is `false`. Do not set it on a route where an outside caller can
  set headers.

#### Camel steps through a grant

`SanMateoComponent::with_caller(caller)` takes a `ProviderCaller` in place
of a `SanMateo`. Each step then calls through one grant: a `GrantCaller` in
the same process, or a `RemoteClient` of a hosted San Mateo. The routes are
the same for both, and a remote app needs no secret key:

```text
san-mateo:hubspot?path=/crm/v3/objects/contacts&intent=list%20the%20contacts
```

- The grant picks the environment and the connection of its end user.
  `connectionId`, `environment`, `baseUrlOverride` and
  `operation=webhook` fail the route at start.
- `goal` and `intent` go to the call log, never to the provider. The
  `SanMateoGoal` and `SanMateoIntent` headers give a text that the URI does
  not set. They replace a text of the URI only with
  `allowHeaderOverrides=true`.
- A grant refusal, for example `grant_read_only`, fails the exchange with a
  non-retryable `Unauthorized` error that has the code. It is the same for
  both callers.
- One component has one grant, so it acts for one end user. A retry of the
  `retries` option uses one more call of the grant.

See [ADR 0053](docs/adr/0053-camel-provider-caller.md).

#### Event sources

With `operation=webhook`, the endpoint turns an event from any camel
consumer into an inbound provider webhook. A provider that sends its events
to Kafka, a JMS queue or a file drop then needs no public webhook URL:

```text
from: kafka:hub-events?brokers=...
to:   san-mateo:hub?operation=webhook&environment=prod
```

- The event gets the same checks as `POST /webhook/{env}/{key}`: the
  signature, the routing, the URL check, the `forward` events and the sync
  handlers. No option skips a check. An unsigned event goes through only
  when the integration allows unverified webhooks.
- The body is the raw webhook body. Keep a signed event as bytes or text.
  `SanMateoWebhook-<Name>` headers become the request headers. No other
  camel header goes in. `connectionId` becomes the query parameter.
- The reply body is `{"connections": [...], "unverified": ..., "event_type": ...}`,
  or the challenge text of a URL check. A refusal fails the exchange.

See [ADR 0024](docs/adr/0024-camel-event-sources.md).

## Examples

The examples use a fake provider (`MemoryTransport`), so you need no
provider account. `embedded`, `desktop`, `harvest_workflow` and `harvest_camel` check
their result and fail when it is wrong. `autumn_app` is a server with the
real transport: its test (in `TestApp`, with the fake) and
`cargo xtask smoke-autumn-app` do the checks. CI runs each example on
each PR and each week.

| Example | It shows | Postgres |
|---|---|---|
| [`embedded`](crates/san-mateo/examples/embedded.rs) | San Mateo in your own axum app: the REST API, an OAuth connect with no browser, a refresh before a proxy call, a signed webhook. | No |
| [`desktop`](crates/san-mateo-sqlite/examples/desktop.rs) | A desktop app and an edge node on SQLite: the OAuth redirect to a loopback port, tokens sealed at rest, a restart, a copy of the file on an edge node. | No |
| [`autumn_app`](crates/autumn-plugin-san-mateo/examples/autumn_app/main.rs) | An autumn-web app with the plugin. A route with `SanMateoService`. Config in `autumn.toml`. | No |
| [`harvest_workflow`](crates/san-mateo-harvest/examples/harvest_workflow.rs) | Your harvest workflow calls `san_mateo_proxy`. harvest retries a `POST` after a 503, with one idempotency key. | Yes |
| [`harvest_camel`](examples/harvest-camel/src/main.rs) | harvest activities call camel routes with harvest-camel. The routes call `san-mateo:`. harvest retries a 503. It does not retry a 404. | Yes |
| [`workers`](examples/workers/src/lib.rs) | San Mateo in a Cloudflare Worker, with the store in a Durable Object. `cargo xtask workers` runs it under `wrangler dev`. | No |

Run them from the repository root:

```sh
cargo run --locked -p san-mateo --example embedded
cargo run --locked -p san-mateo-sqlite --example desktop

export AUTUMN_MANIFEST_DIR=crates/autumn-plugin-san-mateo/examples/autumn_app
export SAN_MATEO_ENCRYPTION_KEY="$(openssl rand -base64 32)"
export SAN_MATEO_DEV_SECRET_KEY="sk_example_$(openssl rand -hex 16)"
cargo run --locked -p autumn-plugin-san-mateo --example autumn_app

# A throwaway local database. Do not use this password for a real one.
docker run -d -e POSTGRES_USER=sm -e POSTGRES_PASSWORD=sm -e POSTGRES_DB=sm_test -p 127.0.0.1:5432:5432 postgres:16
export DATABASE_URL=postgres://sm:sm@localhost:5432/sm_test
cargo run --locked -p san-mateo-harvest --example harvest_workflow
cargo run --locked --manifest-path examples/harvest-camel/Cargo.toml

# Needs node and worker-build (cargo install worker-build --locked).
cargo xtask workers
```

- `autumn_app` serves until Ctrl-C. `cargo xtask smoke-autumn-app`
  boots it in the dev and prod profiles and checks it.
- `harvest_camel` is a separate cargo workspace, because harvest-camel turns
  on the autumn-web default features. See
  [ADR 0006](docs/adr/0006-runnable-examples.md).
- `workers` is a separate cargo workspace too, because it builds only for
  `wasm32-unknown-unknown`. See [ADR 0029](docs/adr/0029-workers-on-durable-object-sqlite.md).

## Differences from Nango

San Mateo uses the paths and JSON shapes of the Nango public API. These
items are different:

- **Functions.** Syncs and actions are Rust types, not TypeScript scripts.
  In-process syncs are not durable. Use `san-mateo-harvest` for durable syncs.
- **Auth modes.** San Mateo supports `OAUTH2`, `OAUTH2_CC`, `API_KEY`,
  `BASIC`, `NONE`, `TWO_STEP`, `JWT` (HS256, RS256, RS384, PS256, ES256 and ES384), `APP` (GitHub App
  installations), `OAUTH1` (OAuth 1.0a, `HMAC-SHA1` or `PLAINTEXT`),
  `AWS_SIGV4` (see [Clouds](#clouds)),
  `MCP_OAUTH2` (see [Connect a remote MCP server](#connect-a-remote-mcp-server))
  and `ATPROTO_OAUTH2` (see
  [Connect a Bluesky or AT Protocol account](#connect-a-bluesky-or-at-protocol-account)).
  The catalog reads all other modes. The service rejects them with
  `unsupported_auth_mode`. `TWO_STEP` and `JWT` keep the fields of the end
  user (sealed) to get or sign the next token. For a `TWO_STEP` provider
  that needs a signed token (Google service accounts, Salesforce JWT and
  others), San Mateo signs it for each token request. It does not sign
  SAML. When the catalog entry has `integration_config` (Epic,
  eClinicalWorks, ModMed), the developer gives the key: the client id is
  `clientId`, the client secret is the PEM private key, `custom.keyId` is
  the key id, and `scope` is `custom.scope` or the integration scopes. For
  `APP`, the integration
  client id is the app id, the client secret is the PEM private key, and
  `custom.app_link` is the public link of the app (Nango names:
  `app_id`, `private_key`, `app_link`). Set the Setup URL of the app to
  `/oauth/callback`. The built-in `github-app` provider uses `APP`.
  `OAUTH1` connections sign each proxy call.
- **A callback URL for each integration.** By default all integrations
  share `/oauth/callback`, as in Nango. A malicious provider in your
  integration list can then get an OAuth code of another provider. If you
  do not trust each provider in the list, set `custom.own_callback` to
  `"true"` on the other integrations. Their callback URL is then
  `/oauth/callback/<integration key>`. Register that URL at the provider
  and remove the shared one. See
  [ADR 0058](docs/adr/0058-own-callback-url.md).
- **Environments** come from the configuration, not from a database. There
  is no dashboard and no account key. The secret key of an environment in
  the configuration has full access.
- **API keys.** More keys (`smk_...`) live in the store, each with Nango
  scopes, for example `environment:connections:read`. Manage them at
  `/environments/{env}/api-keys` with a full-access key of that
  environment (Nango uses an account key). The secret shows only in the
  create reply, because the store keeps only its lookup hash. Each route
  names its scope in `x-scope` in the OpenAPI document.
  `POST /environments/{env}/api-keys/reach` with `{"scopes": [...]}`
  shows the routes, MCP tools and strong powers (for example
  `connection_credentials`) that the scopes open, before you make the key.
  `GET /environments/{env}/api-keys/{id}/reach` shows the same for a
  stored key. Nango has no such routes (ADR 0025).
  `POST /environment/webhook-signing-key/rotate` sets a new webhook signing
  key.
- **Management MCP.** `POST /mcp` is an MCP server (Streamable HTTP, JSON
  replies, no SSE). Use an API key with the `environment:mcp` scope. The
  tools have the Nango Management MCP names for an API key, for example
  `connections_get`, `tools_call` and `proxy_request`. Each tool needs the
  scope of its REST route, and `tools/list` shows only the tools that the
  key can call. It speaks MCP 2026-07-28 (no handshake: `_meta` and the
  `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` headers on each
  request, `server/discover`) and the older handshake versions 2025-06-18,
  2025-03-26 and 2024-11-05. A client can also sign in with OAuth and get
  a key with an expiry (see
  [Sign in from an MCP client](#sign-in-from-an-mcp-client)). There is no
  `environments_list` and there are no docs, logs or deploy tools.
- **Connect UI.** A small server-side HTML page replaces the React Connect
  UI. Connect session tokens start with `smcs_`.
- **Proxy headers.** San Mateo accepts `San-Mateo-Proxy-*` and
  `Nango-Proxy-*`.
- **Webhooks.** San Mateo sends `X-San-Mateo-Hmac-Sha256` and
  `X-Nango-Hmac-Sha256`. Both hold the hex HMAC-SHA256 of the body. San
  Mateo does not send the old `X-Nango-Signature` header.
- **Records** have the Nango `_nango_metadata` key. San Mateo seals record
  data at rest.
- **Provider webhooks.** `POST /webhook/{env}/{key}` takes webhooks from
  providers. A provider `inbound_webhook` block (a San Mateo extension of
  the Nango file format) sets the signature check, the routing rules, the
  URL check and the event type. The built-in `github`, `slack`, `notion`,
  `linear`, `sentry`, `zendesk`, `stripe`, `telegram`, `discord` and
  `microsoft` providers have one: see [Provider webhooks](#provider-webhooks). Routing rules replace the Nango TypeScript routing
  scripts. A wrong or stale signature is always refused. An unsigned
  webhook goes through only with `allow_unverified_webhooks`, and then has
  `unverified: true`. Syncs take webhooks with `webhook_subscriptions` and
  `on_webhook`. Only a verified webhook starts a sync handler. `POST /explain/webhook/{key}` shows the decisions for a
  webhook and forwards nothing (ADR 0035).
- **Not included:** the other auth modes above (for example `TBA`,
  `CUSTOM`, `SIGNATURE`), TypeScript deploy, billing and
  KMS-wrapped keys.

## Clouds

The built-in catalog has these cloud providers:

| Cloud | Provider | The end user gives |
|---|---|---|
| AWS | `aws-s3`, `aws-bedrock`, `aws-iam-sigv4`, `aws-sigv4` (any other service) | A role ARN, or access keys |
| Google Cloud | `google-cloud`, `google-cloud-storage` | A Google sign-in |
| Google Cloud | `google-cloud-service-account`, `google-service-account` | The key of a service account |
| Azure | `azure`, `azure-blob-storage-cc` | The client id and secret of an Entra app |
| Azure | `azure-certificate` | The client id and certificate key of an Entra app |
| Azure | `azure-user`, `azure-blob-storage` | A Microsoft sign-in |

**AWS with a role (recommended).** Set the access key of an IAM user of your
account as the client id and the client secret of the integration. That user
needs only `sts:AssumeRole`. The end user makes a role that trusts your
account and requires the external ID that the connect page shows
(`aws_external_id` in `GET /connect/session`):

```json
{
  "Effect": "Allow",
  "Principal": { "AWS": "arn:aws:iam::<your account>:root" },
  "Action": "sts:AssumeRole",
  "Condition": { "StringEquals": { "sts:ExternalId": "<external ID>" } }
}
```

The external ID is the same for each session of one end user, so set
`end_user` in the session. San Mateo refuses a role that opens with no
external ID. It gets new one-hour keys before the old ones expire.

**AWS with access keys.** Make the integration with no client id. The connect
page then asks for an access key, and San Mateo checks it with STS.

San Mateo signs each proxy call for the service and region of the connection.
The secret key never goes upstream. For another S3-compatible store, add a
provider with `auth_mode: AWS_SIGV4`, its `base_url` and an `aws_sigv4` block
with `service` and `region`. A provider with the China or GovCloud partition
also needs its own entry.

The method and path rules of a grant do not see an AWS action in the body or
in `x-amz-target` (SQS, IAM, DynamoDB). Limit those with the permissions of
the role. See [ADR 0065](docs/adr/0065-aws-signatures-and-clouds.md).

## Grants for agents

A grant lets an agent call the connections of one end user, and no more.
The backend creates it with its secret key. The agent gets only the grant
token (`smg_...`), never a provider credential and never the secret key.

```bash
# The backend: a read-only grant on `github` for end user `user-1`, one day.
curl -s -X POST "$SM/grants" -H "Authorization: Bearer $SECRET_KEY" \
  -H 'Content-Type: application/json' -d '{
    "display_name": "triage-agent",
    "end_user_id": "user-1",
    "integrations": [{"key": "github", "write": false}],
    "expires_in_ms": 86400000,
    "max_uses": 500
  }'
# The agent: a call through the grant proxy.
curl -s "$SM/grant/proxy/github/repos/acme/app/issues" \
  -H "Authorization: Bearer $GRANT_TOKEN"
# The agent: a narrower grant for a sub-agent, with ten calls.
curl -s -X POST "$SM/grants/narrow" -H "Authorization: Bearer $GRANT_TOKEN" \
  -H 'Content-Type: application/json' -d '{"max_uses": 10}'
```

- **Access class.** `write: false` allows only `GET`, `HEAD` and
  `OPTIONS`. `write: true` allows each method.
- **One end user.** The proxy uses the newest working connection of the
  end user of the grant. Another end user and a missing integration give
  the same 404, so an agent cannot learn which connections exist.
- **Narrowing.** A child keeps the end user of its parent. It gets only
  integrations that the parent lists, write access only where the parent
  has it, an expiry no later than the parent, and no more calls than the
  parent has left. Each call checks the whole chain and charges each
  grant of it. A revoked grant stops each grant under it.
- **Call log.** `GET /grants/{id}/calls` lists each call, allowed or
  refused, with its verdict. It holds no body, header or query string.
  A call that San Mateo cannot read (a bad goal, intent, header or body)
  has the verdict `invalid_request`, and the log keeps no bad text.
- **Fit.** `GET /grants/{id}/fit` reads the call log of the grant and of
  its children, and gives the narrowest grant that allows each past call:
  each integration is `drop` (no call), `read` (no write) or `write`.
  `narrow` is a body for `POST /grants/narrow`. The fit never adds write
  access. See [ADR 0038](docs/adr/0038-grant-fit.md).
- **Path fit.** `GET /grants/{id}/fit/paths` adds the path patterns that
  the past calls show, for example `/repos/acme/web/issues/*`. A segment
  that looks like an id becomes `*`, and a name keeps its text. `narrow`
  is a body for `POST /grants/narrow` that allows each past call and no
  path that the grant refuses. Read the list before you use it. See
  [ADR 0055](docs/adr/0055-grant-path-fit.md).
- **Rehearsal.** `POST /grants/{id}/rehearse` runs the past calls of the
  grant through a narrower grant before you make it. The body takes
  `integrations`, `max_uses`, `require_purpose` and `approval`, as
  `POST /grants/narrow` does. The reply counts the calls that the new
  grant allows, holds for a person and refuses, and lists the refused
  calls with the reason. Use it after you edit the body of a fit, and to
  pick a rate window or a call limit. It makes no grant and sends
  nothing. See [ADR 0057](docs/adr/0057-grant-rehearsal.md).
- **Agents of one person.** `GET /grants/access?end_user_id=...` shows what
  the agents of a person can reach now: each live grant, and `read` or
  `write` for each integration. `POST /grants/revoke` with
  `{"end_user_id": "..."}` stops all of them. It also ends a sign-in to
  `/grant/mcp` whose access token is expired and whose refresh token still
  works: a loop over the live grants misses that one. The connections stay.
  See [ADR 0060](docs/adr/0060-agent-access.md).
- **Tree.** `GET /grants/{id}/tree` shows the grant and each grant that
  was narrowed from it, depth first. Each node has the fields of
  `GET /grants/{id}`, for example `require_purpose` and `revoked_at`. It
  also has its own `standing` and its `effective_standing` in the full
  chain (`live`, `revoked`, `expired` or `exhausted`), and the calls left
  of both. The children share the calls of their parent:
  `oversubscribed` is true when the live children were promised more
  calls than the parent has left. See
  [ADR 0039](docs/adr/0039-grant-tree.md).
- **Release.** `POST /grant/release` with the grant token ends the grant
  when the work is done. With `{"grant_id": "..."}` it ends a grant that
  the holder narrowed, at any depth, for example a sub-agent that went
  wrong. The grants below end too. A grant above or beside the holder
  gives 404. `ended` is the number of grants that stopped. See
  [ADR 0040](docs/adr/0040-grant-release.md).
- **Holder tree.** `GET /grant/tree` with the grant token gives the tree
  of the grant, in the shape of `GET /grants/{id}/tree`. An orchestrator
  sees which sub-agents are live, their calls left, and when its
  children were promised more calls than it has. `?grant_id=...` gives
  the tree of a grant below the holder. A grant above or beside the
  holder gives 404. See [ADR 0041](docs/adr/0041-holder-grant-tree.md).
- **Runway.** `GET /grants/{id}/runway` tells when a grant stops: at the
  first expiry of its chain, or earlier when the calls of a grant of the
  chain run out at the rate of the last hour (`?window_ms=` from one
  minute to seven days). The calls of the children count, because they
  share the calls of their parent. `ends_at`, `ends_by` (`calls`,
  `expiry` or `ended`) and `limit_grant_id` give the answer; `chain`
  gives `calls_left`, `calls` and `runs_out_at` for each grant, root
  first. The holder reads `GET /grant/runway` with its grant token: it
  sees no id of a grant above it. The forecast never gives more time
  than the calls left buy at the window rate (Verus). See
  [ADR 0042](docs/adr/0042-grant-runway.md).
- **Finer rules.** Each integration can carry `methods` (from `GET`,
  `HEAD`, `OPTIONS`, `POST`, `PUT`, `PATCH`, `DELETE`), `paths` (patterns
  such as `/repos/acme/*/issues/**`: `*` is one segment, a last `**` the
  rest), `tools` (the actions, and the
  [tools of a remote MCP server](#connect-a-remote-mcp-server), that
  `POST /grant/tools/{key}/{name}` can call; no list, no tool) and `rate` (`{"calls": 10, "window_ms": 60000}`).
  Each rule only takes calls away: refusals are `grant_method`,
  `grant_path`, `grant_tool` (403) and `grant_rate_limited` (429). A path
  with a dot segment or an encoded dot, slash or backslash matches no
  pattern. A call that asks the provider for another method, for example
  with `X-HTTP-Method-Override` or `?_method=`, gets `grant_method`, also
  with no method list. So does a `GET` with an AWS `Action` that is not a
  read, such as `?Action=DeleteUser`: send it as a `POST`. A narrowing keeps the rule of the parent where the
  request omits it. `POST /grants` also takes the integrations as RFC 9396
  `authorization_details`, and each grant reply has both. Verus proves
  that a narrowed rule never widens and that a rate window never holds
  more than its calls. See [ADR 0047](docs/adr/0047-finer-grants.md).
- **Preflight.** `POST /grant/check` with the grant token and
  `{"integration": "github", "method": "POST"}` tells if the call would go
  through now: `allowed`, `refusal` (the error code of the proxy),
  `connected`, `calls_left` and `needs_approval`. Nothing goes upstream, no call is charged
  and the call log gets no entry. See
  [ADR 0027](docs/adr/0027-grant-preflight.md).
- **Proofs.** `verus/policy.rs` proves that a grant never reaches another
  end user, that a read grant never writes, that expiry and exhaustion are
  final, and that a chain allows only what its root allows.

API keys use the scopes `environment:grants:list`, `:read`, `:create` and
`:delete`. See [ADR 0014](docs/adr/0014-grants.md).

### When a grant refuses a call

A refusal of San Mateo has the error code in `error.code` and in the
`San-Mateo-Error` header. A provider reply never has this header.
`POST /grant/check` tells the refusal before the call, with
`needs_approval` for a call that a person must approve.

| Status | Code | Why | What to do |
|---|---|---|---|
| 400 | `grant_no_purpose` | The grant needs a goal and an intent. | Send [both](#goal-and-intent). |
| 400 | `invalid_body` | San Mateo cannot read the goal, the intent, a header or the body. | Correct the request. |
| 401 | `grant_revoked` | This grant or a grant above it was revoked or released. | Stop. Only a new grant helps. |
| 401 | `grant_expired` | This grant or a grant above it is past its expiry. | Stop. Only a new grant helps. |
| 403 | `grant_read_only` | The grant has read access, and the call can write. | Get a grant with `write: true`. |
| 403 | `grant_method` | The rules do not allow the method, or the request asks the provider for another method. | Use an allowed method. |
| 403 | `grant_path` | The rules do not allow the path, or the URL parser changes the path (for example `..`). Or the rules have a path list and the call has a copy source header (`x-amz-copy-source`). | Use an allowed path. |
| 403 | `grant_tool` | The integration of the grant does not name the tool. Or the grant names tools of a remote MCP server, and the call is a raw message to it. | Use a named tool, with `/grant/tools/`. |
| 403 | `grant_policy_denied` | The [policy engine](#an-outside-policy-engine) refused the call. | Do not retry. |
| 403 | `approval_pending` | A person must [approve](#approval-gated-grants) the call. | Wait for the decision, then send the same call again. |
| 403 | `approval_denied` | A person denied the call. | Do not retry. |
| 404 | `unknown_provider_config` | The grant does not list the integration, or the end user has no working connection. | Read `connected` in the reply of `POST /grant/check`. When it is `false`, let the end user connect. |
| 429 | `grant_exhausted` | This grant or a grant above it has no call left. | Stop. Only a new grant helps. |
| 429 | `grant_rate_limited` | The rate window has no call left. | Try again in the next window. |
| 503 | `grant_policy_unavailable` | The policy engine gave no decision. | Try again later. |

An unknown token gives 401 `unauthorized`. A failed
[DPoP check](#dpop-bound-grants) gives 401 with a `dpop` code. A
connection whose token expired, with a refresh that failed a short time
ago, gives 424 `connection_refresh_backoff`: try again later.

### Goal and intent

An agent can tell why it makes a call: the `goal` of the user (the task,
in the words of the user) and its `intent` (the reason for this call).
The call log keeps both, and the OCSF export puts them in
`api.request.data`. They go to the provider only in a transaction token,
when the owner turns on `intent` (see
[Delegation chains downstream](#delegation-chains-downstream)).

```bash
curl -s "$SM/grant/proxy/github/repos/acme/app/issues" \
  -H "Authorization: Bearer $GRANT_TOKEN" \
  -H 'San-Mateo-Goal: triage the new bugs' \
  -H 'San-Mateo-Intent: list the open issues'
```

- Send each value as percent-encoded UTF-8. A goal has at most 500
  characters and an intent at most 255. A control character is refused.
- In Rust: `ProxyRequest::get("/user").purpose(goal, intent)`. The
  `proxy` tool of `/grant/mcp` and the harvest `GrantTool` ask the model
  for `goal` and `intent`. In Python: `caller.call(..., goal=..., intent=...)`.
- A grant with `"require_purpose": true` refuses a call without both, with
  `grant_no_purpose` (400). Each child of such a grant requires them too.
- The texts come from the agent. They are untrusted, and they can hold
  personal data. San Mateo does not redact them.

See [ADR 0023](docs/adr/0023-goal-and-intent.md).

### Approval-gated grants

A grant can hold a call until a person approves it. Set `approval` when
you make the grant: `none` (the default), `writes` (each method other
than `GET`, `HEAD` and `OPTIONS`) or `all`. A child keeps the stricter
mode of its parent. A `[[san_mateo.trusted_issuer]]` and a
`[[san_mateo.trusted_workload]]` take `approval` too, and a token
exchange keeps the stricter mode of the subject grant and the actor.

```bash
# The backend: a grant whose writes wait for a person.
curl -s -X POST "$SM/grants" -H "Authorization: Bearer $SECRET_KEY" \
  -H 'Content-Type: application/json' -d '{
    "display_name": "billing-agent",
    "end_user_id": "user-1",
    "integrations": [{"key": "stripe", "write": true}],
    "expires_in_ms": 3600000,
    "approval": "writes"
  }'
# The agent: a held write gives 403 approval_pending with error.approval.
curl -s -X POST "$SM/grant/proxy/stripe/v1/refunds" \
  -H "Authorization: Bearer $GRANT_TOKEN" -d 'charge=ch_1'
# The agent: wait up to 25 seconds for the decision.
curl -s "$SM/grant/approvals/$APPROVAL_ID?wait_ms=25000" \
  -H "Authorization: Bearer $GRANT_TOKEN"
# The app, on its approval page: approve (or /deny).
curl -s -X POST "$SM/grant-approvals/$APPROVAL_ID/approve" \
  -H "Authorization: Bearer $SECRET_KEY"
# The agent: the same call again goes through, once.
curl -s -X POST "$SM/grant/proxy/stripe/v1/refunds" \
  -H "Authorization: Bearer $GRANT_TOKEN" -d 'charge=ch_1'
```

- **One call.** The approval binds the whole call: the integration, the
  method, the endpoint with its query, the headers and the body. It lets
  one call through, in the 5 minutes after the decision. Another call
  asks again. A held call uses no call of the budget. An approved call
  gets no retry: San Mateo ignores `Retries` and `Retry-On` on it. After
  a failure, the same call asks again.
- **Time.** A person has 15 minutes to decide. A denial refuses the same
  call (403 `approval_denied`) for 5 minutes. After that, the same call
  asks again.
- **The page.** Set `grant_approval_url` on the environment
  (`SAN_MATEO_<ENV>_GRANT_APPROVAL_URL`). The ticket of a held call has
  `approval_url`: the page with `approval_id` and `grant_id`. The page
  signs in the person, reads `GET /grant-approvals/{id}`, and decides. An
  app with no page lists `GET /grant-approvals?status=pending`.
- **History.** `GET /grant-approvals/{id}/history` counts how a person
  decided the earlier calls of the same end user that are like the held
  call: `same_call`, `same_path` and `similar` (each id in the path as
  `*`). `precedent` is `new`, `approved`, `denied` or `unknown`, and one
  denial counts more than each approval. Show it on the page, so a new
  call does not look like a routine one. It is advice: do not approve a
  call from it with a program. See
  [ADR 0056](docs/adr/0056-approval-history.md).
- **Scopes.** `environment:grant_approvals:read` lists and reads,
  `environment:grant_approvals:write` decides. A grant token never
  decides.
- **Rust.** `caller::call_when_approved(&caller, "stripe", request, wait)`
  waits for the person and sends the call again, from a `GrantCaller` or
  a `RemoteClient`. `Error::ApprovalPending` carries the ticket.
- **MCP.** The `proxy` tool of `/grant/mcp` opens the approval page with a
  URL elicitation. The client retries the same call after the decision.
  The `grant_approval` tool reads the request.
- **Proofs.** Verus proves that a held call goes through only with a live
  approval, that one approval lets one call through, that a decision is
  final, and that a child holds each call that its parent holds.
- **Order.** An outside policy engine decides first. A person sees only
  the calls that the engine permits.

See [ADR 0050](docs/adr/0050-approval-gated-grants.md).

### DPoP-bound grants

A grant token is a bearer token: whoever holds it can use it. A grant
with `"require_dpop": true` takes only requests that prove a key of the
holder (DPoP, RFC 9449). A stolen token alone is not enough.

```bash
# Bind the grant to a key now (its RFC 7638 thumbprint), or leave
# dpop_jkt out: then the first good proof binds the grant.
curl -s "$SM/grants" -H "Authorization: Bearer $SECRET_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"display_name": "agent", "end_user_id": "user-1",
       "integrations": [{"key": "github", "write": false}],
       "expires_in_ms": 3600000, "dpop_jkt": "'"$JKT"'"}'

curl -s "$SM/grant/proxy/github/user" \
  -H "Authorization: DPoP $GRANT_TOKEN" -H "DPoP: $PROOF"
```

- The proof is a JWT of type `dpop+jwt`, signed with ES256 or RS256, with
  the public key in its `jwk` header. Its claims are `jti`, `htm` (the
  method), `htu` (the URL with no query), `iat` and `ath` (the SHA-256 of
  the token). A proof is good for 2 minutes and one use.
- Each route that takes a grant token checks it.
- A child of a DPoP grant requires DPoP too. It keeps the key of its
  parent, or takes the `dpop_jkt` of a sub-agent in the narrow request.
- A refusal is 401 with `dpop_required`, `invalid_dpop_proof` or
  `dpop_wrong_key`, and `WWW-Authenticate: DPoP`.
- In Rust, `RemoteClient::with_dpop` signs each request:

```rust,no_run
use std::sync::Arc;
use san_mateo::caller::RemoteClient;
use san_mateo::clock::{OsEntropy, SystemClock};
use san_mateo::dpop::DpopKey;
use san_mateo::{HttpTransport, Secret};

fn dpop_client(
    pem: String,
    token: String,
    transport: Arc<dyn HttpTransport>,
) -> san_mateo::Result<RemoteClient> {
    let key = DpopKey::from_rsa_pem(Secret::new(pem), Arc::new(SystemClock), Arc::new(OsEntropy))?;
    println!("dpop_jkt: {}", key.jkt());
    let client = RemoteClient::new("https://sm.example.com", Secret::new(token), transport)?;
    Ok(client.with_dpop(key))
}
```

The in-process `GrantCaller` has no network sender, so it does not check
DPoP.

MCP sign-in takes DPoP too. A client that sends a `DPoP` proof to
`POST /oauth2/{env}/token` (with `htm` `POST`, `htu` the token URL and no
`ath`) gets tokens bound to its key, with `token_type` `DPoP`:

- An API key for `/mcp` then takes only DPoP requests with a proof of the
  key, on `/mcp` and on each REST route.
- A grant for `/grant/mcp` has `require_dpop` and the key.
- A refresh needs a proof of the same key. A refresh with no proof or
  another key revokes the sign-in.
- An ID-JAG with `cnf.jkt` needs a proof of that key.

The server metadata and the protected resource metadata list
`dpop_signing_alg_values_supported`. See
[ADR 0046](docs/adr/0046-dpop-grant-tokens.md).

### An outside policy engine

An outside policy engine can refuse a grant call. San Mateo asks it after
the grant allows the call, and before it charges the call or sends it.
The built-in engine speaks the
[OpenID AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html):
one `POST` to the Access Evaluation endpoint for each call.

```bash
SAN_MATEO_AUTHZEN_URL=http://127.0.0.1:8181/access/v1/evaluation
SAN_MATEO_AUTHZEN_TOKEN=...          # optional bearer token
SAN_MATEO_AUTHZEN_TIMEOUT_MS=2000    # optional, default 2000
```

The request names the grant (`subject`, type `san_mateo_grant`), `read` or
`write` (`action`, with the method), the integration (`resource`, type
`san_mateo_integration`, with the path and the connection) and the time,
goal and intent (`context`). `X-Request-ID` is the id of the call log
entry. The query string, the headers and the body never go to the engine.

The path is the path that goes upstream, below the base URL of the
provider. A grant call whose path the URL parser changes (a dot segment
such as `..` or `%2e%2e`, a `\`, a `#`) gets `grant_path` (403) before the
engine is asked, with or without an engine. The path is not
percent-decoded: `/%61dmin` goes to the engine as it is. Decode it in your
path rules.

- A deny gives `grant_policy_denied` (403). An error, a time out, or a
  reply with no boolean `decision` gives `grant_policy_unavailable`
  (503, retryable). The hook fails closed, and a refused call is not
  charged.
- `POST /grant/check` asks the engine too, with the path when the check
  has one.
- In Rust: `SanMateo::builder().authzen(AuthzenConfig::new(url))`, or
  your own engine with `.call_policy(Arc<dyn CallPolicy>)`.

See [ADR 0049](docs/adr/0049-call-policy-hook.md).

### Delegation chains downstream

An upstream can read who calls it: the end user, the grant of the call
and the grants above it. For each integration that the owner names, a
grant call carries a signed transaction token in the `Txn-Token` header
(OAuth Transaction Tokens, with `act` and `actchain` of Transaction
Tokens for Agents).

```toml
[san_mateo.txn_token]
key_env = "SAN_MATEO_TXN_TOKEN_KEY"
kid = "txn-2026-12"
integrations = [{ key = "billing", audience = "billing.acme.example" }]
```

- The token is a JWT with `typ` `txntoken+jwt`, signed with RS256. The
  upstream reads the keys at `GET /txn-token/{env}/jwks` and trusts the
  issuer `<server_url>/txn-token/{env}`.
- `sub` is the end user. `act.sub` is `urn:san-mateo:grant:<id>`, the grant
  of the call. `actchain` holds the grants above it, root first. `tctx`
  has the integration, the method and the path. `scope` is
  `<integration>:read` or `<integration>:write`.
- `txn` is the `metadata.uid` of the OCSF event of the call, so the log
  of the upstream joins the audit export.
- A token lives `ttl_ms` (default 1 minute, at most 5 minutes) and never
  past the first expiry of a grant of the chain. Verus proves both.
- Each retry of a call carries a new token with the same `txn`. `exp` has
  whole seconds, so a call in the last part-second of a grant gives
  `grant_expired`.
- `intent = true` adds `agentic_ctx.intent`. It is off by default: the
  intent is untrusted text of the agent. The goal never goes upstream.
- A `Txn-Token` header of the agent never goes upstream.

In Rust: `EnvironmentConfig::txn_tokens` with `TxnTokenConfig`. See
[ADR 0045](docs/adr/0045-readable-delegation-chain.md).

### The grant MCP server

An agent can use its grant through MCP: `POST /grant/mcp` with
`Authorization: Bearer <grant token>`. The tools are `grant_get`
(`GET /grant`), `proxy` (`/grant/proxy`), `grant_check`
(`POST /grant/check`), `grant_narrow` (`POST /grants/narrow`),
`grant_release` (`POST /grant/release`), `grant_tree`
(`GET /grant/tree`), `grant_approval` (`GET /grant/approvals/{id}`) and
`grant_runway` (`GET /grant/runway`). Each tool calls its route with the same token, so
a tool can do only what the grant allows.

When the end user has no connection for an integration of the grant, the
`proxy` tool asks the user to connect one. A client that declares URL
elicitation (MCP 2026-07-28) gets an `InputRequiredResult` that opens the
connect page. It retries after the user connects. Another client gets a
tool error with the link.

The connect page belongs to the app: set `grant_connect_url` on the
environment (`SAN_MATEO_<ENV>_GRANT_CONNECT_URL` on the server). San Mateo
adds `integration` and `grant_id` to its query, and nothing else. The page
signs in the end user, reads the grant with `GET /grants/{grant_id}`,
checks that the grant is for that end user, and makes a connect session.
With no connect page, an agent gets no link. See
[ADR 0016](docs/adr/0016-grant-mcp-and-url-connect.md).

### Sign in from an MCP client

An MCP client can sign in with OAuth, with no pasted key. San Mateo is the
authorization server of `/mcp` and `/grant/mcp`. It has no user accounts,
so the app signs in the person and approves each request.

1. Set `oauth_login_url` on the environment
   (`SAN_MATEO_<ENV>_OAUTH_LOGIN_URL` on the server). The issuer of the
   environment is `<server_url>/oauth2/<env>`.
2. A 401 of an MCP endpoint has `WWW-Authenticate` with
   `resource_metadata`. The client reads
   `/.well-known/oauth-protected-resource/mcp` (or `/grant/mcp`) and
   `/.well-known/oauth-authorization-server/oauth2/<env>`.
3. The client sends the browser to `/oauth2/<env>/authorize`. Its
   `client_id` is the https URL of its Client ID Metadata Document. San
   Mateo fetches the document with the SSRF checks of the proxy and no
   redirect, and checks `client_id` and `redirect_uri`. The redirect URI
   must be an `https` URL, or an `http` URL of this computer (`localhost`,
   `127.0.0.1` or `[::1]`). PKCE S256 and
   `resource` are required. San Mateo sends the browser to the login page
   with `request_id` only.
4. The login page signs in the person and reads the request with
   `GET /oauth2/requests/{id}` (scope `environment:mcp_sign_ins:read`). It
   shows `client_name` and `redirect_host`. Then it calls
   `POST /oauth2/requests/{id}/approve` or `/deny` (scope
   `environment:mcp_sign_ins:write`), and sends the browser to
   `redirect_to`.
   - For `/mcp`, the approval is `{"scopes": [...], "expires_in_ms": n}`.
     The scopes must include `environment:mcp`, and the caller must have
     each one.
   - For `/grant/mcp`, it is the input of a root grant with no name:
     `end_user_id`, `integrations`, `expires_in_ms`, `max_uses` and
     `require_purpose`. With `require_purpose: true`, the grant refuses a
     call with no goal or no intent. The caller needs
     `environment:grants:create`.
5. The client posts the code to `/oauth2/<env>/token` with its
   `code_verifier`. A code works one time and for 60 seconds. For `/mcp`
   the token is an API key with an expiry. For `/grant/mcp` it is a grant
   token.
6. For a refresh token, add `refresh_for_ms` to the approval: the life of
   the whole sign-in. The client gets one only when it lists
   `refresh_token` in the `grant_types` of its metadata document, or asks
   for `offline_access` (`refresh` in `GET /oauth2/requests/{id}` shows
   it). Each access token lives `expires_in_ms`, but never past the end of
   the sign-in. A refresh rotates the refresh token and removes the old
   access token. A used refresh token that comes back revokes the
   sign-in. So does a refresh after the owner, the holder or a security
   event revoked the current grant. The client revokes a sign-in with
   `/oauth2/<env>/revoke`.

#### Enterprise sign-in with an ID-JAG

A company IdP can decide which agent reaches San Mateo, with no consent
page. The MCP client changes the ID token of the person for an ID-JAG at
the IdP (the MCP Enterprise-Managed Authorization extension), and sends it
to `/oauth2/<env>/token` with the JWT bearer grant. List the IdP in the
environment:

```toml
[san_mateo]
environment = "prod"

[[san_mateo.trusted_issuer]]
issuer = "https://acme.okta.com"
jwks_uri = "https://acme.okta.com/oauth2/v1/keys"
end_user = "sub"            # or "aud_sub" or "email"
end_user_prefix = "acme:"
mcp_scopes = ["environment:mcp", "environment:connections:list"]
integrations = [{ key = "github", write = false }]
expires_in_ms = 3600000
require_purpose = true      # each grant needs a goal and an intent
```

- The client authenticates with `private_key_jwt`. Its metadata document
  has `jwks` or `jwks_uri`.
- The ID-JAG has `typ` `oauth-id-jag+jwt`, RS256 or ES256, `aud` equal to
  the issuer of the environment, the `client_id` of the client, and a life
  of 10 minutes or less. Each ID-JAG and each client assertion works one
  time.
- The settings of the issuer are the most access. A `scope` claim can
  narrow them: scopes for `/mcp`, `integration:<key>:read` or
  `integration:<key>:write` for `/grant/mcp`.
- The reply has no refresh token. The client gets a new ID-JAG.

An environment with only trusted issuers needs no login page. See
[ADR 0021](docs/adr/0021-id-jag-bearer-grant.md).

#### Workload identity and token exchange

A workload with its own identity, such as an agent with a SPIFFE
JWT-SVID or a CI job with an OIDC token, gets a grant with no secret. It
sends its token to `/oauth2/<env>/token` with the JWT bearer grant (the
MCP workload identity federation shape). List the issuer:

```toml
[san_mateo]
environment = "prod"

[[san_mateo.trusted_workload]]
issuer = "https://spire.acme.internal"
jwks_uri = "https://spire.acme.internal/keys"
trust_domain = "acme.internal"   # each sub is spiffe://acme.internal/...
subjects = ["spiffe://acme.internal/ns/agents/sa/coder"]
end_user_id = "acme-agents"      # default: the sub
integrations = [{ key = "github", write = true }]
expires_in_ms = 1800000
single_use = false               # a JWT-SVID is reused until it expires
```

An agent with a grant hands part of it to a sub-agent with RFC 8693
token exchange. The sub-agent proves who it is with its own workload
token:

```text
POST /oauth2/prod/token
grant_type=urn:ietf:params:oauth:grant-type:token-exchange
subject_token=smg_...          (the grant of the agent)
subject_token_type=urn:ietf:params:oauth:token-type:access_token
actor_token=eyJ...             (the JWT-SVID of the sub-agent)
actor_token_type=urn:ietf:params:oauth:token-type:jwt
scope=integration:github:read
```

- The reply is a child grant token. Each integration gets the lowest
  access of the parent grant, the trust of the actor issuer and `scope`.
  A Verus proof shows that the child never allows a call that the parent
  or the actor trust refuses.
- The child records the workload as its `actor` (`issuer`, `subject`).
  `GET /grants` and the grant tree show it.
- With no `actor_token`, the holder narrows for itself, as with `POST
  /grants/narrow`.
- The assertion `aud` is the issuer of the environment or its token
  endpoint. Its life is at most `max_assertion_life_ms` (10 minutes by
  default). With `single_use` (the default) it needs a `jti`, and each
  `jti` works one time.

See [ADR 0048](docs/adr/0048-token-exchange-and-workload-identity.md).

#### Revocation signals (SSF)

The IdP can also end the grants of a person when it ends the session of
the person. San Mateo is an SSF receiver: the IdP pushes a signed Security
Event Token to `POST /ssf/<env>/push` (RFC 8935). List the transmitter:

```toml
[[san_mateo.signal_issuer]]
issuer = "https://acme.okta.com"
jwks_uri = "https://acme.okta.com/oauth2/v1/keys"
subject = "iss_sub"         # or "email" or "opaque"
end_user_prefix = "acme:"   # the prefix of the ID-JAG issuer
authorization_env = "ACME_SSF_AUTHORIZATION"   # optional
```

- The SET has `typ` `secevent+jwt`, RS256 or ES256, `aud` equal to the
  push URL (or `audience`), a `jti`, and an `iat` of less than one day
  ago. A `jti` works one time.
- A CAEP `session-revoked`, a CAEP `credential-change` with `change_type`
  `revoke` or `delete`, and a RISC `account-disabled`, `account-purged`,
  `credential-compromise` or `sessions-revoked` event revoke each live
  grant of the end user, and the grants narrowed from them. Each grant
  sign-in of the end user ends too: it cannot refresh, also when its
  access token was expired before the event.
- A SET with more than one event revokes when any of them revokes.
- Other events, the verification event, a replay, and a `session-revoked`
  that names a `session` and no `user` get 202 and change nothing. A
  refused SET gets the RFC 8935 error object.

San Mateo can also be the transmitter. It signs a SET when a grant ends
early (the owner revokes it, the holder releases it, a security event
revokes it, or it uses its last call) or when a connection is deleted,
and pushes it to each stream:

```toml
[san_mateo.signal_transmitter]
signing_key_env = "SAN_MATEO_SSF_SIGNING_KEY"   # RS256 PEM
key_id = "ssf-1"

[[san_mateo.signal_transmitter.stream]]
endpoint_url = "https://rp.example.com/ssf/push"
authorization_env = "RP_SSF_AUTHORIZATION"      # optional
```

- The issuer is `<server_url>/ssf/<env>`. The key set is at
  `/ssf/<env>/jwks.json`, the SSF metadata at
  `/.well-known/ssf-configuration/ssf/<env>`.
- A grant gives a CAEP `session-revoked` with a `complex` subject:
  `session` is the grant. Each live grant below it gives one too. Only a
  revocation of the owner also names the end user, as `user`: a San Mateo
  receiver ends each grant of that person. A deleted connection gives a
  CAEP `credential-change` with `change_type` `delete`.

See [ADR 0044](docs/adr/0044-revocation-signals.md).

A server with more than one sign-in environment lists each issuer in the
resource metadata, in the order of the configuration. Many clients use the
first one. With a `server_url` that has a path, route `/.well-known/` of
the host to San Mateo. See
[ADR 0018](docs/adr/0018-mcp-authorization-server.md).

## Audit export

San Mateo logs each grant call, with its verdict. `GET /audit/ocsf` returns
that log as [OCSF](https://schema.ocsf.io/1.3.0/classes/api_activity) 1.3.0
API Activity events, for a SIEM. The key needs the scope
`environment:audit:read`, and it reads no other data.

```text
GET /audit/ocsf?limit=500
GET /audit/ocsf?limit=500&cursor=<next_cursor>
```

- The body is `{"data": [...], "next_cursor": "..."}`. A null cursor means
  no more rows exist now. Keep the last cursor and ask again later. Rows
  after that cursor can come again: `metadata.uid` is the id of the call.
- The events come in the order in which the calls ended. `time` is the
  start of a call, so it can go back. A slow call comes after the calls
  that ended before it, and a collector that keeps its cursor gets it.
- A client that hangs up before the reply does not keep its call out of
  the log. The call to the provider stops and no retry goes out. The event
  is `Failure` with severity `Low` and no provider status: the provider
  possibly did the call. A tool call runs to its end.
- A cursor of a call that is not in the log, for example after a restore of
  an old backup, gives 400. Start again with no cursor.
- `actor.user.uid` is the end user, `actor.session.uid` the grant, and
  `actor.app_name` the name of the grant.
- A refused call is `Failure` with severity `Medium`. An allowed call with
  a provider status of 400 or more is `Failure` with severity `Low`.
- An event has no token, secret or query string. The goal and the intent
  of a call, when the agent sent them, are in `api.request.data`.
- `unmapped.san_mateo.act` is the grant of the call and
  `unmapped.san_mateo.actchain` the grants above it, root first, as in the
  transaction token. `actchain_truncated` is `true` when a grant of the
  chain is gone. See [ADR 0045](docs/adr/0045-readable-delegation-chain.md).

See [ADR 0022](docs/adr/0022-ocsf-audit-export.md).

## Security

- **At rest.** San Mateo seals credentials, client secrets, PKCE verifiers
  and records with AES-256-GCM. The AAD binds each value to its row, so a
  value copied to a different row does not open. See
  [ADR 0003](docs/adr/0003-row-bound-encryption.md).
- **In transit.** Outbound TLS uses rustls with `aws-lc-rs`. The default
  offers the hybrid post-quantum group `X25519MLKEM768` first, then
  classical groups for upstreams without ML-KEM. `post-quantum-only`
  offers only ML-KEM groups on TLS 1.3. `cnsa2` offers only `MLKEM1024`
  with `TLS13_AES_256_GCM_SHA384`. With a strict value, an upstream
  without ML-KEM fails the handshake and gets no request. Set it with
  `SAN_MATEO_TLS_KEY_EXCHANGE`, the plugin key `tls_key_exchange`, or
  `SanMateoBuilder::tls_key_exchange`. See
  [ADR 0009](docs/adr/0009-post-quantum-tls.md).
- **Keys.** Keep `SAN_MATEO_ENCRYPTION_KEY` in a secret store. To rotate,
  set a new key and move the old one to `SAN_MATEO_OLD_ENCRYPTION_KEYS`.
  Set `SAN_MATEO_LOOKUP_KEY_ID` to the first key id: the lookup hashes of
  secret keys, tokens and records use it. The server and the autumn plugin
  do not start with old keys and no lookup key id. Then end the rotation:
  see [Rotate the encryption key](#rotate-the-encryption-key).
- **Scopes.** [`policy::scope_grants`](crates/san-mateo/src/policy.rs)
  decides each scope check. The Verus spec proves that a scope stays in its
  resource, that only a `*_credentials` scope shows credentials, and that
  only `environment:*` manages API keys. A route that is not in the route
  list needs full access.
- **Lookups.** San Mateo finds secret keys, connect session tokens and
  OAuth state by their HMAC-SHA256 hash. The store keeps only the hashes of
  tokens and state. San Mateo compares secret keys in constant time.
- **Proxy.** The proxy does not follow redirects. `Base-Url-Override` must
  use HTTPS and the provider host or a host in `SAN_MATEO_ALLOWED_HOSTS`.
  The proxy rejects internal IP literals (private, loopback, link-local,
  shared, multicast, reserved), also inside IPv6 forms (mapped, NAT64,
  6to4). It also rejects `localhost` names. See
  [ADR 0004](docs/adr/0004-proxy-retry-and-ssrf.md).
- **End-user hosts.** An end-user value can set the host of a provider
  URL. Such a value needs one of these: an `allowed` list in the catalog, a
  catalog `pattern` that fixes the domain, or a host in
  `SAN_MATEO_ALLOWED_HOSTS`. Values in the session defaults come from you
  and need no check.
- **Session defaults.** The end user holds the connect session token, so
  `GET /connect/session` shows `REDACTED` for a `connection_config` default
  that the catalog marks `secret` or `automated`, or does not have. Do not
  put a secret in `authorization_params`: these values go in the provider
  URL in the browser.
- **OAuth parameters.** An end user cannot set `client_id`,
  `client_secret`, `redirect_uri`, `state`, `scope`, `response_type` or the
  PKCE parameters. Session defaults can set them.
- **API keys.** The store keeps only the lookup hash of each `smk_` key.
  The secret shows one time. See
  [ADR 0011](docs/adr/0011-scoped-api-keys.md).
- **Auth modes.** `TWO_STEP` and `JWT` keep the inputs of the end user in
  the sealed credentials, to make the next token. GitHub App private keys
  are the sealed client secret of the integration. The `OAUTH1` temporary
  secret is sealed in the flow row. `installation_id` must be digits only.
  Each token URL goes through the SSRF check. See
  [ADR 0012](docs/adr/0012-token-making-auth-modes.md).
- **MCP.** Each MCP tool makes one REST call as the caller, so it needs
  the scope of that route. Path values are one encoded segment. A request
  with an `Origin` that is not the server URL gets 403. See
  [ADR 0013](docs/adr/0013-management-mcp-server.md).
- **Webhook overrides** must use HTTPS and a public host.
- **Provider webhooks.** San Mateo seals the integration webhook secret
  with the AAD of its row and compares signatures in constant time.
  [`policy::webhook_check`](crates/san-mateo/src/policy.rs) makes the
  accept decision. The Verus spec proves that a wrong or stale signature
  never goes through and that the `allow_unverified_webhooks` setting
  changes only webhooks that San Mateo cannot check. Without a provider
  signature, an unknown `connectionId` gives the same 401 as a wrong
  secret, so the route does not tell which connections exist. See
  [ADR 0010](docs/adr/0010-inbound-provider-webhooks.md) and
  [ADR 0063](docs/adr/0063-provider-webhook-blocks.md).
- **DNS.** The SSRF check reads IP literals. It does not resolve host names.
  Put a network policy in front of San Mateo if a provider host can resolve
  to a private address.
- **Logs.** San Mateo does not log tokens, secrets or bodies. `Debug`
  output of `Secret` and of the server settings hides the values.
- **Postgres TLS.** `PgStore::connect` makes a pool with no TLS. For TLS,
  make a pool with a TLS setup and use `PgStore::new`. Use a TLS setup
  with ML-KEM, for example rustls with `aws-lc-rs`.
- **SQLite.** `SqliteStore::open` holds one connection. Each write takes
  the write lock of the file. That suits one app or a small server. Use
  Postgres for many workers. See [ADR 0007](docs/adr/0007-sqlite-store.md).
- **SQLite in a replicated file.** `SqliteStore::with_connector` gets a new
  connection from your factory for each operation. It drops the connection
  after the operation. Set the pragmas in the factory, for example
  `wal_autocheckpoint = 0`. The store sets only the busy timeout and
  `foreign_keys`. It does not start a checkpoint, and the close of a store
  connection does not checkpoint. Let the factory refuse a connection when
  you have no fleet lease. Call `wait_idle` before you give up the lease.
  The replicator must read the file once, because a connection holds the
  WAL open only after its first read. See
  [ADR 0008](docs/adr/0008-sqlite-connector.md).
- **Crypto backends.** The transport of the core uses `aws-lc-rs` through
  rustls. `ring` stays in the build as the default provider of reqwest, for
  other reqwest clients of the app. The autumn plugin and the camel crate
  also use `aws-lc-rs` through `jsonwebtoken`.

### Rotate the encryption key

1. Add the new key to each server. When old and new servers run at the
   same time, first put the new key in `SAN_MATEO_OLD_ENCRYPTION_KEYS`: a
   server without it cannot open a value that it seals.
2. Make the new key the active key on each server, move the old key to
   `SAN_MATEO_OLD_ENCRYPTION_KEYS` and set `SAN_MATEO_LOOKUP_KEY_ID`.
3. Seal the stored values again. The servers can run:

```text
$ san-mateo reseal
1204 re-sealed, 0 changed at the same time, 0 busy, 0 unreadable
k1: lookup; 0 values; keep the key for the lookup hashes
k2: unused; 0 values; you can remove the key
k3: active; 1204 values (12 client secrets, 192 credentials, 1000 records)
```

`san-mateo keys` shows the keys and writes nothing. Run both commands with
the environment of the server. The exit code is 0 when the active key
seals each stored value, and 3 when it does not: run `reseal` again. A
`missing` key is one that stored values need and the server does not have.
In an app, use `SanMateo::encryption_keys` and `SanMateo::reseal`. An old
backup still needs its old key.

See [ADR 0052](docs/adr/0052-key-rotation-reseal.md).

## Development

```sh
cargo xtask fmt
cargo xtask clippy
SAN_MATEO_TEST_DATABASE_URL=postgres://sm:sm@localhost/sm_test cargo xtask test
SAN_MATEO_TEST_DATABASE_URL=postgres://sm:sm@localhost/sm_test cargo xtask coverage
```

CI runs each gate as one `cargo xtask` command. [docs/xtask.md](docs/xtask.md)
lists the commands.

- The Postgres tests run only when `SAN_MATEO_TEST_DATABASE_URL` is set.
  The SQLite tests always run. They use files in a temporary directory.
- `cargo test -p san-mateo-server --features sqlite` runs the server tests
  with SQLite. CI runs the server tests with and without the feature.
- `verus/policy.rs` holds the proofs: retry, backoff, refresh gate, refresh
  lease and fence, the SSRF IP classes, the inbound webhook decision and
  the scope relation. The test
  `policy::verus_bodies_match` fails when `src/policy.rs` and the spec are
  not the same. CI runs Verus.
- Set the git hooks: `git config core.hooksPath .githooks`.
- [docs/ac-evidence.md](docs/ac-evidence.md) lists each acceptance
  criterion and its evidence.

## License

Apache-2.0. San Mateo has no Nango code. It reads files in the Nango
`providers.yaml` format. See
[ADR 0001](docs/adr/0001-clean-room-and-nango-format.md).
