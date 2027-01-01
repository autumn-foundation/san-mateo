# Plan: San Mateo

Style: ASD-STE100. Short sentences. Active voice. One topic in each sentence.

## 1. Problem

Nango is an integration platform. It keeps OAuth tokens and API keys for the
users of a product. It refreshes tokens. It sends authorized calls to more
than 1,000 APIs through a proxy. It runs syncs and actions, and it keeps the
records that syncs make. Nango is TypeScript (about 40 packages) and uses the
Elastic License 2.0.

The autumn ecosystem is Rust:

- `autumn-web` is the web framework.
- `autumn-harvest` is the durable workflow engine.
- `harvest-camel` connects rust-camel routes to harvest.

The ecosystem has no integration auth layer. A harvest workflow that calls
HubSpot must keep its own OAuth token and refresh it. A camel route that calls
Salesforce must do the same.

San Mateo is a Rust integration platform with the core functions of Nango. It
is a clean-room implementation under Apache-2.0. It installs into each part of
the ecosystem.

No GitHub issue exists for this work. Section 9 gives the acceptance criteria.

## 2. Research (sources)

| Source | Finding | San Mateo use |
|---|---|---|
| `nango/packages/providers/providers.yaml` | 1,048 providers. 82% use `API_KEY` (348), `OAUTH2` (307), `OAUTH2_CC` (106), `BASIC` (101) or `NONE` (2). | Support these five modes in v0.1. Read the Nango YAML format. |
| `nango/packages/shared/.../refresh.ts` | Refresh margin 15 min. Failure cooldown 30 s. Exhausted after 4 failed days. Lock for each connection. | Same rules. Verus proof for the rules. |
| `nango/packages/shared/lib/services/proxy/*` | `Connection-Id`, `Provider-Config-Key`, `Retries`, `Base-Url-Override`, `Nango-Proxy-*` headers. Retries on 5xx, 429 and 401. Provider `retry.at` and `retry.after` headers. | Same headers. Safer retry rules. See ADR 0004. |
| `nango/packages/utils/lib/encryption.ts` | AES-256-GCM. No key rotation. No row binding. | AES-256-GCM with key ids and row-bound AAD. See ADR 0003. |
| `nango/packages/records` | Stable id from uuid v5. Content hash. `(updated_at, id)` cursor. | Same model. Keyed hash. |
| `nango/packages/webhooks` | `X-Nango-Hmac-Sha256` = HMAC-SHA256 of the body. | Same header, and `X-San-Mateo-Hmac-Sha256`. |
| `nango/packages/types/lib/*/api.ts` | JSON shapes of the public API. | Wire-compatible shapes for the core endpoints. |
| `autumn/autumn/src/plugin.rs` | `Plugin { name, build, contract }`. `nest` + `declare_plugin_routes`. | `SanMateoPlugin`. |
| `autumn-plugin-slack` | `HttpTransport` + `MemoryTransport`. Verus-proven policy. 85% coverage gate. | The same structure. |
| `autumn-harvest` | Activities are fn pointers. They read state with `ctx.state::<T>()`. One schedule for each workflow name. | Activities read `SanMateo` from state. A sync is an entity workflow with `timer` and `continue_as_new`. |
| `harvest-camel/src/route.rs` | 5xx, 408, 425 and 429 are retryable activity failures. | Same mapping for proxy failures. |
| `camel-component-api` 0.72 | `Component`, `Endpoint`, `BoxProcessor`. | `san-mateo:` producer. |

## 3. Brainstorming (use cases)

1. **Connect an account.** The product backend makes a connect session. The end user opens a link and grants access with OAuth, an API key, or a user name and password.
2. **Get a token.** The backend gets fresh credentials for a connection. San Mateo refreshes them when they expire soon.
3. **Proxy a call.** The backend sends `GET /proxy/crm/v3/contacts`. San Mateo adds the auth, retries on a rate limit, and gives back the reply.
4. **Run a sync.** A Rust sync function reads pages from the API and saves records. The backend reads the changes with a cursor.
5. **Run an action.** The backend calls a Rust action function with JSON input. It gets JSON output.
6. **Get events.** The backend gets signed webhooks for new connections, refresh failures and sync results.
7. **Use it in autumn.** One `.plugin(SanMateoPlugin::new())` call adds the API to an autumn app.
8. **Use it in harvest.** A workflow calls a provider API in an activity. A sync runs as a durable workflow.
9. **Use it in camel.** A route sends `to("san-mateo:hubspot?connectionId=c1&path=/crm/v3/contacts")`.
10. **Run it alone.** One binary runs the API with Postgres or in memory.
11. **Move from Nango.** A Nango SDK client points to San Mateo and works for the core endpoints.
12. **Later (not in scope):** TBA, CUSTOM, SIGNATURE and the other modes. (OAuth 1.0a, JWT, GitHub App and TWO_STEP are in AC6a, AWS_SIGV4 is in AC6d.) A React Connect UI. A dashboard. Deploy of TypeScript functions. Provider webhook routing scripts. MCP OAuth and agent sessions (the management MCP server with API keys is AC17b). Multi-account billing.

Selected scope: items 1 to 11.

## 4. Reverse brainstorming (how to make it fail)

| How to fail | Counter-measure |
|---|---|
| Leak tokens from the database. | Encrypt credentials with AES-256-GCM before the store gets them. The store never sees plaintext. |
| Move an encrypted token to a different connection row. | AAD binds the ciphertext to environment, integration and connection id. A moved row does not decrypt. |
| Lose all data when the key changes. | A key ring with key ids. Encrypt with the active key. Decrypt with any listed key. |
| Leak tokens in logs or panics. | `Secret` has a redacting `Debug`. Never log bodies or headers with auth. |
| Forge the OAuth callback (CSRF). | 256-bit random `state`. It is single use. It expires in 15 min. The store keeps only its hash. |
| Steal the authorization code. | PKCE S256, unless the provider sets `disable_pkce`. |
| Send credentials to an attacker host with `Base-Url-Override`. | Accept only the provider host or a host in the allow list. HTTPS only. Plain HTTP only when `allow_plain_http` is on (tests and local development). |
| Inject a host through `${connectionConfig.subdomain}`. | Check values against the provider `pattern`. Reject URL delimiters in values. Percent-encode values in URLs. An end-user value that sets a host needs an `allowed` list, a `pattern` that fixes the domain, or an allowed host. |
| SSRF to cloud metadata (`169.254.169.254`). | Reject internal IP literals (private, loopback, link-local and more) and `localhost` in upstream URLs, unless enabled for tests. |
| Send signed webhooks to an internal host. | A webhook override must use HTTPS and a public host. |
| Change `redirect_uri`, `state` or `scope` from the browser. | Reject reserved OAuth parameters from the end user. Only session defaults can set them. |
| Leak the token on an HTTP redirect. | The transport never follows redirects. |
| Record TLS traffic now and decrypt it later with a quantum computer. | The transport offers the hybrid ML-KEM group `X25519MLKEM768` first. Strict values refuse an upstream without ML-KEM. See ADR 0009. |
| Two refreshes at the same time. One rotated refresh token is lost. | Single flight in the process. A store lease across processes (120 s; a token call stops before the lease ends). Version check (CAS) on write. The write keeps the result only when the stored credentials did not change. The refresh runs in a tracked task, so a caller that goes away does not lose the new tokens. |
| An agent hangs up before the provider replies. The call is not in the audit log. | A tracked task waits for the end of each grant call and writes its entry. A hang-up stops the call to the provider, and the entry has no status (ADR 0014). |
| Lose the refresh token when the provider omits it. | Keep the old refresh token. |
| Refresh in a loop against a broken provider. | 30 s cooldown after a failure. Exhausted after 4 days with failures. |
| Do a `POST` two times after a 5xx. | Retry 5xx and network errors only for idempotent methods. A caller can opt in with `Retry-On`. |
| Wait for a long time on a large `Retry-After`. | Cap the wait. Give up above the cap. Proven in the Verus spec. |
| Retry for ever. | Bounded attempts (max 10). Proven in the Verus spec. |
| Use too much memory for a large upstream reply. | Cap the reply body (default 25 MiB). |
| Guess or brute force the secret key. | 256-bit random keys. Keyed hash lookup. Constant-time compare. |
| Reuse an expired connect session. | TTL 30 min. Checked at each use. The store keeps only the token hash. |
| A forged webhook to the product. | HMAC-SHA256 signature on the exact body bytes. |
| Duplicate records after a sync retry. | Stable record id from uuid v5. Content hash. Unchanged records give no event. |
| Lose records between two reads. | Cursor on `(updated_at, id)`. Strict tuple compare. |
| Two sync runs for one connection at the same time. | One run at a time for each (connection, sync). Harvest: concurrency key. |
| Copy Nango code under ELv2 into an Apache-2.0 crate. | Clean-room code. Read only the public file format and API shapes. The built-in catalog comes from public provider docs. See ADR 0001. |
| Tie the core to one framework. | The core crate has no autumn, harvest or camel dependency. Adapters are separate crates. See ADR 0005. |
| Tests need real providers. | `HttpTransport` trait with `MemoryTransport`. A local fake server tests the real transport. |

## 5. Six thinking hats

- **White (facts):** Nango has 1,048 providers in one YAML file. Five auth modes cover 82% of them. OAuth2 token replies are not uniform. `expires_in` can be seconds or milliseconds. The token can be under a nested path. Some providers need Basic client auth or a JSON body. autumn-web 0.8 uses diesel-async 0.9 and deadpool 0.13. autumn-harvest 0.7 uses the same pool type. A harvest schedule is unique for each workflow name. rust-camel 0.57 components implement `Component` and `Endpoint`. A producer is a `BoxProcessor`.
- **Red (feelings):** Users want `san.proxy(conn).get("/v3/contacts")` and nothing more. Users fear token leaks most. Users of Nango want their SDK calls to keep working.
- **Black (risks):** OAuth providers have many quirks. We cannot test all providers without accounts. Mitigation: a catalog that holds the quirks as data, the `MemoryTransport`, and a parse test over the full Nango YAML. Licence risk: Nango is ELv2. Mitigation: ADR 0001. Compile time is high with autumn, harvest and camel in one workspace. Mitigation: the core has few dependencies. The adapters are separate crates. Cross-process refresh needs a lock. Mitigation: a store lease with an expiry.
- **Yellow (benefits):** One Rust binary, low memory, no Redis. Durable syncs on harvest. Typed Rust syncs and actions. Row-bound encryption and key rotation. Provider data from the Nango format, so users can bring their own YAML.
- **Green (ideas):** Wire compatibility with the Nango API. A Verus-proven refresh and retry policy. Harvest `ActivityFailure` mapping that follows harvest-camel. A camel component, so all 30 camel connectors can feed San Mateo calls. A minimal hosted connect page, so no React app is needed.
- **Blue (process):** Write the Verus spec for the policy first. Write failing tests (RED). Implement (GREEN). Refactor with tests green. Do this for each crate. Then review with agents from several angles. Then check each AC with evidence.

## 6. Design

```mermaid
flowchart LR
  subgraph Product
    BE[Backend] -->|Bearer secret or API key| API
    AG[Agent] -->|MCP, scoped API key| MCP
    FE[End user browser] -->|connect session| CONNECT
  end
  subgraph SanMateo[san-mateo core]
    API[REST API: axum Router, scope for each route] --> SVC[SanMateo service]
    MCP[MCP server] -->|one REST call for each tool| API
    IN[Provider webhooks] --> SVC
    CONNECT[connect page, OAuth2, OAuth1, GitHub App, JWT, two-step, API key, basic] --> SVC
    SVC --> CAT[Catalog: Nango-format YAML]
    SVC --> POL{{policy: Verus-proven}}
    SVC --> KR[KeyRing: AES-256-GCM]
    SVC --> ST[(Store trait)]
    SVC --> TR[HttpTransport]
    SVC --> FN[Sync and Action registry]
    SVC --> WH[Webhook sender]
  end
  ST --> MEM[MemoryStore]
  ST --> PG[(san-mateo-postgres)]
  ST --> SQ[(san-mateo-sqlite)]
  TR -->|no redirects| P[(Provider APIs)]
  P -->|signed webhooks| IN
  WH -->|HMAC-SHA256| BE
  subgraph Ecosystem
    AUT[autumn-plugin-san-mateo] --> API
    HAR[san-mateo-harvest] --> SVC
    CAM[san-mateo-camel] --> SVC
    BIN[san-mateo-server] --> API
  end
```

### 6.1 Crates

| Crate | Contents | Depends on |
|---|---|---|
| `san-mateo` | Core. Model, catalog, templates, policy, crypto, OAuth2, transport, proxy, pagination, records, store trait, memory store, syncs and actions, webhooks, service, axum API. | tokio, axum, reqwest and rustls with `aws-lc-rs` (ML-KEM, ADR 0009), aes-gcm, hmac, sha1 (OAuth 1.0a), sha2, tower, serde, serde_norway (YAML). |
| `san-mateo-postgres` | `PgStore` with diesel-async. SQL migrations. | `san-mateo`, diesel 2.4, diesel-async 0.10, deadpool 0.13. |
| `san-mateo-sqlite` | `SqliteStore` with rusqlite (bundled). SQL migrations. `with_connector` (ADR 0008). | `san-mateo`, rusqlite 0.42. |
| `san-mateo-server` | The `san-mateo` binary. Config from env vars. | `san-mateo`, `san-mateo-postgres`, `san-mateo-sqlite` (feature `sqlite`). |
| `autumn-plugin-san-mateo` | `SanMateoPlugin` for autumn-web 0.12. | `san-mateo`, `autumn-web`. |
| `san-mateo-harvest` | Activities and workflows for autumn-harvest 0.12. | `san-mateo`, `autumn-harvest`. |
| `san-mateo-camel` | `san-mateo:` component for rust-camel 0.72. | `san-mateo`, camel crates. |

### 6.2 Core modules (`san-mateo`)

- `policy`: pure functions. Token expiry, refresh gate, failure count, retry decision, backoff, refresh lease, SSRF IP classes, inbound webhook decision, scope relation. Verified core. A ghost model proves the refresh lease and the version fence. Same text as `verus/policy.rs`.
- `clock`: `Clock` and `Entropy` seams. System and fixed versions.
- `secret`: `Secret` string with a redacting `Debug`.
- `crypto`: `KeyRing`. AES-256-GCM seal and open with AAD. Keyed hash for lookups.
- `provider`: Nango-format provider model, `AuthMode`, `Catalog` (YAML, aliases, built-in catalog).
- `template`: `${...}` interpolation, `||` fallback, `base64(...)`, URL-safe values.
- `credentials`: `Credentials` enum. Nango-compatible JSON.
- `oauth2`: authorize URL, PKCE, token request, token reply parse, refresh request, client credentials request.
- `oauth1`: RFC 5849 signature base string, HMAC-SHA1 and PLAINTEXT, `Authorization` header (ADR 0012).
- `tokens`: TWO_STEP token request and reply, HS256 and RS256 JWTs, GitHub App JWT and installation token reply (ADR 0012).
- `scopes`: Nango scope parse and `ScopeSet` checks over `policy::scope_grants` (ADR 0011).
- `inbound`: signature facts, shared secrets, challenge reply and event type of provider webhooks (ADR 0010).
- `transport`: `HttpTransport`, `ReqwestTransport`, `MemoryTransport`.
- `proxy`: upstream URL, auth headers, header rules, SSRF checks, retry loop.
- `paginate`: cursor, link and offset pagination.
- `records`: stable id, keyed content hash, classify, cursor codec.
- `store`: `Store` trait, stored types, `MemoryStore`, and a shared conformance test suite.
- `functions`: `SyncFunction` and `ActionFunction` traits, contexts, `Registry`.
- `webhook`: outbound event types, signer, sender with bounded retry.
- `service`: `SanMateo` facade and builder. Connect sessions, auth flows, integrations, connections, refresh, proxy, records, syncs, actions, in-process scheduler.
- `api`: axum `Router` with the public REST API, the connect page and the management MCP server (`api::mcp`, ADR 0013).
- `error`: `Error` with stable codes. JSON `{"error":{"code","message"}}`.

### 6.3 Data flow: OAuth2

1. Backend: `POST /connect/sessions` gives `{token, connect_link, expires_at}`.
2. Browser: `GET /oauth/connect/{integration}?connect_session_token=...`.
3. San Mateo stores an OAuth session (state hash, sealed PKCE verifier, connection config). It replies 302 to the provider.
4. Provider: redirect to `GET /oauth/callback?code&state`, or to `GET /oauth/callback/{integration}` with `custom.own_callback` (ADR 0058).
5. San Mateo takes the session (single use) and posts the token request.
6. San Mateo parses the reply, seals the credentials and stores the connection.
7. San Mateo sends the `auth` webhook and shows a result page.

### 6.4 Data flow: refresh

1. A caller asks for a connection.
2. `policy::token_expired(now, expires_at, buffer)` decides. A token in the first half of its life since the last refresh waits.
3. `policy::refresh_gate` blocks a refresh in cooldown or after exhaustion (unless forced by the API). A 401 from the proxy does not force.
4. Single flight: one refresh for each connection key in the process. A forced refresh uses the result of a refresh that started after the call.
5. The store lease blocks other processes. After the lease, read the row again. If it is fresh, use it.
6. Write with a version check, and only when the stored credentials are the credentials that the refresh started from. The first write uses the row of step 5. When its version is old, read the row again and write again.
7. When an automatic refresh fails, a token that is still valid comes back. The failure is stored.

### 6.5 Data flow: proxy

1. Resolve the connection with fresh credentials.
2. Build the upstream URL from `proxy.base_url` or a checked `Base-Url-Override`.
3. Add provider headers and query (interpolated), auth headers, and caller `San-Mateo-Proxy-*` / `Nango-Proxy-*` headers.
4. Send with no redirect.
5. `policy::decide` gives done, retry with a wait, or give up.
6. On a 401 for a mode that refreshes (OAuth2 with a refresh token, client credentials, TWO_STEP, JWT, APP, MCP_OAUTH2 or ATPROTO_OAUTH2 with a refresh token), refresh one time (with the cooldown and the exhaustion gate) and send again. An OAUTH1 call gets a new signature for each send. An ATPROTO_OAUTH2 call gets a new DPoP proof for each send, and one more send when the server asks for a nonce.
7. Return status, safe headers and body.

### 6.6 Data flow: inbound provider webhook

1. Provider: `POST /webhook/{env}/{integration}`.
2. San Mateo answers a URL check (`challenge`), if the body is one.
3. San Mateo finds the connections with the `routing` rules, or with `connectionId` in the query.
4. San Mateo checks the signature (integration secret) or the shared secret of the connection. `policy::webhook_check` gives verified, unverified or reject.
5. For each connection: a `forward` webhook to the product, and the `on_webhook` handlers of the syncs that subscribe to the event type.

### 6.7 Data flow: MCP tool call

1. Agent: `POST /mcp` with `tools/call` and an API key with `environment:mcp`.
2. San Mateo builds one REST request from the arguments. Path values are one encoded segment.
3. The REST router runs the request with the principal of the caller, so the route scope check applies.
4. The REST reply becomes the tool result. A non-2xx reply has `isError: true`.

## 7. Delivery semantics

- Outbound webhooks are at least once, with bounded retries. A product must remove duplicates.
- Proxy calls are at most once for non-idempotent methods, unless the caller opts in with `Retry-On`.
- Harvest activities are at least once. The activity forwards the harvest idempotency key as `Idempotency-Key` when the caller sets `forward_idempotency_key`.
- In-process syncs are not durable. Use `san-mateo-harvest` for durable syncs.

## 8. Wire compatibility with Nango

San Mateo uses the same paths and JSON shapes as the Nango public API for:
`/connect/sessions`, `/connect/sessions/reconnect`, `/connect/session`,
`/oauth/connect/:key`, `/oauth/callback`, `/oauth/callback/:key`, `/oauth/callback/:key/:issuer_tag`, `/oauth/client/:env/:key`, `/oauth2/auth/:key`,
`/api-auth/api-key/:key`, `/api-auth/basic/:key`,
`/auth/unauthenticated/:key`, `/connections`, `/connections/:id`,
`/connections/metadata`, `/connection`, `/connection/:id`,
`/integrations`, `/integrations/:key`, `/providers`, `/providers/:name`,
`/proxy/*`, `/records`, `/sync/trigger`, `/sync/pause`, `/sync/start`,
`/sync/status`, `/sync/update-connection-frequency`, `/records/prune`,
`/action/trigger`, `/connections/:id/tools/:name/calls`,
`/auth/two-step/:key`, `/auth/aws-sigv4/:key`, `/auth/jwt/:key`, `/webhook/:env/:key`,
`/environment/webhook-signing-key/rotate`, `/environments/:env/api-keys`,
`/environments/:env/api-keys/:id`, `/mcp`.
San Mateo adds `/environments/:env/api-keys/reach` and
`/environments/:env/api-keys/:id/reach` (the reach of key scopes, ADR 0025),
`/integrations/:key/scope-gaps` (the connections that lack a scope of
the integration, ADR 0031), `/integrations/:key/delete-impact` (what a delete of
the integration ends, ADR 0051), `/connections/:id/check` (does the provider
still accept the credentials, ADR 0062), `/health/connections` (the connections
that need a reconnect, a refresh or a review, ADR 0033),
`/explain/proxy/:path` (what a proxy call would send, with no send, ADR
0034), `/explain/webhook/:key` (what San Mateo would do with a provider
webhook, with no forward, ADR 0035), `/grants/:id/fit` (the
narrowest grant that allows each past call, ADR 0038),
`/grants/:id/fit/paths` (that grant with the path patterns of the past
calls, ADR 0055), `/grants/:id/rehearse` (what a narrower grant would do
with the past calls, ADR 0057), `/grant-approvals/:id/history` (how a person decided
the earlier calls that are like a held call, ADR 0056), and
`/grants/access` (what the agents of one person can reach now) and
`/grants/revoke` (one call that stops all of them, ADR 0060), and
`/grants/:id/tree` (the delegation tree of a grant, with the standing
and the shared calls of each grant in its chain, ADR 0039), and
`/grant/release` (the holder of a grant token ends its grant or a grant
below it, ADR 0040), `/grant/tree` (the holder of a grant token
sees the tree below its grant, ADR 0041), and `/grants/:id/runway` and
`/grant/runway` (when a grant stops, at its expiry or when the calls of
its chain run out at a recent rate, ADR 0042), and
`/grant/tools/:key/:name` (a tool call with a grant that names the tool,
ADR 0047), and `/connections/:id/tools` and `/grant/tools/:key` (the
tools of a connection, also those of a remote MCP server, and the ones that
a grant can call, ADR 0067), and `/sync/rehearse` (what a run of a sync would change, with
no write, ADR 0061).
The binary adds `san-mateo catalog-diff <file>...`: what a new provider
catalog changes for the integrations in use, and each new host that gets
a secret, the tokens or the end user, with exit code 3 to stop a deploy
(ADR 0054).
San Mateo also has `/health`, `/openapi.yaml` (the OpenAPI 3.1 document; `tests/openapi.rs` checks it against `api::ROUTES`) and the
connect page `/connect`. `api::ROUTES` lists all routes. Differences are in
`README.md`.

## 9. Acceptance criteria

- **AC1 Catalog.** San Mateo reads the Nango `providers.yaml` format, with aliases. It ignores unknown fields. A built-in catalog of 25 or more providers, written from public provider docs, covers each supported auth mode. A test parses the full Nango file when one is available. `GET /providers` and `GET /providers/:name` work.
- **AC2 Templates.** Interpolation supports `${a.b}`, `||` fallback, and `base64(...)`. A missing value gives an error. A header, parameter or claim of an authorization or token request is left out when each missing value is an optional field of the catalog. URL templates percent-encode values. Values with URL delimiters are rejected in host positions.
- **AC3 Integrations.** Create, read, update, list and delete integrations for each environment. The client secret is sealed at rest and never returned. The provider must exist in the catalog.
- **AC4 Connect sessions.** `POST /connect/sessions` takes end user, organization, allowed integrations, config defaults, tags and webhook override. The webhook override must use HTTPS and a public host. The token is `smcs_` plus 64 hex chars. The store keeps only its keyed hash. The TTL is 30 min. `GET` and `DELETE /connect/session` work. An expired or unknown token gives 401.
- **AC5 OAuth2 authorization code.** `/oauth/connect/:key` gives 302 with `state` (256 bits, single use, 15 min) and PKCE S256 (unless disabled). It sends interpolated authorization params. It rejects reserved params (`client_id`, `client_secret`, `redirect_uri`, `state`, `scope`, `response_type`, PKCE) from the end user. `scope` holds the integration scopes, or the provider `default_scopes` when the integration has none, joined with the provider separator. Session `user_scopes` go in `connection_config.user_scope`, and for Slack also in `user_scope`. They never replace `scope`. `/oauth/callback` exchanges the code (form or JSON body, Basic or body client auth). It parses the reply (alternate path, `expires_in` or `expires_at`, milliseconds unit, metadata). It stores the connection, sends the `auth` webhook, and shows a result page.
- **AC6 Other auth modes.** `OAUTH2_CC`, `API_KEY`, `BASIC` and `NONE` make connections. When the provider has `proxy.verification`, San Mateo checks the credentials first. A failed check gives 400 `connection_test_failed` and no connection.
- **AC6a Token-making auth modes.** `TWO_STEP`: `POST /auth/two-step/:key` sends the provider token request (`token_headers` and `token_params` templates over `credentials` and `connectionConfig`, JSON or form body) and reads `token_response` (`expireIn` or `expireAt`). `JWT`: `POST /auth/jwt/:key` signs HS256 or RS256 (`signature.protocol`) with the `token` block claims, `iat` and `exp`. A `TWO_STEP` provider with a `token` block gets a signed `${token}`, and one with an `assertion` block of type `jwt` a signed `${credentials.assertion}`, new for each token request (RS256, RS384, PS256, ES256, ES384). `additional_steps` run in order and read the earlier replies as `${stepN}`. Both keep the end-user fields sealed and make the next token at refresh. `APP`: `/oauth/connect/:key` sends the end user to `<app_link>/installations/new` with `state`; the callback takes `installation_id` (digits only) and gets an installation token with an RS256 app JWT (`iss` = app id, `iat` 60 s back, `exp` 9 min); refresh gets a new one. `OAUTH1`: request token, authorize with `oauth_token`, access token with `oauth_verifier` (RFC 5849, `HMAC-SHA1` or `PLAINTEXT`); the temporary secret is sealed in the flow row; each proxy call is signed. The built-in `github-app` provider uses `APP`.
- **AC6b Sign-in to remote MCP servers.** `MCP_OAUTH2` (ADR 0064): the rendered `proxy.base_url` is the MCP server URL. San Mateo discovers the authorization server (RFC 9728, RFC 8414, OpenID Connect discovery), requires PKCE S256, sends `resource`, checks `iss` (RFC 9207), and ends a flow only at the callback of its issuer (`/oauth/callback/:key/:issuer_tag`). The client is the one of the integration (pinned to `custom.mcp_issuer`), else the document at `/oauth/client/:env/:key/:issuer_tag`, else a dynamic registration when `custom.mcp_dynamic_registration` is `"true"` (default off). `policy::oauth_client_choice` and `policy::iss_accepted` with Verus proofs. The built-in `mcp-generic` provider takes the server URL from the end user. `/proxy/` sends to the exact server URL. The tool routes list and call the tools of the server, and a grant that names tools closes the raw messages (`policy::tool_server_check`, ADR 0067).
- **AC6c AT Protocol sign-in.** `ATPROTO_OAUTH2` (ADR 0066): the end user gives a handle, a DID or a server URL in `connection_config.handle`. San Mateo finds the DID (DNS-over-HTTPS, then HTTPS), checks that the DID document names the handle, and discovers the PDS and its authorization server. The flow uses PAR, PKCE S256, a client assertion (ES256) and DPoP (ES256) with server nonces. The client document is at `/oauth/client/:env/:key`. `policy::atproto_session_check` with a Verus proof accepts only a DPoP token with the `atproto` scope, for the account of the flow, from the server that the identity names. A refresh reads the identity again before it uses the refresh token. The proxy signs each send and answers a nonce request with one more send. The built-in providers are `bluesky` and `atproto`.
- **AC6d AWS signatures.** `AWS_SIGV4`: `POST /auth/aws-sigv4/:key`. With a client id on the integration, San Mateo assumes `role_arn` with an external ID that is fixed for one end user, and refuses a role that opens with no external ID. An import of a role gets the same check. Refresh assumes the role again. With no client id, it takes access keys and checks them with `GetCallerIdentity`. Each proxy call is signed (Signature Version 4), and a caller cannot set the signature headers. ADR 0065.
- **AC7 Encryption.** AES-256-GCM, random 96-bit nonce, AAD bound to the row identity. Key ring with key ids. Rotation keeps old data readable. The key report shows what each key still seals, and the re-seal moves the values of old keys to the active key (ADR 0052). No plaintext secret goes to the store, logs or `Debug` output.
- **AC8 Connections API.** List connections (filter by integration and end user). Get one with credentials: San Mateo refreshes when needed or with `force_refresh`. The reply hides refresh tokens unless `refresh_token=true`. Delete gives 200 `{"success":true}` and sends a `deletion` webhook. Set and update metadata. Patch tags, end user and webhook override. `POST /connections` imports a connection. To replace a connection that exists, the key must also have `environment:connections:update`.
- **AC9 Refresh.** Expired when `expires_at - now < buffer` (default 15 min, provider `token_expiration_buffer`). Single flight in the process. A store lease across processes. The old refresh token stays when the reply has none. 30 s cooldown after a failure. Exhausted after 4 days with failures. A refresh failure sends an `auth` webhook with `operation: refresh` and `success: false`. The first success after a failure sends one with `success: true`. A background sweep refreshes tokens that expire soon. It does not read connections that no refresh can renew (ADR 0059).
- **AC10 Proxy.** `ALL /proxy/*` with `Connection-Id`, `Provider-Config-Key`, `Retries`, `Retry-On`, `Base-Url-Override` and `San-Mateo-Proxy-*` / `Nango-Proxy-*` headers. Auth goes in by mode. Provider headers and query are interpolated. Hop-by-hop headers are removed in both directions. The reply body is capped. Redirects are not followed. A 401 on OAuth2 causes one refresh and one more send.
- **AC11 Retry policy.** 429 retries for all methods. 5xx and network errors retry only for idempotent methods, or when `Retry-On` (or the provider `retry.error_code`) lists the status. The wait comes from `Retry-After` or provider `retry.at` / `retry.after` headers, else capped exponential backoff. A wait above the cap gives up. Attempts are bounded.
- **AC12 SSRF.** `Base-Url-Override` must use HTTPS and the provider host or an allowed host. San Mateo rejects internal IP literals unless enabled. It checks interpolated host values. An end-user value that sets a host needs an `allowed` list, a `pattern` that fixes the domain, or an allowed host.
- **AC13 Pagination.** Cursor, link and offset pagination from the provider `proxy.paginate` config, with caller overrides and a page limit.
- **AC14 Records.** Batch save and delete with stable ids and a keyed content hash. Outcomes: added, updated, unchanged, deleted. `GET /records` with `model`, `cursor`, `modified_after`, `limit` (1 to 10,000), `filter` and `ids`. Each record has `_nango_metadata` with `first_seen_at`, `last_modified_at`, `last_action`, `deleted_at` and `cursor`. Records are sealed at rest. `PATCH /records/prune` empties the data of records up to a cursor and sets `pruned_at`; the metadata stays, and a save of the same data puts the data back as unchanged.
- **AC15 Syncs and actions.** Rust `SyncFunction` and `ActionFunction` traits with a context (proxy, batch save, batch delete, metadata, last sync time). A registry. `POST /sync/trigger`, `GET /sync/status`, `POST /action/trigger`, and `POST /connections/:id/tools/:name/calls` (Nango tools; without `Provider-Config-Key` the connection id must be unique, else 400 `ambiguous_connection`). An in-process scheduler runs syncs at their frequency (minimum 30 s), one run at a time for each (connection, sync). A sync result sends a `sync` webhook with counts. A sync can save, read and clear a sealed checkpoint. `POST /sync/trigger` takes Nango `opts` (`reset`, `emptyCache`). `PUT /sync/update-connection-frequency` sets a frequency for one connection (vercel/ms notation, 30 s or more); the scheduler, `/sync/status` and the harvest sync loop use it.
- **AC16 Outbound webhooks.** JSON with sorted keys. `X-San-Mateo-Hmac-Sha256` and `X-Nango-Hmac-Sha256` with the hex HMAC-SHA256 of the body. Primary and secondary URLs. A connection override replaces both. Bounded retries. No retry on 3xx or 4xx, except 429.
- **AC16a Inbound provider webhooks.** `POST /webhook/{env}/{key}` with no secret key. The provider `inbound_webhook` block sets an HMAC-SHA256 signature check (header, prefix, hex or base64, signed template, time header and tolerance), routing rules (a JSON pointer in the body to a connection config key), a URL check and the event type. Without a signature config, the connection metadata `webhookSecret` is a shared secret. `policy::webhook_check` decides: verified, unverified (only with `allow_unverified_webhooks`) or reject; a wrong or stale signature is always rejected (Verus). Each accepted webhook sends a `forward` event (`unverified: true` and `X-Nango-Webhook-Unverified` when not checked) and, when verified, starts the `on_webhook` handlers of the syncs that subscribe to the event type. An unverified webhook starts no handler.
- **AC17 API auth and errors.** `Authorization: Bearer <secret>` selects the environment. Keyed hash lookup and constant-time compare. Errors are `{"error":{"code","message"}}` with fixed codes. Secrets come from env var names in config.
- **AC17a Scoped API keys.** Environment API keys in the store with Nango scopes (`environment:<resource>:<action>`, `environment:<resource>:*`, `environment:*`; `*_credentials` covers the plain action; old `environment:actions:*` gives `environment:tools:call`). Only the lookup hash is stored; the secret shows once. Each route in `ROUTES` has a scope; a missing scope gives 403 `forbidden`. `/environments/{env}/api-keys` (list, create, get, delete) needs full access in the same environment. `last_used_at` is written at most once a minute. `POST /environment/webhook-signing-key/rotate` stores a sealed UUID v4 key that signs the next events. `policy::scope_grants` with Verus proofs. The reach routes show the routes, MCP tools and strong powers of a set of scopes or of a stored key, from the same scope table as the checks (ADR 0025).
- **AC17b Management MCP server.** `POST /mcp` (scope `environment:mcp`) speaks MCP Streamable HTTP with JSON replies: `initialize` (versions 2025-06-18, 2025-03-26, 2024-11-05), `ping`, `tools/list`, `tools/call`; a notification gets 202. Tools with the Nango API-key names: providers_get, connect_session_create, integrations_list/get/create/update/delete, connections_list/get, actions_trigger, tools_call, syncs_set_state, syncs_trigger, functions_list, proxy_request. Each tool sends one request to the REST router as the caller, so it needs the scope of that route; `tools/list` shows only allowed tools. Path values are one encoded segment; proxy endpoints with dot segments are refused. A REST error is a tool result with `isError: true`. An `Origin` that is not the server URL gets 403. An unknown `MCP-Protocol-Version` gets 400.
- **AC18 Postgres store.** `PgStore` implements `Store` with diesel-async and embedded migrations. The shared conformance suite passes on `MemoryStore` and `PgStore`. The lease and the version check work across connections.
- **AC19 Standalone server.** The `san-mateo` binary reads env config. It uses memory or Postgres. It runs the refresh sweep, the scheduler and the session purge. It stops cleanly on a signal. `/health` works.
- **AC20 autumn plugin.** `SanMateoPlugin` implements `Plugin`. One call installs it. It declares a contract for autumn-web 0.8 and the `[san_mateo]` config section. It mounts the API at a builder prefix and declares the routes. It adds a health indicator. `SanMateoService::from_state` gives handlers the service.
- **AC21 harvest integration.** Activities: proxy, refresh, run sync, run action. They read `SanMateo` from harvest state. `proxy_from_activity` maps 5xx, 408, 425 and 429 to retryable `ActivityFailure` and other 4xx to non-retryable. A non-idempotent call stays non-retryable after a 5xx, 408, 425 or a network error, unless it forwards the idempotency key or lists the status in `retry_on`. Actions run at most once. A paused sync does not run. A sync workflow loops with `timer` and `continue_as_new`. Tests use the harvest testing tools.
- **AC22 camel component.** `san-mateo:<integration>?connectionId=..&method=..&path=..` producer. Exchange body and `SanMateoProxy-*` headers go upstream. Headers replace `connectionId`, `method` and `path` only with `allowHeaderOverrides=true` (default `false`). The reply sets the body and `CamelHttpResponseCode`. Errors map to camel errors. A test runs a real camel route. With `SanMateoComponent::with_caller`, a step calls through a grant, embedded or hosted, with `goal` and `intent` (ADR 0053).
- **AC23 Connect page.** `GET /connect?session_token=...` shows the allowed integrations. OAuth integrations link to the OAuth start. API key and basic integrations show a form. The form follows the field rules of the catalog (`hidden`, `title`, `description`, `optional`, `default_value`, `secret`, `enum`, `prefix`, `suffix`) and leaves out a field that the session sets. A credential field with no value gets its `default_value`. The page escapes all text.
- **AC24 Quality.** `cargo fmt`, clippy pedantic and nursery with `-D warnings`, `unsafe_code = "forbid"`, no `unwrap` or `expect` in `src/`. Unit, property and integration tests pass. Line coverage is 85% or more. CI runs fmt, clippy, tests with Postgres, coverage and Verus.
- **AC25 Verus.** `verus/policy.rs` states the policy invariants. Proofs pass. `policy::verus_bodies_match` fails when `src/policy.rs` drifts from the spec.
- **AC26 Docs.** README, CLAUDE.md, ADRs and Mermaid diagrams. All docs and comments use ASD-STE100.

## 10. TDD process

1. SPEC and PROOF: write `verus/policy.rs`. Run Verus.
2. RED: write the tests for a crate. Stubs use `todo!()`. Run the tests. See them fail.
3. GREEN: implement until all tests pass.
4. REFACTOR: clean the code with tests green. Run fmt and clippy.
5. Do steps 2 to 4 for each crate: core, postgres, server, plugin, harvest, camel.
6. Record the counts in `docs/ac-evidence.md`.

## 11. Review

Several agents review the code. Each agent has one topic: security, OAuth
and provider protocol, concurrency and refresh, ecosystem integration, tests
and spec, or docs and STE. `docs/ac-evidence.md` lists the findings and the fixes.

## 12. Out of scope

TBA, CUSTOM, BILL and SIGNATURE auth modes (the catalog
parses them and the service rejects them with `unsupported_auth_mode`). A React Connect UI. A dashboard. TypeScript
function deploy. Provider webhook routing scripts (San Mateo uses routing rules
in the provider file). Multi-account billing.
KMS-wrapped keys.
