# CLAUDE.md

San Mateo: a Rust integration auth platform with the Nango public API.
Style for all docs and comments: ASD-STE100.

## Layout

| Path | Contents |
|---|---|
| `crates/san-mateo/src/policy.rs` | Verified core: token expiry, refresh gate, failure count, retry decision, backoff, refresh lease, read time interval, SSRF IP classes, inbound webhook decision, scope relation, grant check, JWT assertion check, OCSF outcome, call purpose check, function capability grants, grant fit, grant standing, grant release reach, grant runway, catalog change, transaction token expiry, security event (SET) check, exchange access, call policy hook verdict, DPoP proof check, DPoP sender check, DPoP narrowing, grant approval, encryption key state, finer grant rules (method mask, path globs, tools, rate window, fit methods). Pure. |
| `verus/policy.rs` | Verus spec and proofs for `policy.rs`. Make the same change in both files. |
| `crates/san-mateo/src/crypto.rs` | `KeyRing`: AES-256-GCM with row AAD, lookup HMAC. |
| `crates/san-mateo/src/provider.rs`, `providers/` | Nango-format catalog, the same schema in TOML (ADR 0043), and the built-in providers. |
| `crates/san-mateo/src/tokens.rs`, `oauth1.rs` | Pure token code: TWO_STEP, JWT (HS256, RS256), GitHub App JWT; OAuth 1.0a signatures. ADR 0012. |
| `crates/san-mateo/src/jwt.rs` | Pure JWT and JWKS checks (RS256, ES256) for ID-JAGs and client assertions. ADR 0021. |
| `crates/san-mateo/src/dpop.rs` | Pure DPoP proof checks (RFC 9449), and `DpopKey` that makes proofs for a client. ADR 0046. |
| `crates/san-mateo/src/scopes.rs` | Nango scope parse and `ScopeSet` over `policy::scope_grants`. ADR 0011. |
| `crates/san-mateo/src/inbound.rs` | Provider webhook signature facts, shared secrets, challenge, event type. ADR 0010. |
| `crates/san-mateo/src/transport.rs`, `transport/native.rs`, `transport/tls.rs` | `HttpTransport`, `ReqwestTransport` (feature `reqwest`), `MemoryTransport` (fake). `KeyExchange`: ML-KEM TLS with `aws-lc-rs`. ADR 0009. |
| `crates/san-mateo/src/runtime.rs` | `Runtime`: the spawn and timer seam, and `TokioRuntime` (feature `tokio`). ADR 0028. |
| `crates/san-mateo/src/sig.rs` | RS256 signing, RS256 and ES256 checks. Backends `aws-lc` and `rustcrypto` (pure Rust, for WebAssembly). ADR 0028. |
| `crates/san-mateo/src/settings.rs` | The shared `[san_mateo]` TOML table and `apply_integrations`. ADR 0017. |
| `crates/san-mateo/src/caller.rs` | `ProviderCaller`: `GrantCaller` (same process) and `RemoteClient` (hosted). ADR 0017. |
| `crates/san-mateo/src/proxy.rs` | Upstream URL, auth headers, header rules, SSRF checks. |
| `crates/san-mateo/src/call_policy.rs` | `CallPolicy`: the hook where an outside engine can refuse a grant call, and `AuthzenPolicy` (AuthZEN 1.0). ADR 0049. |
| `crates/san-mateo/src/purpose.rs` | `CallPurpose`: the goal and the intent of a grant call, their limits and their headers. ADR 0023. |
| `crates/san-mateo/src/wasm.rs` | Feature `wasm-functions`: `WasmSync` and `WasmAction`, syncs and actions as WASM guests in the `autumn-harvest-wasm` sandbox. ADR 0032. |
| `crates/san-mateo/src/store/` | `Store` trait, `MemoryStore`, `conformance` suite. |
| `crates/san-mateo/src/service/` | `SanMateo` facade: connect, auth modes (`modes.rs`), integrations, connections and refresh, proxy, records, functions, inbound webhooks, API keys, MCP sign-in (`mcp_auth.rs`, ADR 0018), ID-JAG grant (`id_jag.rs`, ADR 0021), OCSF audit export (`audit.rs`, ADR 0022), proxy explain (`explain.rs`, ADR 0034), webhook explain (`webhook_explain.rs`, ADR 0035), grant fit (`grant_fit.rs`, ADR 0038), grant tree (`grant_tree.rs`, ADR 0039), grant release (`grant_release.rs`, ADR 0040), holder grant tree (`grant_tree.rs`, ADR 0041), grant runway (`grant_runway.rs`, ADR 0042), catalog diff (`catalog_diff.rs`, ADR 0054), transaction tokens on grant calls (`txn_token.rs`, ADR 0045), SSF revocation signals in (`signals.rs`) and out (`transmitter.rs`, ADR 0044), workload identity and token exchange (`workload.rs`, ADR 0048), DPoP sender check of grants and secret keys (`grant_dpop.rs`, ADR 0046), grant approval (`grant_approval.rs`, ADR 0050), encryption key report and re-seal (`key_rotation.rs`, ADR 0052), finer grant rules and grant tool calls (`grant_rules.rs`, `grants.rs`, ADR 0047). |
| `crates/san-mateo/src/service/` | `SanMateo` facade: connect, auth modes (`modes.rs`), integrations, connections and refresh, proxy, records, functions, inbound webhooks, API keys, MCP sign-in (`mcp_auth.rs`, ADR 0018), ID-JAG grant (`id_jag.rs`, ADR 0021), OCSF audit export (`audit.rs`, ADR 0022), proxy explain (`explain.rs`, ADR 0034), webhook explain (`webhook_explain.rs`, ADR 0035), grant fit (`grant_fit.rs`, ADR 0038), grant path fit (`grant_path_fit.rs`, ADR 0055), grant tree (`grant_tree.rs`, ADR 0039), grant release (`grant_release.rs`, ADR 0040), holder grant tree (`grant_tree.rs`, ADR 0041), grant runway (`grant_runway.rs`, ADR 0042), catalog diff (`catalog_diff.rs`, ADR 0054), transaction tokens on grant calls (`txn_token.rs`, ADR 0045), SSF revocation signals in (`signals.rs`) and out (`transmitter.rs`, ADR 0044), workload identity and token exchange (`workload.rs`, ADR 0048), DPoP sender check of grants and secret keys (`grant_dpop.rs`, ADR 0046), grant approval (`grant_approval.rs`, ADR 0050), finer grant rules and grant tool calls (`grant_rules.rs`, `grants.rs`, ADR 0047). |
| `crates/san-mateo/src/api/` | axum router (`ROUTES` with a scope for each route), connect page, OAuth result page, MCP server (`mcp.rs`, ADR 0013), MCP sign-in routes (`mcp_oauth.rs`, ADR 0018), SSF push receiver, transmitter key set and metadata (`ssf.rs`, ADR 0044), DPoP request parts (`dpop.rs`, ADR 0046), the items of the connection and provider lists (`list_items.rs`), API key reach (`reach.rs`, ADR 0025), the one REST router of the MCP tool calls (`tool_router.rs`). |
| `crates/san-mateo/openapi.yaml` | OpenAPI 3.1 document. `tests/openapi.rs` checks it against `ROUTES`. |
| `crates/san-mateo-postgres` | `PgStore` (diesel-async) and SQL migrations. |
| `crates/san-mateo-sqlite` | `SqliteStore` (rusqlite, bundled) and SQL migrations. ADR 0007. `with_connector`: a new connection from the app for each operation. ADR 0008. |
| `crates/san-mateo-workers` | Cloudflare Workers: `DoStore` (Durable Object SQLite, the SQL of `SqliteStore` over the `sql` shim), `FetchTransport`, `WorkerRuntime`. ADR 0029. |
| `crates/san-mateo-server` | The `san-mateo` binary. Env config and the `SAN_MATEO_CONFIG` file. `san-mateo plan` and `san-mateo catalog-diff`. Feature `sqlite`. |
| `crates/autumn-plugin-san-mateo` | autumn-web 0.12 plugin. |
| `crates/san-mateo-harvest` | autumn-harvest 0.12 activities and workflows. Feature `agent`: the harvest-agent grant tool and its connect wait (`agent.rs`, ADR 0020). |
| `crates/san-mateo-camel` | rust-camel 0.72 `san-mateo:` component: proxy calls, calls through a grant with a `ProviderCaller` (ADR 0053), and event sources into inbound webhooks (`webhook.rs`, ADR 0024). |
| `crates/san-mateo-python` | PyO3 bindings: the `san-mateo` wheel on PyPI. Python package in `python/san_mateo`, pytest tests in `tests/`. ADR 0019. |
| `crates/*/examples/` | Runnable examples: `embedded`, `desktop` (SQLite desktop and edge recipe, ADR 0026), `autumn_app`, `harvest_workflow`. |
| `examples/harvest-camel` | The `harvest_camel` example. A separate workspace (ADR 0006). |
| `examples/workers` | The `workers` example: a Worker with one Durable Object. A separate workspace, wasm32 only. `cargo xtask workers` runs it under `wrangler dev`. ADR 0029. |
| `xtask/` | `cargo xtask`: every CI step, the pre-commit gate and the manual release. Built on smop. ADR 0015, `docs/xtask.md`. |
| `CHANGELOG.md` | Release notes: versions, breaking changes, upgrade steps. |
| `docs/` | `plan.md`, `examples-plan.md`, `sqlite-connector-plan.md`, `ac-evidence.md`, ADRs. |

## Commands

```bash
git config core.hooksPath .githooks   # pre-commit: cargo xtask pre-commit
cargo xtask pre-commit                # fmt, clippy, test
cargo xtask fmt
cargo xtask clippy
cargo xtask doc
SAN_MATEO_TEST_DATABASE_URL=postgres://sm:sm@localhost/sm_test cargo xtask test
SAN_MATEO_TEST_DATABASE_URL=postgres://sm:sm@localhost/sm_test cargo xtask coverage
cargo xtask self-check                # the xtask tests: the repository guards
cargo xtask server-test               # the server tests without the sqlite feature
cargo xtask doctest
cargo test -p san-mateo-server --features sqlite
cargo xtask verus                     # or: verus verus/policy.rs
cargo xtask wasm                      # the core, san-mateo-workers and the workers example on wasm32
cargo xtask workers-setup             # installs the pinned worker-build
cargo xtask workers                   # the workers example in a real Durable Object (node, worker-build)
cargo xtask msrv-core                 # Rust 1.89, the core crates
cargo xtask msrv                      # Rust 1.97, the workspace
cargo xtask example-embedded
cargo xtask example-desktop
cargo xtask smoke-autumn-app
DATABASE_URL=postgres://sm:sm@localhost/sm_test cargo xtask example-harvest-workflow
cargo xtask python test --coverage 85  # Python bindings: maturin develop + pytest
cargo xtask python wheel --manylinux 2_28 --sdist
# The separate workspace: the root commands do not see it.
cargo xtask camel lock
cargo xtask camel fmt
cargo xtask camel clippy
SAN_MATEO_TEST_DATABASE_URL=postgres://sm:sm@localhost/sm_test cargo xtask camel test
DATABASE_URL=postgres://sm:sm@localhost/sm_test cargo xtask camel run
cargo xtask camel msrv
```

## Rules

- A task that repeats, and each CI step, is a `cargo xtask` command built
  on smop. Each `run:` step is one `cargo xtask <command>` line. Do not
  add a shell or Python script, or a raw cargo step. The xtask tests fail
  on one. A one-off can stay
  a script outside the repo. ADR 0015.
- A release is `cargo xtask release`, run by hand. Never add a release or
  publish job, or a publish token, to CI. The PyPI upload is
  `cargo xtask python publish`, also by hand.
- The Python bindings wrap the Rust API. Do not change the core for them.
  A new binding needs a Python test. `.py` files go only in the package
  and its tests (ADR 0019).
- README Rust snippets are doctests. Make them compile; use `no_run`, not `ignore`.
  `tests/doc_snippets.rs` checks the TOML snippets and the version pins in the docs.
- Write the test first. See it fail. Then write the code.
- A change to `policy.rs` needs the same change in `verus/policy.rs`. Run
  Verus. The test `verus_bodies_match` compares the two. Do not accept a
  clippy auto-fix in `policy.rs`. Add an `allow` with a reason.
- Only `transport.rs` does network I/O. Other code in `src/` uses
  `HttpTransport`.
- The core builds for `wasm32-unknown-unknown` (`cargo xtask wasm`).
  Spawn and sleep only through `Runtime`, never `tokio::spawn` or
  `tokio::time`. Sign and check only through `sig`. ADR 0028.
- Seal each secret with the AAD of its row. Never store a plaintext secret.
- A new sealed column needs a `SealedColumn`. Without it, `san-mateo keys`
  can call a key unused while the column needs it. ADR 0052.
- Store tokens, secret keys and OAuth state only as lookup hashes.
- Never follow a redirect in the proxy or the OAuth client.
- `ReqwestTransport` uses only its own rustls config (`transport/tls.rs`)
  with `aws-lc-rs`. Do not let it fall back to the `ring` provider: `ring`
  has no ML-KEM.
- Never retry a non-idempotent call after a 5xx or a network error, unless
  the caller opts in.
- In `SqliteStore`, send each operation through `read` (one `SELECT`
  statement) or `write`. Put each write with more than one statement in
  `write_tx`. A `with_connector` store has no connection mutex. In it, set
  no pragma other than the busy timeout and `foreign_keys`. Keep
  `SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE` on each of its connections.
- A new `Store` method needs a case in `store/conformance.rs`. It runs on
  `MemoryStore`, `PgStore` and `SqliteStore`. Change the SQL of both
  database stores, and give each a migration.
- Keep `rusqlite` on the version of `autumn-harvest-sqlite`, not only on its
  `libsqlite3-sys`. `san-mateo-sqlite` re-exports `rusqlite`, and
  `SqliteStore::with_connector` takes its `Connection`, so an app that shares
  one connection type needs one `rusqlite`. A move is a breaking change.
  `crates/san-mateo-harvest/tests/sqlite_with_harvest.rs` checks it.
- Postgres tests: one pool for each test, unique ids, far-future times for
  rows that the purge must not touch.
- No `unwrap` or `expect` in `src/` outside tests.
- No `unsafe`.
- Do not log bodies, tokens or secrets. Use `Secret` for secret values.
  Test failure messages must not print credentials either (CodeQL
  `rust/cleartext-logging`).
- A new route goes in `api::ROUTES` with its scope, and in `openapi.yaml`
  with the same `x-scope`.
- Parse request bodies with `axum::Json::from_bytes`, not
  `serde_json::from_slice` (CodeQL `rust/unsafe-deserialization`).
- An MCP tool calls one REST route as the caller. Do not give a tool its
  own access path.
- `DoStore` (`san-mateo-workers`) has the SQL and the code of
  `SqliteStore`. Change both. The tests `sql_parity` (the SQL) and
  `body_parity` (each function body) compare them (ADR 0036). A Durable
  Object takes integers only up to 2^53 - 1: no `i64::MIN` or
  `i64::MAX` sentinel. The host test executor refuses them too.
- Do not copy Nango code or data. Read only the Nango file format.
- Do mutation tests on a `git clone` in the scratchpad. Never in the repo.
- Webhooks are at least once. Do not claim exactly once.
- A new example needs `test = true`, a CI step, a README row, a
  `RUN_TIMEOUT`, a `check` function and a failure test. The test
  `examples_wired` checks these items by text.
- After a dependency change in `san-mateo` or `san-mateo-camel`, update
  `examples/harvest-camel/Cargo.lock`:
  `cargo update --manifest-path examples/harvest-camel/Cargo.toml -p san-mateo -p san-mateo-camel`.
  After one in `san-mateo` or `san-mateo-workers`, update
  `examples/workers/Cargo.lock` too:
  `cargo update --manifest-path examples/workers/Cargo.toml -p san-mateo -p san-mateo-workers`.
