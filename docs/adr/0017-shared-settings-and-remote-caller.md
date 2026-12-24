# ADR 0017: Shared TOML settings and one caller for embedded and hosted

- Status: Accepted
- Date: 2026-12-07

## Context

Three programs declare San Mateo integrations in TOML: littleguy (an
embedded app), zerg (a hosted app) and `san-mateo-server`. Each one had
its own loader. littleguy and zerg both wrote the same create-or-update
code for integrations.

littleguy also calls a hosted San Mateo from remote machines. Before grants,
it faked an API-key provider (`lg-remote-<key>`) that pointed at a proxy
route of zerg. ADR 0014 added grants and the `/grant/proxy` route. A client
still had to write the HTTP call, and it could not tell a refusal of San
Mateo from a provider reply with the same status.

## Decision

- `san_mateo::settings` owns the `[san_mateo]` table. `Settings` refuses
  unknown keys, so a secret value in the file (`client_secret = "..."`)
  is an error. A `*_env` key names the variable that holds a secret.
  `bearer_env` stays as an alias of `token_env` for littleguy files.
- In remote mode, the file cannot have `bind`, `catalog`, `client_id`,
  `client_secret_env` or `scopes`. The remote keeps them.
- `SanMateo::apply_integrations` creates or updates. It never deletes. It
  reads every variable before it writes, so a missing variable changes
  nothing. A stored integration with another provider is an error.
- `san-mateo-server` reads `SAN_MATEO_CONFIG`. It reads the variables at
  start, so a missing one gives exit code 2. It refuses `remote`.
- `caller::ProviderCaller` is one trait with `call`, `narrow` and `token`.
  `GrantCaller` calls `SanMateo::grant_proxy` in the same process.
  `RemoteClient` calls `/grant/proxy` and `/grants/narrow` through an
  `HttpTransport`. Both go through the same grant check and call log.
- Each API error response has the header `San-Mateo-Error: <code>`. A
  provider reply through the proxy never has it: the proxy removes it. `RemoteClient` reads the
  header and gives the same `Error` variant as `GrantCaller` for each code
  that an agent acts on. A provider error, such as `refresh_failed`, has
  the provider status in `error.upstream_status`, so `is_retryable` gives
  the same answer from both callers (issue #73).
- `RemoteClient` sends only `https`, refuses `Base-Url-Override`, and
  checks the integration key and the endpoint before it sends. The
  endpoint is untrusted text of an agent: the URL after the parse must be
  below `/grant/proxy/<integration>/`, so a `..` segment cannot take the
  grant token to another route.

## Amendment 2026-12-24: `app_link` and a JSON schema

Issue #130. Two things kept littleguy and zerg on their own loaders.

- `integration.app_link` is the public link of a GitHub App. It must be an
  `https` URL with no user, no query and no fragment. `apply_integrations`
  puts it in the custom config under `APP_LINK` and keeps the other custom
  keys. A file with no `app_link` keeps the stored link, as for the client
  secret: an operator can also set the link through the API. In remote mode
  the file cannot have it.
- The feature `schemars` derives `JsonSchema` on `Settings` and on each
  table below it. It is off by default, so the core gets no new dependency.
  The derive does not read a serde alias. A transform adds `bearer_env`,
  and a `oneOf` asks for exactly one of `token_env` and `bearer_env`.

## Consequences

- littleguy and zerg can drop their loaders and the fake provider. Their
  agent code takes a `ProviderCaller` and does not change between embedded
  and hosted.
- The proxy removes a `San-Mateo-Error` header from a provider reply, so a
  provider cannot fake a refusal.
- The grant MCP endpoint (Phase 1) can use `GrantCaller` for its tools.
