# ADR 0011: Scoped API keys in the store

- Status: Accepted
- Date: 2026-12-06

## Context

Before this ADR, each environment had one secret key from the
configuration, with full access. Nango has more keys for each environment,
each with scopes, and rotates the webhook signing key with an API call. A
multi-tenant or self-serve deployment needs keys that it can make, limit
and delete with no restart.

## Decision

- API keys (`smk_` and 64 hex characters) live in the store. The store
  keeps only the HMAC-SHA256 lookup hash. The secret shows one time, in
  the create reply.
- Each key has Nango scopes: `environment:<resource>:<action>`,
  `environment:<resource>:*`, the bare `environment:proxy`,
  `environment:deploy` and `environment:mcp`, and `environment:*` for full
  access. A `*_credentials` action covers the plain action. The old
  `environment:actions:*` scopes give `environment:tools:call`.
- Each route in `api::ROUTES` names its scope. The OpenAPI document shows
  it in `x-scope`. A route that is not in the list needs full access.
- A check that depends on the request goes in the handler, after the route
  check. `include=credentials` needs `*:read_credentials`. A
  `POST /connections` import that replaces a connection that exists needs
  `environment:connections:update`: a replace is an update, not a create.
- `policy::scope_grants` decides each check. Verus proves that a scope
  stays in its resource, that only a `*_credentials` scope covers a
  credentials action, that only full access covers full access, and that
  the relation is transitive.
- `/environments/{env}/api-keys` manages keys. It needs full access in the
  same environment. The secret key from the configuration keeps full
  access.
- `last_used_at` is written at most one time each minute, so a busy key
  does not write on each request.
- `POST /environment/webhook-signing-key/rotate` stores a new signing key
  (a UUID v4), sealed with the AAD of the environment. The next events use
  it.

## Reasons

- Scopes with the Nango names let a product use the same key settings on
  both platforms.
- A proved scope relation keeps a wrong scope table from giving more
  access than the key has.
- Lookup hashes keep a database leak from giving working keys.

## Results

- Good: keys can be made, limited and deleted at run time.
- Good: the MCP server (ADR 0013) uses the same scope checks.
- Bad: environments still come from the configuration. A new environment
  needs a restart.
- Bad: there is no account key across environments.
