# ADR 0025: The reach of an API key

- Status: Accepted
- Date: 2026-12-08

## Context

ADR 0011 gives each API key a set of Nango scopes. ADR 0013 gives the
management MCP server the scopes of its REST routes. An owner who hands a
key to an agent must know what the key opens: which routes, which MCP
tools, and if it can read raw tokens or call providers as any connection.

Before this ADR, the owner had to read the scope of each route in the
OpenAPI document and apply the scope rules by hand. The rules are not
obvious. For example, `environment:connections:read_credentials` also
opens the plain `read` routes, `environment:actions:execute` gives
`environment:tools:call`, and the MCP tools need `environment:mcp` and the
scope of each tool route.

## Decision

- `api::reach::key_reach` calculates the reach of a `ScopeSet`. It uses
  only the data of the access checks: `api::ROUTES`, `mcp::TOOLS` with
  `mcp::tool_scope`, and `ScopeSet::require` over `policy::scope_grants`.
  It has no table of its own.
- The reach has four parts: `full_access`, the routes with a secret key
  that the set opens, the MCP tools that the set can call (empty when the
  set does not open `POST /mcp`), and the strong powers:
  - `connection_credentials`: `environment:connections:read_credentials`.
  - `integration_credentials`: `environment:integrations:read_credentials`.
  - `provider_calls`: `environment:proxy`.
  - `api_keys`: `environment:*`.
- `POST /environments/{env}/api-keys/reach` takes `{"scopes": [...]}`
  and makes no key. `GET /environments/{env}/api-keys/{id}/reach` reads a
  stored key. Both need full access in the same environment, as the other
  key routes do. The scope list of a key is not a secret, but the routes
  stay with the key routes so that one scope controls key management.
- The reply has no secret.

## Reasons

- The reach and the checks use the same data, so a test can prove for
  each route that it is in the reach if and only if the route check lets
  the key in.
- A dry run before the create lets an owner try scopes with no key to
  delete after.
- The powers name the four reaches that can leak a secret or act as any
  connection. An owner can check them before a key goes to an agent.

## Results

- Good: an owner sees the effect of scopes in one call.
- Good: a new route or tool shows in the reach with no change here.
- Bad: a route can ask for more scope from its request. For example,
  `GET /integrations/{key}?include=credentials` needs
  `integration_credentials`. The reach shows the route scope, and the
  power shows the extra scope.
- Bad: the reach does not cover grants (ADR 0014). A grant has its own
  narrowed access.
