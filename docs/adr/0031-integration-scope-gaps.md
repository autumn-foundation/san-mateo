# ADR 0031: The scope gaps of an integration

- Status: Accepted
- Date: 2026-12-11

## Context

ADR 0030 shows the scope gaps of a `[san_mateo]` table before apply:
the connections whose granted scopes lack a scope of the table. Only an
operator with the variables of the server can see them, and only for a
table that is not applied yet.

After the change is live, the question stays: which end users must
connect again? An app that changes scopes with `PATCH
/integrations/{key}` has no table and no plan. An app that applied a
table at start cannot see the gaps from the API. Calls that need the
new scope fail for the old connections, and the app learns this from
provider errors, one end user at a time.

The data is in the store: the scopes of the integration row and the
token reply of each `OAUTH2` connection, which keeps the granted
`scope`. ADR 0030 already compares them.

## Decision

- `SanMateo::integration_scope_gaps(env, key)` reads the integration
  row and compares its scopes with each connection of the integration.
  It uses the same comparison as the plan (`ScopeGaps`): split the
  granted `scope` on spaces and commas, `short` with the missing scopes
  in the order of the integration, `unknown` for an `OAUTH2` connection
  with no `scope`. Other auth modes are not counted in either. It
  returns `IntegrationScopeGaps { integration, scopes, gaps }`. It only
  reads.
- `GET /integrations/{key}/scope-gaps` gives it as JSON:
  `integration`, `scopes`, `connections`, `unknown`, and `short` as
  `{ connection_id, missing_scopes }`.
- The route scope is `environment:connections:list`. The reply names
  connection ids, which is what that scope shows. It holds no
  credential value, no token and no end user data.
- No new `Store` method, no migration and no change to `policy.rs`. The
  route makes no access decision.

## Consequences

- The loop closes from the API: change a scope, read the gaps, then call
  `POST /connect/sessions/reconnect` for each connection in `short`.
- The key reach of ADR 0025 shows the new route for a key with
  `environment:connections:list`, from `ROUTES`, with no other change.
- Like `GET /connections`, the route reads each connection of the
  integration, and it also opens its credentials. The cost grows with
  the number of connections. There is no page. A page can come later if
  an integration has too many connections for one reply.
- The result is advice. A reconnect or a scope change after the read
  changes it.
- A provider that does not return `scope` gives `unknown`, not a false
  `short`.
