# ADR 0016: The grant MCP server and connect by URL

- Status: Accepted
- Date: 2026-12-07

## Context

An agent with a grant (ADR 0014) calls providers through `/grant/proxy`.
Most agents talk MCP, not plain HTTP. When the end user has no connection
for an integration of the grant, the call fails, and the agent has no way
to ask the user to connect one.

MCP 2026-07-28 replaces server-sent requests with multi round-trip
requests: the server answers a `tools/call` with an `InputRequiredResult`,
the client collects the input, and the client retries the call. URL
elicitation sends the user to a page out of band, for example to connect
a third-party account. The spec says that such a page must not be
pre-authenticated: it must check that the user who opens it is the user
who made the call.

## Decision

- `GET /grant` shows the holder its grant: each integration with its
  access, `connected`, and `connect_url`.
- `POST /grant/mcp` is an MCP server for a grant token. It has no session.
  Its tools are `grant_get`, `proxy` and `grant_narrow`. Each tool calls
  one grant route of the REST router with the same token, as the
  management MCP server does (ADR 0013).
- When the proxy refuses a call with `unknown_provider_config`, the tool
  reads `GET /grant`. If the grant lists the integration, the end user has
  no connection and there is a `connect_url`, the tool asks the user to
  connect:
  - A client that declares URL elicitation in its `_meta` client
    capabilities gets an `InputRequiredResult` with one URL elicitation.
  - Another client gets a tool error with the link.
- The result has no `requestState`. The retry runs the same call again, so
  the server needs no state, and a client cannot change one.
- The connect page belongs to the app, not to San Mateo:
  `EnvironmentConfig::grant_connect_url`. San Mateo adds `integration` and
  `grant_id` to its query. The link holds no token and no end user data.
  The page signs in the end user, reads the grant with the secret key,
  checks the end user, and makes a connect session.
- A grant token cannot make a connect session. With no connect page, an
  agent gets no link.

## Consequences

- An agent cannot send a connect link that attaches a stranger's account to
  the end user of its grant: the app's page checks who opens it.
- An embedded app (littleguy) sets a local page. A hosted app (zerg) sets
  its own page. A server with no app has no connect link for agents. Its
  operator still connects accounts with a connect session.
- A link shows only for an active grant chain and an integration that the
  grant lists, so the agent cannot learn about other integrations.
- Both MCP servers share one envelope module (`api/mcp_protocol.rs`): the
  2026-07-28 header checks, `server/discover`, `resultType`, the server
  identity and the cache hints. The older handshake versions still work.
