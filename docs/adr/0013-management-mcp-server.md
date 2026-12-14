# ADR 0013: Management MCP server

- Status: Accepted. ADR 0018 adds MCP sign-in with OAuth, so a pasted key
  is not necessary.
- Date: 2026-12-06

## Context

Nango has a Management MCP server. Agents use it to make connect sessions,
manage integrations and connections, run syncs and tools, and send proxy
calls. San Mateo had no MCP endpoint.

An MCP tool must not give more access than the key of the caller has.

## Decision

- Route: `POST /mcp`, scope `environment:mcp`. MCP Streamable HTTP with
  JSON replies and no SSE. Methods: `initialize`, `ping`, `tools/list`,
  `tools/call`. A notification gets 202 with no body.
- The tools have the names of the Nango Management MCP tools for an API
  key: `providers_get`, `connect_session_create`, `integrations_*`,
  `connections_list`, `connections_get`, `actions_trigger`, `tools_call`,
  `syncs_set_state`, `syncs_trigger`, `functions_list`, `proxy_request`.
- Each tool sends one request to the REST router, with the principal of
  the caller in the request extensions. So each tool needs the scope of
  its REST route (ADR 0011), and the replies have the REST shapes.
  `tools/list` shows only the tools that the key can call.
- Path values go in as one encoded path segment. A proxy endpoint with a
  dot segment is refused. So a tool cannot reach a different route.
- A REST error is a tool result with `isError: true`, so the model can
  read it. A bad call is a JSON-RPC error.
- A request with an `Origin` that is not the origin of the server URL gets
  403 (DNS rebinding). An unknown `MCP-Protocol-Version` gets 400.
- Update (2026-12-07): the server also speaks MCP 2026-07-28. That
  version has no handshake. Each request carries `_meta`, and the headers
  `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` must match the body
  (else 400, `-32020`). An unknown version gets 400, `-32022`, with the
  supported versions. `initialize` and `ping` are not in that version. Each
  result has `resultType` and the server identity in `_meta`.
  `server/discover` and `tools/list` have `ttlMs` and `cacheScope`.

## Reasons

- One code path for REST and MCP: the same scopes, checks and shapes.
- The Nango names let an agent setup work on both platforms.

## Results

- Good: agents can manage San Mateo with a scoped key.
- Bad: no MCP OAuth (client ID metadata documents), so a key is needed.
- Bad: no `environments_list`, docs, logs or deploy tools. San Mateo has
  no data for them.
