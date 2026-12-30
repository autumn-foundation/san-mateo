# ADR 0067: The tools of a remote MCP server in a grant

- Status: Accepted
- Date: 2026-12-30

## Context

An end user can connect a remote MCP server (ADR 0064), and an agent can get
a grant for that connection (ADR 0014). The two do not fit together. An MCP
server has one URL, and each message is a `POST` to it. The name of the tool
is in the body, which the proxy does not read. Thus:

- A read grant can do nothing: the handshake is a `POST` too.
- A write grant can call each tool of the server. `methods` and `paths`
  (ADR 0047) cannot tell `search_notes` from `delete_workspace`.
- An app that wants one tool call must write an MCP client on the proxy.

A grant already has a rule with the right meaning: `tools`. It works for the
actions of the app only.

## Decision

- `POST /connections/{id}/tools/{name}/calls` and
  `POST /grant/tools/{key}/{name}` run the action with that name, as before.
  When there is none, and the auth mode of the connection is `MCP_OAUTH2`,
  San Mateo calls the tool of the server. The reply is the `tools/call`
  result. The checks, the charge, the approval, the policy hook and the call
  log of the grant are those of each tool call.
- `GET /connections/{id}/tools` lists the actions and the tools of the
  server, with their schemas. The scope is `environment:tools:call`, because
  the list is a call to the server as the end user.
- `GET /grant/tools/{key}` gives an agent only the tools that each grant of
  its chain names, with write access. It is a call to the server, so the
  grant checks it and pays for it, as `GET /`. The grant MCP server has it as
  `tool_list`.
- When a grant of the chain has a `tools` list for a remote MCP server, a
  proxy call that can write gets `grant_tool`. Otherwise the list would be
  no limit: a raw message can name any tool. `POST /grant/check` and the
  rehearsal (ADR 0057) give the same verdict. A grant with no list, and each
  other provider, keep their proxy calls.

`policy::tool_server_check` is the rule. The Verus spec proves that it
refuses exactly the calls above, and that a grant that names tools closes the
raw messages for each grant below it.

### The MCP client

`service/remote_tools.rs` sends each message with `SanMateo::proxy`, so the
token refresh, the host checks and the size limit are those of a proxy call.

- It starts with the handshake of the versions up to 2025-11-25. When the server
  refuses the handshake, San Mateo sends the request with no handshake, in
  the form of MCP 2026-07-28. The statuses 401, 403, 408, 429 and 5xx do not
  tell the version, so they are errors.
- It sends the tool call one time. A tool can change something, so there is
  no retry after a 5xx or a network error. Only a 401 with a new token, which
  the server refused before the call, gives one more send.
- It keeps no session. It ends the session that it opened with a `DELETE`,
  in the background.
- It reads a JSON reply and an event stream, and takes only the response with
  the id of its request.
- A list has at most 20 pages. A server cannot hold San Mateo with an
  endless cursor.

## Consequences

- An owner can give an agent `search_notes` of a server and nothing else.
- A name is not a promise. The server can change what a tool does, and its
  description is untrusted text that can hold instructions for a model. San
  Mateo does not use `readOnlyHint`: each tool counts as a write.
- A grant narrowed from a grant with no tool list cannot add one (ADR 0047).
  On an MCP server it then still sends raw messages, as its parent does. Name
  the tools in the root grant.
- The handshake adds two requests to each tool call.
- An action hides the tool of the server with the same name.
- A grant that has `tools` for the actions of an `MCP_OAUTH2` integration
  loses its raw messages. No release has that auth mode.

## Alternatives

- **Read the JSON-RPC body in the proxy.** The agent keeps its MCP client,
  and the proxy checks `params.name`. But San Mateo and the server can read
  one body in two ways: a duplicate key, a batch, another charset. A wrong
  reading opens each tool. With the tool route, San Mateo writes the body.
- **A new rule `mcp_tools`.** Two rules with one meaning, and a second proof
  that narrowing never widens.
- **Trust `readOnlyHint` for read grants.** The server gives the hint. It
  must not decide what a read grant can do.
- **A cache of the session and the list.** Fewer requests, but the state
  must follow the token and the connection. It can come when someone needs
  it.

## Limits

- A server of MCP 2026-07-28 with an `x-mcp-header` argument refuses the call
  with a header mismatch, because San Mateo does not send `Mcp-Param-*`
  headers. The caller gets the error. The tool did not run.
- A tool that asks for more input (elicitation) gives an error.
- An MCP server with a static API key is another auth mode, so it has no tool
  routes.
