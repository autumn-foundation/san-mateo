### Added

- **The tools of a remote MCP server, and grants that name them.** `GET
  /connections/{id}/tools` (scope `environment:tools:call`,
  `SanMateo::connection_tools`) lists the actions of a connection and, for
  `MCP_OAUTH2`, the tools of the MCP server. `POST
  /connections/{id}/tools/{name}/calls` and `POST /grant/tools/{key}/{name}`
  call a tool of the server when no action has the name. San Mateo does the
  handshake, or none for MCP 2026-07-28, and sends the call one time. `GET
  /grant/tools/{key}` (`SanMateo::grant_tools`, tool `tool_list` of
  `/grant/mcp`) shows an agent only the tools that it can call. A grant that
  names tools of an MCP server refuses raw `POST` messages to it with
  `grant_tool`, because the body can name any tool. New
  `policy::tool_server_check`, proved with Verus. New error code
  `mcp_request_failed`. ADR 0067. (#265)
