# MCP tools in a grant plan

An agent gets some tools of a remote MCP server, not all. See ADR 0067.

## Goal

An owner lists the tools of a connected MCP server, names some of them in a
grant, and the agent can call only those.

## Steps

1. SPEC and PROOF: `policy::tool_server_check` in
   `crates/san-mateo/src/policy.rs` and `verus/policy.rs`, with
   `lemma_named_tools_close_the_raw_proxy`. `cargo xtask verus`.
2. RED: `crates/san-mateo/tests/mcp_tools.rs`. Both protocol eras, an event
   stream, the failures, the pages, the grant rules, the rehearsal, the
   approval and the grant MCP server.
3. GREEN: `crates/san-mateo/src/service/remote_tools.rs` (the MCP client) and
   `SanMateo::grant_tools`.
4. GREEN: `GET /connections/{id}/tools` and `GET /grant/tools/{key}` in
   `api::ROUTES`, the router and `openapi.yaml`, and the tool `tool_list` in
   `api/grant_mcp.rs`.
5. Docs: README, CHANGELOG, `docs/plan.md`, ADR 0067.

## Out of scope

- A pin of the tool descriptions, to find a server that changes them.
- A stored session or a stored tool list.
- Resources and prompts of an MCP server.
- `Mcp-Param-*` headers and elicitation.
- A Python binding.
