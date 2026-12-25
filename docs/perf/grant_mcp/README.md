# grant_mcp: profiles of an MCP tool call

`cargo xtask bench grant_mcp` writes these numbers. See `docs/xtask.md` and
the bench in `crates/san-mateo/benches/grant_mcp.rs`. The workload sends
`POST /grant/mcp` with `tools/call` of the `proxy` tool through
`api::router`, as the MCP client of an agent does on each step. The store is
a `MemoryStore` with 50 end users. The upstream is a fake that returns 4 KiB
of JSON. The counts are for one call, from valgrind callgrind (instructions)
and DHAT (heap). They do not use the clock. They change by less than 1 %
between runs.

## Baseline: each tool call builds the REST router (main @ a3d696f)

| Counter | Value for each call |
|---|---|
| Instructions | 2,452,464 |
| Heap blocks | 3,162 |
| Heap bytes | 413,016 |

The cost of one call (callgrind, inclusive, from the call records):

| Function | Instructions for each call | Part of the call |
|---|---|---|
| `api::router` in `grant_mcp::run` | 1,033,090 | 42.1 % |
| drop of that router | 112,943 | 4.6 % |
| `mcp_protocol::finish` (write the reply) | 456,060 | 18.6 % |
| `mcp::tool_result` | 136,788 | 5.6 % |
| `mcp_protocol::parse` (read the message) | 29,291 | 1.2 % |

A tool sends one request to a REST route. For that request, `run` calls
`router(san.clone())`: it makes all the routes of the API again, uses one of
them, and drops them. The build and the drop are 46.7 % of the
instructions. DHAT gives 1,624 heap blocks (51.3 %) and 263,770 bytes
(63.9 %) to the build. The `run` of the management MCP server (`POST /mcp`)
does the same.

## After: the tool calls share one REST router

Each API router keeps a `ToolRouter` for its two MCP routes. The first tool
call makes the REST router, and each later call clones its `Arc`. A server
with no MCP client makes no second router. The router keeps nothing of a
request: the principal and the DPoP mark of the caller go in the extensions
of the inner request, as before. The tests in
`crates/san-mateo/tests/mcp_shared_router.rs` send the calls of different
API keys, environments and grant tokens through one API router. Each caller
gets only its own rights.

`cargo xtask bench grant_mcp`, same machine and session:

| Counter | Before | After | Change |
|---|---|---|---|
| Instructions | 2,452,464 | 1,270,458 | -48.2 % |
| Heap blocks | 3,162 | 1,551 | -50.9 % |
| Heap bytes | 413,016 | 149,705 | -63.8 % |

The profile of the 200 calls has one call of `api::router` from a tool, not
200.

What is left (callgrind, inclusive, from the call records):

| Function | Instructions for each call | Part of the call |
|---|---|---|
| `mcp_protocol::finish` | 442,694 | 34.8 % |
| of it: the copy of the result into `json!` | 152,199 | 12.0 % |
| of it: write the reply | 242,422 | 19.1 % |
| `grant_mcp::run` | 307,030 | 24.2 % |
| of it: parse the reply of the route into a `Value` | 174,489 | 13.7 % |
| of it: the `/grant/proxy` route | 111,117 | 8.7 % |
| `mcp::tool_result` (the text and a copy of the value) | 132,580 | 10.4 % |
| `json!({"status", "body"})` in `proxy_tool` (a copy of the body) | 106,433 | 8.4 % |

The next cost is the copies of the reply body: `json!` serializes a `Value`
that the code owns into a new `Value`. A move can remove them.

## Baseline: each tool reply makes three deep copies of the body (main @ d3b3eec)

`cargo xtask bench grant_mcp`:

| Counter | Value for each call |
|---|---|
| Instructions | 1,309,141 |
| Heap blocks | 1,561 |
| Heap bytes | 152,207 |

The parsed reply of the route is one `Value` tree of 268 heap blocks. The
code owns that tree, but copies it three times on the way to the client:

| Copy | Heap blocks for each call | Instructions for each call | Part of the instructions |
|---|---|---|---|
| `json!({"status", "body"})` in `proxy_tool` | 283 | 106,326 | 8.1 % |
| `value.clone()` in `mcp::tool_result` | 269 | 72,626 | 5.5 % |
| `json!({"jsonrpc", "id", "result"})` in `mcp_protocol::finish` | 263 | 152,883 | 11.7 % |

Together they are 52 % of the heap blocks and 25.3 % of the instructions,
before the cost to drop the copies. The heap blocks are DHAT sites, and the
instructions are from the callgrind call records. The test
`crates/san-mateo/tests/mcp_reply_bytes.rs` keeps the exact bytes of the
replies.

## After: the reply body moves into the tool reply

`api::object` makes a JSON object from values that it takes. `proxy_tool`,
`mcp::tool_result` and `mcp_protocol::finish` use it in place of `json!`, so
the parsed body goes to the client with no copy. The two MCP servers share
`tool_result` and `finish`, thus each tool of `/mcp` gets the same change.

`cargo xtask bench grant_mcp`, same machine and session:

| Counter | Before | After | Change |
|---|---|---|---|
| Instructions | 1,309,141 | 823,243 | -37.1 % |
| Heap blocks | 1,561 | 749 | -52.0 % |
| Heap bytes | 152,207 | 93,448 | -38.6 % |

What is left (callgrind, inclusive, from the call records):

| Function | Instructions for each call | Part of the call |
|---|---|---|
| `grant_mcp::run` (the inner request and the parse of its reply) | 342,778 | 41.6 % |
| `mcp_protocol::finish` (write the reply) | 242,771 | 29.5 % |
| `mcp::tool_result` (the text of the body) | 59,874 | 7.3 % |
| `mcp_protocol::parse` | 30,071 | 3.7 % |

MCP needs the body two times, as text and as structured content, so most of
the write is inherent.
