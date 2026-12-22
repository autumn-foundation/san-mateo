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
