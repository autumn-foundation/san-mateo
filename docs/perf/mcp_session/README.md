# mcp_session: profiles of an MCP session start

`cargo xtask bench mcp_session` writes these numbers. See `docs/xtask.md`
and the bench in `crates/san-mateo/benches/mcp_session.rs`. One call of the
workload is one session start on each of the two MCP servers: `initialize`,
`notifications/initialized` and `tools/list` on `POST /grant/mcp` with a
grant token, and the same three messages on `POST /mcp` with a secret key
that has each scope. The messages go through `api::router`. The store is a
`MemoryStore`. The counts are from valgrind callgrind (instructions) and
DHAT (heap). They do not use the clock. They change by less than 1 %
between runs.

## Baseline: each `tools/list` builds the JSON of each tool (main @ 7b3e109)

`cargo xtask bench mcp_session --calls 50`:

| Counter | Value for each call |
|---|---|
| Instructions | 2,030,460 |
| Heap blocks | 2,541 |
| Heap bytes | 386,835 |

The cost of one call (callgrind, inclusive, from the call records):

| Function | Instructions for each call | Part of the call |
|---|---|---|
| `mcp::list_tools` (the `Value` tree of 20 tools) | 549,856 | 27.1 % |
| `Json::into_response` (write each reply and drop its tree) | 420,784 | 20.7 % |
| `grant_mcp::tools` (the `Value` tree of 9 tools) | 128,218 | 6.3 % |
| `KeyRing::lookup_hash` (soft SHA-256 under valgrind) | 103,191 | 5.1 % |
| `mcp_protocol::parse` (read the message) | 75,890 | 3.7 % |

The names, descriptions and schemas of the tools are constants. Only the
list of tools that a key can see changes. But each `tools/list` makes a new
`Value` tree, writes it as JSON and drops it. The two trees and the write
are 54.1 % of the instructions. The test
`crates/san-mateo/tests/mcp_tool_list.rs` keeps the exact text of the
replies.

## After: the JSON text of each tool is made one time

Each server keeps the JSON text of its tools in a `LazyLock`. The first
`tools/list` makes it. `POST /mcp` keeps one text and one scope for each
tool, and each request still checks the scopes of its key: the reply has
only the tools that the key can call. `mcp_protocol::finish_tools` writes
the text into the reply with no `Value` tree. The replies have the same
bytes.

`cargo xtask bench mcp_session --calls 50`, same machine and session:

| Counter | Before | After | Change |
|---|---|---|---|
| Instructions | 2,030,460 | 927,409 | -54.3 % |
| Heap blocks | 2,541 | 709 | -72.1 % |
| Heap bytes | 386,835 | 141,272 | -63.5 % |

The after numbers include the one build of the texts, divided by the 50
calls. The kept texts are about 14 KB.

What is left (callgrind, inclusive, from the call records):

| Function | Instructions for each call | Part of the call |
|---|---|---|
| `KeyRing::lookup_hash` (soft SHA-256 under valgrind) | 103,191 | 11.1 % |
| `mcp_protocol::parse` (6 messages) | 76,417 | 8.2 % |
| `grant_view` (the token check, 3 messages) | 58,261 | 6.3 % |
| `mcp::list_tools` (the scope checks and the join) | 28,159 | 3.0 % |
| `mcp_protocol::finish_tools` (2 replies) | 8,872 | 1.0 % |

The rest is the router, the client side of the bench and small sites.
