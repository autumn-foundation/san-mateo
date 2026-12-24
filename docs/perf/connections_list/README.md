# connections_list: profiles of the connection list

`cargo xtask bench connections_list --calls 20` writes these numbers. See
`docs/xtask.md` and the bench in
`crates/san-mateo/benches/connections_list.rs`. The workload sends
`GET /connections` through `api::router`, as a dashboard or a product backend
does. The route has no page limit: one call gives each connection of the
environment. The `MemoryStore` holds 500 connections, each with an end user
in an organization, 2 tags and 4 metadata values. The counts are for one
call, from valgrind callgrind (instructions) and DHAT (heap). They do not use
the clock. They change by less than 1 % between runs.

## Baseline: a JSON value for each connection (main @ 3a27184)

| Counter | Value for each call |
|---|---|
| Instructions | 32,195,783 |
| Heap blocks | 45,067 |
| Heap bytes | 5,372,619 |

The cost of one call (callgrind, inclusive):

| Function | Instructions for each call | Part of the call |
|---|---|---|
| `api::summary_json` (500 connections) | 11,910,289 | 37.0 % |
| of it: `api::end_user_json` | 3,548,408 | 11.0 % |
| `axum::Json::into_response` (write the reply, then drop the values) | 10,596,368 | 32.9 % |
| `MemoryStore::list_connections` | 4,573,118 | 14.2 % |
| `list_metadata` (copy the metadata, remove the shared secret) | 551,935 | 1.7 % |

The drop of the `serde_json::Value` trees is 5,880,978 instructions
(18.3 %). `summary_json` copies each field name and each text of each
connection into a `Value` tree. The route writes the tree one time and
drops it. DHAT gives 30,000 of the 45,067 heap blocks (66.6 %) to the trees.
