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

## After: each item borrows its row

`api::list_items::ConnectionItem` holds references to the fields of the
connection, and `axum::Json` writes them directly. The list also moves the
metadata map out of the row, and does not copy it. The fields are in the
order of their names, as in a `Value`, so the bytes of the reply do not
change. The test `the_connection_list_has_exact_bytes`
(`crates/san-mateo/tests/list_replies.rs`) is from before the change and
passes with no change.

| Counter | Before | After | Change |
|---|---|---|---|
| Instructions | 32,195,783 | 14,592,198 | -54.7 % |
| Heap blocks | 45,067 | 11,565 | -74.3 % |
| Heap bytes | 5,372,619 | 2,342,577 | -56.4 % |

The top costs after the change (inclusive, for each call):

| Function | Instructions for each call | Part of the call |
|---|---|---|
| `axum::Json::into_response` (write the reply) | 6,668,256 | 45.7 % |
| `MemoryStore::list_connections` (copy and sort the rows) | 4,521,872 | 31.0 % |
| drop of the rows | 1,560,696 | 10.7 % |

The rest is the JSON text and the store. A database store has other costs
than the `MemoryStore`: `cargo xtask ledger` measures them.
