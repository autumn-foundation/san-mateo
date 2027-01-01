# connection_read: profiles of one connection read

`cargo xtask bench connection_read` writes these numbers. See
`docs/xtask.md` and the bench in
`crates/san-mateo/benches/connection_read.rs`. The workload sends
`GET /connections/{connection_id}` through `api::router`. An app does this to
get a valid token before it calls the provider itself (`getConnection` and
`getToken` in the Nango SDKs). The store is a `MemoryStore` with one `OAUTH2`
connection: a token reply of 7 fields, 2 connection config values, 4 metadata
values, 2 tags and an end user in an organization. The token is valid, so no
call refreshes it. The counts are for one call, from valgrind callgrind
(instructions) and DHAT (heap). They do not use the clock. They change by less
than 1 % between runs.

## Baseline: a JSON value for the full connection (main @ 829abd5)

| Counter | Value for each call |
|---|---|
| Instructions | 176,914 |
| Heap blocks | 208 |
| Heap bytes | 27,163 |

The cost of one call (callgrind, inclusive):

| Function | Instructions for each call | Part of the call |
|---|---|---|
| `SanMateo::get_connection` | 52,146 | 29.5 % |
| of it: `open_credentials` (decrypt, then parse) | 35,946 | 20.3 % |
| `api::connection_json` | 44,196 | 25.0 % |
| `axum::Json::into_response` (write the reply, then drop the value) | 35,290 | 19.9 % |
| `api::Env` (the API key check) | 12,969 | 7.3 % |

`connection_json` copies each field name and each text of the connection into
a `serde_json::Value` tree. The route writes the tree one time and drops it.
The token reply of the provider (`raw`), the connection config and the
metadata are deep copies of trees that the route owns.

## After: the reply borrows the connection

`api::list_items::ConnectionReply` holds references to the fields of the
connection, and `axum::Json` writes them directly. `Credentials::into_json`
moves the token reply into the JSON value of the credentials, and
`SanMateo::to_connection` moves the connection config and the metadata out of
the row. The fields are in the order of their names, as in a `Value`, so the
bytes of the reply do not change. The same code still removes the refresh
tokens. The tests in `crates/san-mateo/tests/connection_reply.rs` are from
before the change and pass with no change.

| Counter | Before | After | Change |
|---|---|---|---|
| Instructions | 176,914 | 118,790 | -32.9 % |
| Heap blocks | 208 | 109 | -47.6 % |
| Heap bytes | 27,163 | 16,966 | -37.5 % |

The top costs after the change (inclusive, for each call):

| Function | Instructions for each call | Part of the call |
|---|---|---|
| `SanMateo::get_connection` | 47,343 | 39.9 % |
| of it: `open_credentials` (decrypt, then parse) | 35,984 | 30.3 % |
| `axum::Json::into_response` (write the reply) | 24,679 | 20.8 % |
| `api::Env` (the API key check) | 12,910 | 10.9 % |
| `Credentials::into_json` | 6,760 | 5.7 % |

The rest is the decryption, the parse of the credentials and the JSON text.

## Again, after a merge of main (5232502)

Main has three new auth modes and hides two more values in this reply. The
workload is the same. Both columns are from the same session:

| Counter | main @ 5232502 | With the change | Change |
|---|---|---|---|
| Instructions | 180,265 | 119,648 | -33.6 % |
| Heap blocks | 212 | 108 | -49.1 % |
| Heap bytes | 27,392 | 17,158 | -37.4 % |
