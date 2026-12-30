# grant_reads: profiles of the grant reads of an owner

`cargo xtask bench grant_reads --calls 20` writes these numbers. See
`docs/xtask.md` and the bench in `crates/san-mateo/benches/grant_reads.rs`.
One call is three requests through `api::router`: `GET /grants` (400 grants
of 100 end users), `GET /grants/{id}/tree` (4 grants) and
`GET /grants/{id}/calls` (100 calls). The counts are for one call, from
valgrind callgrind (instructions) and DHAT (heap). They do not use the
clock. They change by less than 1 % between runs.

## Baseline: a JSON value for each grant and each call (main @ 486445c)

| Counter | Value for each call |
|---|---|
| Instructions | 42,793,480 |
| Heap blocks | 52,538 |
| Heap bytes | 5,671,193 |

The cost of one call (callgrind, inclusive):

| Function | Instructions for each call | Part of the call |
|---|---|---|
| write of the replies (`Json<Value>::into_response`) | 17,802,762 | 41.6 % |
| `api::grants::grant_json` | 14,300,687 | 33.4 % |
| drop of the `serde_json::Value` trees | 5,922,407 | 13.8 % |
| `MemoryStore::list_grants` | 4,759,293 | 11.1 % |

`grant_json` copies each field name and each text of the grant into a tree
of maps. It also makes the `authorization_details` as a list with copies of
the integration rules, and then copies that list into the tree. The route
writes the tree one time and drops it. DHAT gives 41,150 of the 52,538 heap
blocks (78 %) to the trees of the grants and the calls.

## After: each item borrows its grant or its call

`api::grant_items` has a struct for each item, which holds references to the
grant or to the call. `axum::Json` writes the items with no tree and with no
copy of the integration rules. The fields are in the order of their names,
as in a `Value`, so the bytes of the replies do not change. The tests in
`crates/san-mateo/tests/grant_replies.rs` are from before the change. They
have the exact bytes of each reply. `GET /grants/access` uses the same items.
The replies with one grant still make a `Value`, from the same item.

| Counter | Before | After | Change |
|---|---|---|---|
| Instructions | 42,793,480 | 19,759,782 | -53.8 % |
| Heap blocks | 52,538 | 13,054 | -75.2 % |
| Heap bytes | 5,671,193 | 2,865,473 | -49.5 % |

The write of the grant list is now 52.7 % of the call. The copy of the rows
in the `MemoryStore` is about 11,150 of the 13,054 heap blocks. A database
store has other costs: `cargo xtask ledger` measures them.
