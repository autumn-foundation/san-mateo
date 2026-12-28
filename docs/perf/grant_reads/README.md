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
