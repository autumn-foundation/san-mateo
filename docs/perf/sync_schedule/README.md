# sync_schedule: profiles of the sync schedule when no sync is due

`cargo xtask bench sync_schedule --calls 10` writes these numbers. See the
bench in `crates/san-mateo/benches/sync_schedule.rs`. One call is one
`SanMateo::background_tick` and one `GET /sync/status` through
`api::router`, for 500 connections with three hourly syncs (1,500 states).
No sync is due. The counts are for one call, from valgrind callgrind
(instructions) and DHAT (heap). They do not use the clock. They change by
less than 1 % between runs.

## Baseline: a JSON value for each state (main @ 45b73c0)

| Counter | Value for each call |
|---|---|
| Instructions | 73,060,727 |
| Heap blocks | 105,714 |
| Heap bytes | 11,024,844 |

The cost of one call (callgrind, inclusive):

| Function | Instructions for each call | Part of the call |
|---|---|---|
| `GET /sync/status`, the handler | 65,133,550 | 89.1 % |
| of it: `api::status_json` | 17,128,979 | 23.4 % |
| of it: write of the reply (`Json<Value>::into_response`) | 15,062,046 | 20.6 % |
| of it: the copy of the list into a second tree | 14,860,365 | 20.3 % |
| `due_syncs`, the scheduler part of the tick | 7,657,746 | 10.5 % |
| `effective_frequency_ms`, in both parts | 2,516,889 | 3.4 % |

The heap blocks of one call (DHAT):

| Site | Blocks | Part of the call |
|---|---|---|
| `api::status_json` | 40,501 | 38.3 % |
| the copy of the list into a second tree | 33,001 | 31.2 % |
| `SyncFunction::spec` in the status read | 12,012 | 11.4 % |
| `SyncFunction::spec` in the tick | 6,024 | 5.7 % |

`json!({"syncs": list})` copies a list of values: the route makes each
state as a tree, copies the tree, writes the copy and drops both. The
scheduler and the status read also ask the sync for its description again
for each connection, only to read the default frequency. A description has
four heap blocks.

## After: each item borrows its state, and one description for all connections

`api::sync_items` has a struct for the item, which holds references to the
state. `axum::Json` writes the items with no tree. The id and the frequency
go into the reply with no `String`. The fields are in the order of their
names, as in a `Value`, so the bytes of the reply do not change. The test
`the_sync_status_has_exact_bytes` is from before the change.

The search for due syncs and the status read call `SyncFunction::spec` a
fixed number of times for each sync, not one or more times for each
connection. A sync run still makes its own calls. The test
`the_schedule_asks_a_sync_for_its_description_a_fixed_number_of_times`
checks this.

| Counter | Before | After | Change |
|---|---|---|---|
| Instructions | 73,060,727 | 25,007,212 | -65.8 % |
| Heap blocks | 105,714 | 15,723 | -85.1 % |
| Heap bytes | 11,024,844 | 6,500,385 | -41.0 % |
| `GET /sync/status` only, instructions | 65,133,550 | 18,617,073 | -71.4 % |
| `due_syncs` only, instructions | 7,657,746 | 6,338,500 | -17.2 % |

The write of the reply is now 34.0 % of the call. The reads of the
`MemoryStore` are 35.4 %. A database store has other costs: `cargo xtask
ledger` measures them.
