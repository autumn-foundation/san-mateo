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
