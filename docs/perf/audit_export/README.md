# audit_export: profiles of the OCSF export

`cargo xtask bench audit_export --calls 20` writes these numbers. See
`docs/xtask.md` and the bench in
`crates/san-mateo/benches/audit_export.rs`. The workload sends
`GET /audit/ocsf?limit=1000` through `api::router`, as a SIEM collector does
when it catches up (ADR 0022). One call gives a page of 1,000 events. The
events are calls of 20 agents, each with a grant below a root grant. The
counts are for one call, from valgrind callgrind (instructions) and DHAT
(heap). They do not use the clock. They change by less than 1 % between
runs.

## Baseline: a JSON value for each event (main @ bcd5950)

| Counter | Value for each call |
|---|---|
| Instructions | 128,583,342 |
| Heap blocks | 155,035 |
| Heap bytes | 22,807,283 |

The cost of one call (callgrind, inclusive):

| Function | Instructions for each call | Part of the call |
|---|---|---|
| `service::audit::ocsf_event_in_chain` (1,000 events) | 55,321,567 | 43.0 % |
| write of the reply (`serde_json::Value::serialize`) | 39,496,968 | 30.7 % |
| drop of the `serde_json::Value` trees | 23,092,722 | 18.0 % |

One event is a tree of about 20 maps. `ocsf_event_in_chain` copies each
field name, each fixed text and each text of the call into the tree. The
route writes the tree one time and drops it. DHAT gives 147,400 of the
155,035 heap blocks to the trees.

## After: each event borrows its call and its grant

`service::ocsf::OcsfEvent` holds references to the call, the grant and the
chain. `axum::Json` writes each event directly from the rows of the page,
with no list of the events in memory. The fields are in the order of their
names, as in a `Value`, so the bytes of the reply do not change. The tests
in `crates/san-mateo/tests/audit_bytes.rs` are from before the change and
pass with no change. `SanMateo::audit_ocsf`, `ocsf_event` and
`ocsf_event_in_chain` still give a `Value`. They make it from the same
`OcsfEvent`.

| Counter | Before | After | Change |
|---|---|---|---|
| Instructions | 128,583,342 | 43,245,606 | -66.4 % |
| Heap blocks | 155,035 | 7,631 | -95.1 % |
| Heap bytes | 22,807,283 | 4,821,711 | -78.9 % |

The write of the reply is now 91 % of the call: about 1,300 bytes of JSON
for each event. The copy of the rows in the `MemoryStore` is 7,017 of the
7,631 heap blocks. A database store has other costs: `cargo xtask ledger`
measures them.

## Measured again on a newer main

Main then got the read of the grants of a page in batches
(`docs/perf/ledger/README.md`, `audit-grants-after/`). The two changes work
together. Same machine and session, before (main @ 10a18ac with this bench)
and after (this change on top of it):

| Counter | Before | After | Change |
|---|---|---|---|
| Instructions | 126,562,019 | 43,523,932 | -65.6 % |
| Heap blocks | 154,807 | 7,403 | -95.2 % |
| Heap bytes | 22,839,286 | 4,853,716 | -78.7 % |
