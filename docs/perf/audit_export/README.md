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
