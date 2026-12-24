# providers_list: profiles of the provider list

`cargo xtask bench providers_list --calls 10` writes these numbers. See
`docs/xtask.md` and the bench in
`crates/san-mateo/benches/providers_list.rs`. The workload sends
`GET /providers` through `api::router`, as an integration picker does. The
catalog has 1000 providers, as many as the full Nango catalog. The counts are
for one call, from valgrind callgrind (instructions) and DHAT (heap). They do
not use the clock. They change by less than 1 % between runs.

## Baseline: a JSON value for each provider (main @ 3a27184)

| Counter | Value for each call |
|---|---|
| Instructions | 12,357,752 |
| Heap blocks | 13,390 |
| Heap bytes | 1,384,062 |

The cost of one call (callgrind, inclusive):

| Function | Instructions for each call | Part of the call |
|---|---|---|
| `axum::Json::into_response` (write the reply, then drop the values) | 6,679,688 | 54.1 % |
| of it: the drop of the `serde_json::Value` trees | 2,208,093 | 17.9 % |
| the `json!` value of each provider | 4,672,723 | 37.8 % |

The trees take 13,333 of the 13,390 heap blocks. With the pinned Nango
catalog (1048 providers, not in the repository) one call takes 13,095,901
instructions and 14,125 heap blocks.
