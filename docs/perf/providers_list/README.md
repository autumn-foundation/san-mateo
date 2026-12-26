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

## After: each item borrows its provider

`api::list_items::ProviderItem` holds references to the fields of the
provider, and `axum::Json` writes them directly. The bytes of the reply do
not change. The test `the_provider_list_has_exact_bytes`
(`crates/san-mateo/tests/list_replies.rs`) is from before the change and
passes with no change.

| Counter | Before | After | Change |
|---|---|---|---|
| Instructions | 12,357,752 | 4,535,577 | -63.3 % |
| Heap blocks | 13,390 | 55 | -99.6 % |
| Heap bytes | 1,384,062 | 607,834 | -56.1 % |

Of the rest, 98.2 % is the write of the JSON text.
