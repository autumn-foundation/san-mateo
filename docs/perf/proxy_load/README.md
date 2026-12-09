# proxy_load: profiles of the proxy path

`cargo xtask bench proxy_load` writes these numbers. See `docs/xtask.md` and
the bench in `crates/san-mateo/benches/proxy_load.rs`. The workload sends
`GET /proxy/...` through `api::router` with a `MemoryStore` and a fake
upstream that returns 4 KiB of JSON. The counts are for one call, from
valgrind callgrind (instructions) and DHAT (heap). They do not use the
clock. They change by less than 1 % between runs.

## Baseline: four URL parses in `SanMateo::prepare` (main @ e168144)

| Counter | Value for each call |
|---|---|
| Instructions | 120,286 |
| Heap blocks | 175 |
| Heap bytes | 17,173 |

`url::ParseOptions::parse` (inclusive) is 15,500 instructions for each call,
12.9 % of the call. `prepare` parses the same URL four times:

| Caller | Instructions for each call |
|---|---|
| `proxy::join_url` (checks the joined URL) | 4,120 |
| `proxy::add_query` (checks the joined URL again) | 4,120 |
| `proxy::check_upstream` (the joined URL and the query) | 4,120 |
| `proxy::host_of` (the provider base URL) | 3,112 |
