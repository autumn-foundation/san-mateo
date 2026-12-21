# grant_proxy: profiles of the grant proxy path

`cargo xtask bench grant_proxy` writes these numbers. See `docs/xtask.md` and
the bench in `crates/san-mateo/benches/grant_proxy.rs`. An agent sends
`GET /grant/proxy/crm/...` through `api::router` with a grant token, a goal
and an intent. The grant is the child of a root grant (a chain of two). The
environment has 50 end users with one connection each, in a `MemoryStore`.
The fake upstream returns 4 KiB of JSON. The counts are for one call, from
valgrind callgrind (instructions) and DHAT (heap). They do not use the clock.
They change by less than 1 % between runs.

## Baseline (main @ 16003d5)

| Counter | Value for each call |
|---|---|
| Instructions | 130,349 |
| Heap blocks | 188 |
| Heap bytes | 22,396 |

The same call through `GET /proxy` (`proxy_load`) is about 89,000
instructions and 129 heap blocks. The grant steps add the rest.

Top inclusive costs in `SanMateo::grant_proxy` (instructions for each call):

| Function | Instructions | Share of the call |
|---|---|---|
| `SanMateo::prepare` | 16,863 | 12.9 % |
| `SanMateo::open_credentials` (AES-GCM open, serde) | 15,217 | 11.7 % |
| `SanMateo::grant_by_token` (lookup HMAC, soft SHA-256 under valgrind) | 14,174 | 10.9 % |
| `SanMateo::grant_connection` (the end-user connection pick) | 10,794 | 8.3 % |
| `SanMateo::grant_chain` (copies the grant row) | 3,455 | 2.7 % |
| `grants::policy_call` (with no policy hook) | 2,825 | 2.2 % |
| `MemoryStore::get_connection` (the second read of the picked row) | 2,857 | 2.2 % |

Heap blocks with a grant cause (DHAT, blocks for each call):

| Site | Blocks |
|---|---|
| `grants::policy_call`: the `PolicyCall` copy of the call, also with no hook | 10 |
| `proxy_charged` reads the connection row again (`get_connection`) | 8 |
| `grant_chain` copies the grant row and grows the chain | 6 |
