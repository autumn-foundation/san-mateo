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

## After: one connection read, no policy call with no hook, no grant row copy

- `grant_proxy` gives the connection row that `grant_connection` picked to
  `SanMateo::connection_from_row`, and `proxy_charged` takes the open
  connection. The proxy does not read the row from the store again. On
  Postgres and SQLite this is one `SELECT` less for each grant call.
- `policy_verdict` takes a closure. With no policy hook, it does not make the
  `PolicyCall`.
- `grant_chain_of` moves the grant row into the chain, and `grant_proxy` uses
  the last item of the chain as the grant.

| Counter | Baseline | After | Change |
|---|---|---|---|
| Instructions | 130,349 | 121,353 | -6.9 % |
| Heap blocks | 188 | 162 | -13.8 % |
| Heap bytes | 22,396 | 21,507 | -4.0 % |

`GET /proxy` (`proxy_load`) on the same machine: 89,789 -> 90,502
instructions (+0.8 %, less than the 1 % noise floor of a moved harness),
129 -> 129 heap blocks, 14,564 -> 14,340 heap bytes.

## Again on main @ 2026-12-23 (after the approval, DPoP and finer grant steps)

Main added steps to the grant call (ADR 0046, ADR 0047, ADR 0050), so the
numbers above are old. The same bench, on the same machine in one session:
main with this change taken out, then main with this change.

| Counter | Main | With this change | Change |
|---|---|---|---|
| Instructions | 163,271 | 154,735 | -5.2 % |
| Heap blocks | 213 | 187 | -12.2 % |
| Heap bytes | 23,495 | 24,176 | +2.9 % |

The heap bytes go up because the boxed handler future is larger. The blocks
go down by the same 26 as before.

## Baseline: DPoP URLs and the approval hash for each call (main @ 59ae727)

`--size N` now sends each call as a `POST` with a body of `N` bytes. With no
`--size`, the call is the same `GET` as before.

Two steps of the call make a value that this call does not read:

- `api::dpop::request_urls` makes the URLs that a DPoP proof can name
  (ADR 0046). A bearer call has no proof.
- `SanMateo::approval_call_hash` makes the lookup hash of the call for the
  approval step (ADR 0050). It reads the headers, the query and the full
  body. A grant with no approval mode does not read the hash. The cost
  grows with the body.

| Counter | `GET` | 4 KiB body | 64 KiB body | 1 MiB body |
|---|---|---|---|---|
| Instructions | 199,016 | 417,361 | 3,816,069 | 55,165,127 |
| Heap blocks | 221 | 225 | 225 | 225 |
| Heap bytes | 25,512 | 37,813 | 222,368 | 3,172,032 |

For the `GET` (callgrind, inclusive):

| Function | Instructions | Share of the call |
|---|---|---|
| `SanMateo::sign_and_hash` (all of it is the approval hash here) | 26,607 | 13.4 % |
| `api::dpop::request_urls` | 16,397 | 8.2 % |

Valgrind hides the SHA instructions of the CPU, so `sha2` runs its portable
code. On a CPU with SHA instructions, the hash of a body costs much less
than these counts show. The hash still reads each byte of the body.

## After: make each value only for a call that reads it

- `request_urls` gives an empty list for a request with no proof. See
  `docs/perf/proxy_load/README.md`.
- `sign_and_hash` makes the approval hash only when `chain_needs_approval`
  is `true`: the same test that decided to read the hash. A held call has
  the same hash as before.

| Body | Instructions before | After | Change | Blocks before | After |
|---|---|---|---|---|---|
| none (`GET`) | 199,016 | 156,485 | -21.4 % | 221 | 190 |
| 4 KiB | 417,361 | 161,456 | -61.3 % | 225 | 194 |
| 64 KiB | 3,816,069 | 357,152 | -90.6 % | 225 | 194 |
| 1 MiB | 55,165,127 | 464,683 | -99.2 % | 225 | 194 |

The large changes for a body are counts of the portable SHA-256 code, as
the baseline section says. The part that holds on each CPU: a call with no
approval mode does not read its body for a hash.

For the `GET`, `sha2::sha256::compress256` goes from 37,156 to 20,292
instructions. Without it, the call goes from 161,860 to 136,170
instructions, -15.9 %, so the change does not depend on the SHA code.
