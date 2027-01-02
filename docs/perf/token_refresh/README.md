# token_refresh: profiles of the background token refresh

`cargo xtask bench token_refresh` writes these numbers. See `docs/xtask.md`
and the bench in `crates/san-mateo/benches/token_refresh.rs`. One call of the
workload is one `SanMateo::background_tick` that refreshes 100 `OAUTH2`
connections: Google, HubSpot and Microsoft, with tokens as long as those of
the real providers. The store is a `MemoryStore`, and the transport is a fake
with no I/O. The counts are from valgrind callgrind (instructions) and DHAT
(heap). They do not use the clock. They change by less than 1 % between runs.

## Baseline: a refresh opens the same credentials four times (main @ aeb2768)

`cargo xtask bench token_refresh --calls 10`:

| Counter | Value for each tick |
|---|---|
| Instructions | 51,444,867 |
| Heap blocks | 24,515 |
| Heap bytes | 9,510,651 |

The cost of one tick (callgrind, inclusive, from the call records):

| Function | Calls | Instructions | Part of the tick |
|---|---|---|---|
| `SanMateo::open_credentials` | 400 | 26,258,042 | 51.0 % |
| of which `KeyRing::open` (base64 and AES-GCM) | 400 | about 17.9 M | 35 % |
| of which the parse of the JSON text | 400 | 8,261,595 | 16.1 % |
| `SanMateo::new_credentials` (the token call) | 100 | 9,456,962 | 18.4 % |
| `KeyRing::seal_json` | 100 | 6,220,949 | 12.1 % |
| The fake endpoint (bench only) | 100 | 4,970,720 | 9.7 % |

Four functions open the credentials of one connection: `mark_not_refreshable`
and `sweep_one` for the row of the sweep, then `refresh_task` and
`refresh_locked`, which each read the row again. The sealed text is the same
each time, unless another writer changed the row.

## After: a refresh opens its credentials one time

The sweep opens the credentials of a row one time and gives them to the
refresh, with the sealed text that they came from. The refresh still reads the
row two times: before the lease and under the lease. It opens the credentials
again only when the sealed text of the row is a different one. A reconnect, an
import, another refresh and a key rotation each write a new sealed text.

`cargo xtask bench token_refresh --calls 10`, same machine and session:

| Counter | Before | After | Change |
|---|---|---|---|
| Instructions | 51,444,867 | 31,623,050 | -38.5 % |
| Heap blocks | 24,515 | 19,413 | -20.8 % |
| Heap bytes | 9,510,651 | 7,590,391 | -20.2 % |
| Calls of `open_credentials` | 400 | 100 | -75 % |

A refresh that starts in a read (`GET /connections/{id}` or the proxy) opens
the credentials two times, not three: in the read and in the refresh.
