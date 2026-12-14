# ⛏️ Prospect: do the health and scope-gaps reports need a page at 10,000 connections? (kill: 128 ms p95 vs 1,000 ms line)

APPARATUS BRANCH. NON-PRODUCTION. NEVER MERGES.

## 🎯 Question

At 10,000 OAuth2 connections in one integration, does `GET /health/connections`
(ADR 0033) or `GET /integrations/{key}/scope-gaps` (ADR 0031) take more than
1,000 ms p95 or reply with more than 10 MB, on SqliteStore or PgStore, in the
worst case (each connection in the reply)?
Decision: build a page or a store-side count now, or shelve it. Decider: Mark.

## ⚖️ Pre-registration

`PREREGISTRATION.md`, commit `af14b12` (before the apparatus commit and before
the first measurement). YES if any route on any store is over 1,000 ms p95 or
10,000,000 bytes at N = 10,000. Control: `GET /connections`. The 100,000 run
sets the shelf trigger only.

## 🔍 Prior art

Ledger measured `GET /connections` to 8,000 rows in VM steps and buffers, not
wall time, and not the two reports (PRs #47 #54 #62 #68 #76 #80). ADR 0031 and
ADR 0033 defer the page with no number. No open issue or PR about it.

## 🧪 Apparatus and stubs list

`crates/san-mateo-server/benches/prospect_reports.rs` (this branch). It seeds N
connections with `SanMateo::import_connection`, runs `ANALYZE`, checks the worst
case (each connection in `attention`, in `short`, in the list), then times 1
warm-up and 10 calls of each route through `api::router(...).oneshot`.

Stubs (each one limits what the numbers prove):
1. In process: no socket, no TLS, no network between the app and San Mateo.
2. Postgres on the same host: no database network round trip (one query per
   report, so a real RTT adds about one RTT, not N).
3. One caller at a time: no concurrent load, no other tenant.
4. One integration, one environment; uniform small rows (short end user,
   one metadata key, no tags, no connection config).
5. The environment secret key, not a scoped API key. MCP tool path not timed.
6. A transport that panics on any provider call (none happened).
7. Shared 4 vCPU container; the noise shows in the run spread.

## 📊 Assay (p95 ms of 10 runs = max; all runs in `runs.log`)

| Store | N | scope-gaps | health | control: list | health bytes |
|---|---|---|---|---|---|
| SQLite | 1,000 | 8.7 | 7.1 | 8.0 | 292,148 |
| SQLite | 10,000 | 86.1 | **128.0** | 140.1 | 2,920,149 |
| SQLite | 100,000 | 1,077.9 | 1,320.1 | 1,219.7 | 29,200,150 |
| Postgres | 1,000 | 8.9 | 8.2 | 9.0 | 292,148 |
| Postgres | 10,000 | 96.2 | 118.7 | 122.9 | 2,920,149 |
| Postgres | 100,000 | 1,342.6 | 1,284.9 | 1,343.5 | 29,200,150 |

Scope-gaps bytes: 59,099 / 590,100 / 5,900,101. Seed time: SQLite 3.2 / 32.8 /
323.7 s, Postgres 1.6 / 21.4 / 167.6 s.

- At 10,000 the worst value is health on SQLite: 128.0 ms (7.8x under the line)
  and 2.92 MB (3.4x under).
- Control: each report is at or below the plain list (health/list p95 0.91
  SQLite, 0.97 Postgres; scope-gaps 0.61 and 0.78). The cost is the shared
  `Store::list_connections` scan and the JSON reply, not the report logic.
  Opening each credential (AES-GCM + JSON) in scope-gaps does not show.
- The cost is linear: 10x rows gives about 10x time and bytes.
- At 100,000 all three routes cross 1,000 ms on both stores, and the health and
  list replies are about 29 to 32 MB.

## 🏁 Verdict: KILL (no page now)

128.0 ms p95 vs the 1,000 ms line at 10,000 connections (bytes 2.92 MB vs
10 MB). Shelf with trigger: the largest measured size under the line is
10,000; 100,000 is over it. Revisit when a consumer environment has more than
10,000 connections. Then the fix belongs in `Store::list_connections` (a page
or cursor for all three routes: list, health, scope-gaps), not in one report,
because the control is as slow as the reports.

## 🔬 Reproduce

```bash
git checkout claude/project-thread-2d6f38
sudo service postgresql start   # role sm/sm, db sm_prospect
cargo bench -p san-mateo-server --features sqlite --bench prospect_reports --no-run
B=$(ls target/release/deps/prospect_reports-* | grep -v '\.d$')
PROSPECT_SIZES=10000,1000 $B --bench
PROSPECT_SIZES=100000 $B --bench
PROSPECT_STORE=postgres PROSPECT_PG_URL=postgres://sm:sm@localhost/sm_prospect PROSPECT_SIZES=10000,1000 $B --bench
PROSPECT_STORE=postgres PROSPECT_PG_URL=postgres://sm:sm@localhost/sm_prospect PROSPECT_SIZES=100000 $B --bench
```
