# ⛏️ Prospect pre-registration: do the full-scan reports need a page at 10,000 connections?

APPARATUS BRANCH. NON-PRODUCTION. THIS BRANCH NEVER MERGES.

- Date: 2026-12-14 (written and committed before the first measurement)
- Persona: Prospect (R&D), San Mateo project

## Question (falsifiable)

At 10,000 OAuth2 connections in one integration of one environment, does
`GET /health/connections` (ADR 0033) or `GET /integrations/{key}/scope-gaps`
(ADR 0031) take more than 1,000 ms (p95, release build) or reply with more
than 10 MB, on `SqliteStore` or `PgStore`, in the worst case where every
connection is in the reply?

## Decision that depends on the answer

- Decision: build a page (or a store-side count) for the two reports now, or
  shelve it. ADR 0031 and ADR 0033 both defer the page "for an environment
  with very many connections". The Nova follow-up list has "paging" as not
  built.
- Decider: Mark.
- YES (line crossed): recommend a page now. The report names the store, the
  route and the knee, and the control result says where the fix goes.
- NO (line held): shelve the page. The shelf trigger is the largest measured
  size under the line, from the 100,000 run. No page work until a consumer
  environment comes near it.

## Criteria (set now, do not move)

- YES if, at N = 10,000, any of these holds for health or scope-gaps on
  either store: p95 > 1,000 ms, or reply body > 10,000,000 bytes.
- NO if all of these hold at N = 10,000 for both routes on both stores:
  p95 <= 1,000 ms and reply body <= 10,000,000 bytes.
- p95 of 10 timed runs is the 10th value (nearest rank), so p95 = max.
- Control: `GET /connections` (the incumbent full list, also with no page),
  same store, same N, same harness. Read: if a report p95 is at most 2x the
  control p95 at 10,000, the cost is the shared `Store::list_connections`
  scan, and a fix belongs there (all three routes). If more than 2x, the cost
  is in the report and a fix belongs in the report.
- Worst-case edge: N = 100,000 is also run. It does not change the verdict.
  It sets the shelf trigger (NO) or shows the slope (YES).
- Riskiest assumption first: scope-gaps opens (AES-256-GCM + JSON parse) the
  credentials of each connection. Run scope-gaps on SqliteStore at 10,000
  first.

## Conditions

- Container: 4 vCPU, 15 GB RAM, Linux, local disk. Rust 1.99.0 (pinned),
  `cargo bench` profile (release).
- Calls go through `san_mateo::api::router(...).oneshot(...)` in process,
  with the body read to the end (no network socket). The time is the wall
  time of the call and the body read.
- SqliteStore: `with_connector`, one file on local disk, WAL, as
  `cargo xtask ledger` opens it. PgStore: local Postgres 16, pool size 4.
  `ANALYZE` after the seed (both stores).
- Data: one environment `prod`, one OAUTH2 integration with scopes
  `a b c`. N connections. Each has `raw.scope = "a"` (so each is `short`),
  an `expires_at` 1 hour before now (so each is `expired` and in
  `attention`), an end user, and small metadata. Seed is fixed (no random
  choice changes the data shape).
- Sizes: 1,000, 10,000, 100,000. For each store, size and route: 1 warm-up
  call (not counted), then 10 timed calls. All runs are logged.

## Time box and budget

- One working day (this run). No real provider, OAuth app, account or spend.
  `MemoryTransport`-style fake transport, local stores only.
- If the 100,000 seed does not finish inside 30 minutes on a store, that size
  is recorded as "not measured" for that store. The verdict uses 10,000 only.

## Containment

- Branch `claude/project-thread-2d6f38`, marked by this file. No PR for
  merge. The bench file is apparatus and is archived, not merged.

## Prior art checked

- Ledger (`cargo xtask ledger`, PRs #47 #54 #62 #68 #76 #80): measured
  `GET /connections` at 500 / 2,000 / 8,000 in SQLite VM steps and Postgres
  buffers. It found the read linear by contract and removed a SQLite temp
  B-tree (#80). It did not measure wall time, the health report, scope-gaps,
  or sizes above 8,000.
- Bolt (`cargo xtask bench`): proxy and records only.
- Snag 2026-12-13: health report correctness (#78), not scale.
- ADR 0031 and ADR 0033: defer the page with no number.
- No open issue or PR about a page for these routes (checked 2026-12-14).
