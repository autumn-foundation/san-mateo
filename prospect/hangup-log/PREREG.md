# Assay plan: a call log entry for a grant call whose client hangs up

APPARATUS BRANCH. NOT FOR PRODUCTION. NEVER MERGES.

Written and pushed before the apparatus and before the first measurement.
The numbers in "Lines" do not move after data exists.

## Question

Issue #190: a client that hangs up drops the task of the request. The
provider got the call, and the call log has no entry.

Is there a way to write an entry for **every** grant call that reached the
provider, also when the client hangs up or the server gets SIGTERM, that
costs at most 5 % of the grant proxy throughput and that still stops the
upstream call at a hang-up, as today?

It can come back "no": each arm below can miss a line.

## Decision

- Decision: which fix issue #190 gets. The issue says "it is a design
  decision", because a tracked task changes what a hang-up means.
- Decider: Mark.
- Yes: build the arm that passes. No: Mark chooses which property to give
  up (cost, the stop at a hang-up, or the full log), with the numbers.

## Arms

- **A, control**: `main` @ 486445c. The entry is written after the reply, in
  the task of the request. Runs twice in each round (A1, A2).
- **B, tracked task**: the full grant call runs in a tracked task, as the
  token refresh does. The fix that the issue names.
- **C, drop guard**: the call stays in the task of the request. A guard holds
  the entry from just before the charge until the write of the entry ended.
  When the call is dropped, the guard writes the entry in a tracked task.
- **D, write first**: one entry before the send, a second write after the
  reply (a stand-in for an UPDATE of the status).

## Riskiest assumption

That the guard of C has no window: a drop during the charge, the send, the
wait or the write of the entry must each give an entry. Tested first (L1).
If C fails L1, only B and D are left, and they probably miss L3 and L2.

## Conditions

- The release binary `san-mateo` as its own process, REST route
  `GET /grant/proxy/{key}/...`, real loopback sockets, a stub provider in the
  driver process.
- Stores: a file SQLite database (WAL) and local Postgres 16 with `fsync` on.
  A line must hold on both. The memory store does not count: the assay of
  2026-12-21 showed that it overstates effects.
- 4 vCPU Linux VM. Each call has its own path, so a provider hit and a log
  entry match one to one. The log is read from the database.

## Lines

An arm passes when it meets L1 to L4 on both stores.

| Line | Workload | Pass |
|---|---|---|
| L1a coverage | 2,000 calls, 32 at a time, the provider replies after 20 ms, the client hangs up after a random 0 to 40 ms (seed 190) | 0 calls at the provider with no entry, 5 s after the last hang-up |
| L1b worst case | 2,000 calls, the provider replies at once, hang-up after a random 0 to 8 ms: the drop falls on the charge and on the write of the entry | 0 |
| L2 cost | no hang-up, the provider replies at once (the worst case for a relative cost), 16 clients with a grant each, 2,000 calls a run, 10 rounds of A1 B C D A2 in a rotated order | median throughput at most 5 % below the control (the median of all A1 and A2 runs) |
| L3 stop | 500 calls to a provider that needs 5 s, all hang up after 300 ms | at most 50 calls still open at the provider 1 s after the last hang-up |
| L4 SIGTERM | 50 calls in progress (provider 2 s), SIGTERM and a hang-up of all clients at the same time, 5 runs | 0 calls with no entry, and the process exits in 30 s |

- Validity: arm A must show at least 100 calls with no entry in L1a. If not,
  the apparatus does not make the fault, and there is no verdict.
- Noise guard of L2: the medians of A1 and A2 within 3 %. If not, run 20 more
  rounds once. If it still fails, L2 is undetermined for that store.
- Entries with no provider hit are counted and reported. They are not a line:
  a charged call that never went out can have an entry.
- Reported, not judged: SIGKILL with 50 calls in progress. Only D can pass
  it. The log has the same hole today for a crash.

**PURSUE** when B, C or D passes all lines. With more than one: the arm with
the fewest store writes for each call, then the smallest L2 cost.
**KILL** when no arm passes.

L3 for B is close to known in advance. It is measured for its size, not as a
test of the question.

## Prior art

- Assay ledger: no assay of the call log. Issue #190 is open, with no PR.
- `docs/plan.md`, threat table: the refresh runs in a tracked task for this
  same reason (arm B exists as a pattern: `spawn_tracked_with_result`).
- ADR 0014: "Each call, allowed or refused, goes into an append-only call
  log". An UPDATE of an entry (arm D) breaks "append-only".
- PR #219 (open) stops the retries when the grant ends. It does not change
  the hang-up.

## Containment

Branch `claude/project-thread-capdrl`, no pull request. An arm switch by the
environment variable `PROSPECT_HANGUP`. No real provider, no spend, no
network other than loopback.

## Time box

One day (this run).
