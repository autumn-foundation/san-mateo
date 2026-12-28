# ⛏️ Prospect: can each grant call that reached the provider have a log entry when the client hangs up, at 5 % cost or less and with the stop kept? (PURSUE the drop guard: 0 missing vs 0, cost 1.0 % vs 5 %)

APPARATUS BRANCH `claude/project-thread-capdrl`. NEVER MERGES.

## 🎯 Question

Is there a way to write an entry for every grant call that reached the
provider, also when the client hangs up or the server gets SIGTERM, that
costs at most 5 % of the grant proxy throughput and that still stops the
upstream call at a hang-up, as today?

- Decision: which fix issue #190 gets.
- Decider: Mark.

## ⚖️ Pre-registration

Commit `1dd6b47` (`prospect/hangup-log/PREREG.md`), pushed before the
apparatus and before the first measurement. Lines, on SQLite **and** on
Postgres: L1 0 calls with no entry, L2 throughput loss at most 5 %, L3 at
most 50 of 500 calls still open at the provider 1 s after a hang-up, L4 0
with no entry after SIGTERM and an exit in 30 s. KILL when no arm passes all.

## 🔍 Prior art

- Assay ledger: nothing on the call log. Issue #190 had no PR.
- `docs/plan.md`: the token refresh runs in a tracked task for this reason.
  That is arm B.
- ADR 0014: the call log is append-only. Arm D breaks that.

## 🧪 Apparatus

An arm switch (`PROSPECT_HANGUP`) in `service/grants.rs`, and a driver
(`driver/`) that starts the release binary, a stub provider and raw TCP
clients, and compares the paths at the provider with the rows in the database.

- **A** control: the code of `main` @ 486445c.
- **B** tracked task: the full call goes on after a hang-up.
- **C** drop guard: a dropped call writes its entry in a tracked task.
- **D** write first: an entry before the send, and a second write after it.

Stubs list (what the numbers do not prove):

1. Only `grant_proxy` over REST has the arms. `grant_tool` and the `proxy`
   tool of `/grant/mcp` were not run. The MCP tool uses the same function.
2. A hang-up during the checks, before the charge, writes no entry in C. A
   slow policy hook makes that time longer. The provider gets no call then.
3. The guard spawns with `tokio::spawn`. A future that is dropped outside a
   Tokio runtime (an embedded app, Python) would panic. Not run.
4. No wasm32 and no Durable Object run.
5. When the drop falls on the write of the entry, C writes the same id a
   second time. The primary key refuses it, and the log then has a false
   warning "a grant call log entry was not written". `MemoryStore` has no
   such key, so it would keep two rows. Not run.
6. Arm D inserts a second row in place of an UPDATE.
7. One machine: 4 vCPU, client, provider, server and database together. The
   throughput figures are for a comparison only.

## 📊 Assay

Each run is in `runs/`. No run was dropped.

| Line | Store | A (today) | B tracked task | C drop guard | D write first |
|---|---|---|---|---|---|
| L1a missing / at provider | SQLite | 1,026 / 1,445 | 0 / 1,284 | **0 / 589** | 0 / 327 |
| | Postgres | 1,113 / 1,730 | 0 / 1,967 | **0 / 1,541** | 0 / 1,074 |
| L1b missing / at provider | SQLite | 26 / 59 | 0 / 601 | **0 / 91** | 0 / 51 |
| | Postgres | 0 / 0 | 0 / 617 | **0 / 9** | 0 / 0 |
| L2 throughput against A | SQLite (10 rounds) | 2,338/s | -0.4 % | **-1.0 %** | -28.8 % |
| | Postgres (30 rounds) | 3,342/s | +0.8 % | **-0.5 %** | -35.2 % |
| L3 still open after 1 s, of 500 | both | 0 | **500 (miss)** | **0** | 0 |
| L4 missing after SIGTERM, of 250 | both | 250 | 0 | **0** | 0 |
| L4 longest exit | both | 23 ms | 1,089 ms | **45 ms** | 23 ms |
| SIGKILL missing, of 250 (not judged) | both | 250 | 250 | 250 | **0** |

- Validity: A misses more than 100 entries in L1a on both stores. Passed.
- Noise guard: SQLite 2.61 %. Postgres missed it after 10 rounds (3.52 %,
  line 3 %), so the 20 registered extra rounds ran: 0.13 %. Passed.
- Entries of C with no call at the provider in L1a and L1b: 274 and 124 on
  SQLite, 192 and 24 on Postgres. The client left after the guard
  was armed and before the send.

**L1b was a weak test on Postgres** (9 calls of C and none of A and D reached
the provider). So I ran one more workload, `x1`, NOT registered: the same,
with a hang-up after 0 to 60 ms.

| x1 (exploratory) | A | B | C | D |
|---|---|---|---|---|
| Missing / at provider, SQLite | 31 / 1,214 | 0 / 1,846 | 0 / 1,471 | 0 / 1,311 |
| Missing / at provider, Postgres | 98 / 1,582 | 0 / 1,935 | 0 / 1,661 | 0 / 1,553 |
| Charged calls / entries, SQLite | 1,415 / 1,183 | 1,846 / 1,846 | 1,607 / 1,607 | - |
| Charged calls / entries, Postgres | 1,620 / 1,484 | 1,935 / 1,935 | 1,691 / 1,789 | - |

On Postgres, C has 98 more entries than charges: the client left before the
charge ended. Those entries say "allowed" for a call that did not go out.

## 🏁 Verdict

**PURSUE arm C, the drop guard.** It is the only arm that passes each line on
both stores. The number that carries it: 0 missing entries, at a cost of 1.0 %
of the throughput at most (line 5 %; that is inside the noise).

- B misses L3: all 500 calls stay open at the provider after the clients
  left. It gives the real status of the provider, which C cannot.
- D misses L2 by a factor of 6 to 7. It is the only arm that survives a crash.
- What C does not give: the status is empty for a call whose client left, and
  a crash (SIGKILL) still loses the entries of the calls in progress.

## 💰 Cost to productionize

1. The guard in `service/grants.rs`, for `grant_proxy` and `grant_tool`, with
   tests for a drop during the charge, the send, the wait and the write.
2. One write for each entry: no second insert of the same id, no false
   warning, and no double row in `MemoryStore` (stub 5).
3. A drop outside a Tokio runtime must not panic (stub 3). Check the Python
   bindings and the Workers example.
4. A choice of what the entry says when the client left: an own verdict code,
   or "allowed" with an empty status. A new code goes in `policy.rs` and
   `verus/policy.rs`, in the OCSF export and in `openapi.yaml`. It also makes
   the entries of calls that never went out honest.
5. A decision on calls that end during the checks (stub 2).
6. ADR 0014, CHANGELOG, and a line in the docs that a crash can lose an entry.
7. Gates: Warden (an agent must not hide a call), Bolt (`grant_proxy`),
   Snag (the repro of #190 again). Merge after PR #219, which changes the
   same functions.

## 🔬 Reproduce

```sh
git checkout claude/project-thread-capdrl
sudo service postgresql start   # role sm/sm (superuser), database sm_hang
cargo build --release -p san-mateo-server --features sqlite
cd prospect/hangup-log && (cd driver && cargo build --release)
export SM_BIN=$PWD/../../target/release/san-mateo OUT=/tmp/hangout
D=driver/target/release/prospect-hangup-driver
$D C sqlite l1a     # ARM A|B|C|D, STORE sqlite|pg, l1a|l1b|l3|l4|kill|x1
./l2.sh pg 1 30     # the cost rounds; they append to runs/
python3 analyze.py runs
```
