# ⛏️ Prospect: does a nonce source with no system call cut `save_records` by 5 %? (PURSUE: 8.2 % vs 5 %)

APPARATUS BRANCH `claude/project-thread-hcyshb`. NEVER MERGES.

## 🎯 Question

Does a nonce source with no system call cut the wall time of
`SanMateo::save_records` (1000 records of about 300 B, `MemoryStore`) by
5 % or more against `OsRng` (one `getrandom` system call for each seal)?

- Decision: the open item of PR #103 ("Not changed (needs a decision)"):
  move `KeyRing::seal` to a user-space CSPRNG, or keep `OsRng`.
- Decider: Mark.

## ⚖️ Pre-registration

Commit `7f125e7` (`prospect/nonce-source/PREREG.md`), pushed before the
apparatus (`4918849`) and before the first measurement. Lines: KILL if the
ceiling arm C or the candidate arm B cuts less than 5 %. PURSUE if B cuts
5 % or more. Noise guard: A1 and A2 within 2 %.

## 🔍 Prior art

- Assay ledger: no earlier assay of the nonce source.
- PR #103: `strace -c` gave 1 `getrandom` per seal, but no wall time
  (callgrind does not count kernel time).
- rand 0.8.8 `ThreadRng` (the version in the lock file): ChaCha12,
  reseeds from the OS every 64 KiB and after a `fork` (fork counter in
  `rngs/adapter/reseeding.rs`).
- rand 0.10.3 `ThreadRng` (also in the lock file, from another crate):
  its docs say "`ThreadRng` is not automatically reseeded on fork". This
  is a hard fact for the cost below.

## 🧪 Apparatus

- `crypto.rs`: `prospect_nonce`, an arm switch read once from
  `PROSPECT_NONCE` (A = `OsRng`, B = `rand::thread_rng()`, C = a process
  counter, NOT secure, the ceiling).
- `crates/san-mateo/benches/prospect_nonce.rs`: the `records_save` bench
  with a timer round each `save_records` call, plus a micro bench (100,000
  seals of 300 B).
- `prospect/nonce-source/run_assay.sh`, `analyze.py`.

Stubs list (what the measurement does not prove):

1. `MemoryStore`, not a durable store. The registered number is the CPU
   path only. See the exploratory SQLite run below.
2. One machine class (4 vCPU Firecracker VM, Xeon 2.3 GHz, Linux 6.18,
   glibc 2.39). On glibc 2.41 or later with a vDSO `getrandom`, the cost
   of A is smaller. getrandom 0.2 calls the system call itself, so this
   applies only after a getrandom upgrade.
3. One thread, `current_thread` Tokio runtime. No contention measured.
4. No wasm32 measurement (the browser `crypto.getRandomValues` path).
5. Arm C is not secure. It only gives the ceiling.

## 📊 Assay

15 process runs for each arm, interleaved A1 B C A2, 20 timed calls in
each process. Times are the median per call, then the median over the runs.

Mechanism check (`strace -f -c`, timings under strace are not used):
A = 121,007 `getrandom` calls (21,000 seals + 100,000 micro seals + 7),
B = 28, C = 5.

| Workload | A1 | A2 | B | C | Cut B | Cut C |
|---|---|---|---|---|---|---|
| Primary: 1000 × 300 B, MemoryStore | 2.731 ms | 2.689 ms | 2.482 ms | 2.459 ms | **8.19 %** | 9.02 % |
| Worst case: 1000 × 20 B, MemoryStore | 1.707 ms | 1.691 ms | 1.428 ms | 1.447 ms | 15.73 % | 14.64 % |
| Exploratory (NOT registered): 1000 × 300 B, file SqliteStore (WAL) | 10.329 ms | 10.279 ms | 9.931 ms | 10.037 ms | 3.57 % | 2.54 % |

- Noise guard: A1 vs A2 = 1.57 % (primary), 0.97 % (worst case). Passed.
- Micro: one seal of 300 B, median 823 ns (A) against 606 ns (B), 604 ns
  (C). The system call costs about 220 ns, 26 % of a seal.
- Ranges: on the primary workload, B max (2.602 ms) is above A min
  (2.581 ms), so single runs overlap; the medians do not.
- On the SQLite run, the ranges of A and B overlap a lot and B beats C.
  The difference there is near the noise.

## 🏁 Verdict

**PURSUE** against the registered line: arm B cuts the primary workload by
**8.2 %** (line 5 %), the ceiling C by 9.0 %, the noise guard holds.

Scope that the decider must read with the verdict: the registered workload
is the CPU path (`MemoryStore`). On a durable SQLite store the same change
gave 3.6 % (exploratory, after the data, so it does not change the
verdict). On Postgres the share is smaller again (a network round trip per
batch). The win is real but small at the end-to-end level, and the seal is
26 % faster in isolation.

## 💰 Cost to productionize

1. `KeyRing::seal`: `OsRng` to `rand::thread_rng()`. One line.
2. Fork safety gate (the main risk). AES-GCM with a repeated nonce under
   one key gives away the auth key. rand 0.8 reseeds after a fork; rand
   0.10 does not. The Python bindings run in processes that can fork
   (`multiprocessing`). So the PR needs a test that forks after a seal and
   checks that parent and child nonces differ, so that a later rand upgrade
   (a Ballast move) fails CI and does not ship silent nonce reuse. Or keep
   own fork detection (a pid check) beside the CSPRNG.
3. wasm32: `thread_rng` seeds through getrandom 0.2 with `js`, as `OsRng`
   does today. Check `cargo xtask wasm` and the workers example.
4. `clock.rs:161` also uses `OsRng`; out of scope unless it is hot.
5. CHANGELOG "Changed" line (nonce source), ADR 0003 line.
6. Gates: Warden (nonce uniqueness, fork), Bolt (records_save number),
   Ballast (rand version pin and the fork test).

Estimate: half a day with the fork test.

## 🔬 Reproduce

```sh
git checkout 8b3735c
cargo bench -p san-mateo --bench prospect_nonce --no-run
B=$(ls -t target/release/deps/prospect_nonce-* | grep -v '\.d$' | head -1)
prospect/nonce-source/run_assay.sh $B full /tmp/full.txt
prospect/nonce-source/run_assay.sh $B tiny /tmp/tiny.txt
python3 prospect/nonce-source/analyze.py /tmp/full.txt /tmp/tiny.txt
# exploratory SQLite run
cargo bench -p san-mateo-sqlite --bench prospect_nonce_sqlite --no-run
S=$(ls -t target/release/deps/prospect_nonce_sqlite-* | grep -v '\.d$' | head -1)
prospect/nonce-source/run_assay.sh $S full /tmp/sqlite.txt
```
