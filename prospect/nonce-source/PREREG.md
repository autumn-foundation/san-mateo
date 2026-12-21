# ⛏️ Prospect pre-registration: the nonce source of `KeyRing::seal`

APPARATUS BRANCH. NOT FOR PRODUCTION. THIS BRANCH NEVER MERGES.

Committed before the first measurement. The numbers below do not move
after data exists.

## Question (falsifiable)

Does a nonce source with no system call cut the wall time of
`SanMateo::save_records` (1000 records of about 300 B, `MemoryStore`) by
5 % or more, compared with the current `OsRng` (one `getrandom` system
call for each seal)?

## Decision that uses the answer

- Open item: PR #103, section "Not changed (needs a decision)": a
  user-space CSPRNG would remove one `getrandom` system call for each seal,
  but it changes the nonce source of the key ring (fork safety, wasm32).
- Decider: Mark.
- On PURSUE: Bolt files a PR that moves `KeyRing::seal` to the
  thread-local CSPRNG (`rand::rngs::ThreadRng`, ChaCha12, reseeded from
  the OS), with a Warden review of fork safety and of wasm32.
- On KILL: the item closes. `KeyRing::seal` keeps `OsRng`. Bolt does not
  flag it again without a new fact (see the shelf trigger in the report).

## Arms (same binary, the arm comes from an env var read once)

- A, control: `rand::rngs::OsRng` (the code on `main`).
- B, the real candidate: `rand::thread_rng()` (rand 0.8.8 `ThreadRng`).
- C, the ceiling: a process counter with no system call and no CSPRNG.
  Not secure. It shows the most that any nonce source can save.

## Metrics and lines

- Primary metric: median wall time of one `save_records` call (1000
  records, about 300 B each, every call an update), median over the
  process runs of each arm.
- KILL if the median cut of arm C (the ceiling) is less than 5 %.
- KILL if the median cut of arm B is less than 5 %.
- PURSUE only if the median cut of arm B is 5 % or more.
- Noise guard: arm A runs twice (A1, A2). If the medians of A1 and A2
  differ by more than 2 %, the assay is UNDETERMINED. One rerun is
  allowed; a second failure is UNDETERMINED.
- Worst case (reported, does not change the verdict): the same workload
  with records of one field (`{"id": ...}`, about 20 B), where the seal
  part of each record is largest. If the primary verdict is KILL and arm
  B cuts the worst case by 10 % or more, the report gives a shelf trigger.
- Micro (reported only): ns for one `KeyRing::seal` of 300 B, per arm.
- Check of the mechanism: `strace -f -c -e trace=getrandom` on one run of
  each arm. Arm A must show about 1 call per seal; B and C about 0.

## Conditions

- This container: 4 vCPU Firecracker VM, Linux 6.18, glibc 2.39 (no vDSO
  `getrandom` in glibc before 2.41), rustc 1.99.0, the `bench` profile
  (release), rand 0.8.8 over getrandom 0.2.17.
- 15 process runs for each arm (A1, B, C, A2), interleaved
  A1 B C A2 A1 B C A2 ... Each process: 1 untimed save that adds the
  records, then 20 timed calls. The timer is round the `save_records`
  call only; the input batch is made before the timer starts.
- All runs logged in `prospect/nonce-source/runs/`.

## Time box and riskiest assumption

- Time box: this run (one session, 3 hours).
- Riskiest assumption first: that the system call is a large enough part
  of a seal to matter. Arm C tests it. If C kills, B is still run and
  reported, but the verdict is KILL.

## Containment and budget

- This branch only (`claude/project-thread-hcyshb`), never merged, no PR.
- The arm switch is an apparatus-only change in `crypto.rs`, behind the
  env var `PROSPECT_NONCE`. Local runs only. No provider, no OAuth app, no
  spend.

## Prior art checked

- Assay ledger (project memory): no earlier assay of the nonce source.
- PR #103: `strace -c` counted 21,007 `getrandom` calls in 21 batches of
  1000 (one per seal). It gave no wall time for them: callgrind does not
  count kernel time.
- Bolt notes: under callgrind the records_save call is about 56M Ir; this
  does not include system calls.
- Open PR #147 (Ballast, RustCrypto 0.11) keeps `OsRng` from rand 0.8 in
  `seal`. It does not change this question.
