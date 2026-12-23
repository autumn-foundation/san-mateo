# ADR 0036: Keep two copies of the SQLite store SQL (deferred)

- Status: Deferred (reviewed 2026-12-21, see the review at the end)
- Date: 2026-12-14
- Review: 2027-03-21, or earlier at a trigger of the review

## Question

`SqliteStore` (`san-mateo-sqlite`) and `DoStore` (`san-mateo-workers`)
run the same SQL. ADR 0029 shares the migrations, so the schema cannot
drift. The statements are two copies. Do we move them into one module
that both stores use?

## Evidence (repository record, `main` at 8776d52)

- The two copies are equal now: 82 SQL string literals in each, the
  same multiset. `rows.rs` is the same in both crates, less one `use`
  line. `store.rs` has 2,353 lines in `san-mateo-sqlite` and 2,025 lines
  in `san-mateo-workers`.
- Since `DoStore` came (dfb2a9b, 2026-12-09), two commits changed the
  SQLite store. 04b89d1 changed both copies. 101345c added a migration
  only, which `DoStore` gets from the shared schema. Drift: 0.
- The conformance suite runs on both stores. It finds a change of
  behaviour, but not a change that keeps the behaviour, such as an
  `ORDER BY` that lets SQLite read an index (the Ledger runs make this
  type of change).
- Co-change in 114 commits: `san-mateo-postgres` and `san-mateo-sqlite`
  change together in 78 % and 70 % of their commits. That coupling comes
  from the `Store` rule (a new method in each store) and stays with any
  SQL module.

## Do nothing

The copies stay. A change to the SQL is two edits, one in each crate.
The cost is one extra file in each such commit (1 commit in 5 days). The
risk is a change in one copy only that the conformance suite cannot see.
The test `sql_parity` (below) removes that risk.

## Decision

Deferred. A shared module is a two-way door: about 1 engineer-week to
make, and less to undo, with no change to a public interface. No dated
fact forces it, and the cost is 1 data point, under the 3 that an
architecture change needs.

- Default path: two copies, held equal by the test
  `crates/san-mateo-workers/tests/sql_parity.rs`. It compares each string
  literal of the code of `store.rs` and `rows.rs` in the two crates. A
  literal that is not SQL goes in `SQLITE_ONLY` or `DO_ONLY`.
- Seam to keep open: the `sql` module of `san-mateo-workers` copies the
  `rusqlite` API. So a statement can move into a shared module of
  `san-mateo-sqlite` (the build with `default-features = false`) one
  table at a time, and the code that calls it does not change.

## Triggers to look at it again

- 3 commits in 30 days that change the SQL of both stores, or
- a third store on the SQLite dialect, or
- a bug that comes from a difference between the two copies.

## Review of 2026-12-21 (`main` at 16003d5)

The first trigger fired. This review keeps the deferral, replaces the
seam and the triggers above, and adds a test.

### Evidence (repository record)

- From 2026-12-16 to 2026-12-20, five commits changed the code of both
  stores: ab16f63, 0a8221f, 4918ecf, 10fdcfd and 1fedba1. The trigger
  is 3 in 30 days. Four open pull requests change both copies too:
  #137, #138, #139 and #142.
- In each of the five commits, the patch to `DoStore` is the patch to
  `SqliteStore`: 283 changed lines on each side, 0 different lines when
  `rusqlite::` is `sql::`.
- Only 27 of the 207 lines that the five commits added to the `DoStore`
  copy are in a string literal (13 %). The other 180 lines (87 %) are
  the Rust code around the SQL: parameters, row reads, transactions.
- Function census: `DoStore` has 100 functions with a body. 93 have the
  same body as in `SqliteStore` (no comments, no white space,
  `rusqlite::` is `sql::`). 6 are different for a reason (the list in
  `body_parity.rs`). 1 is only in `DoStore` (`new`). 9 are only in
  `SqliteStore` (they open and hold `rusqlite` connections).
- Drift: 0. But a change that is in one copy only and that keeps the
  behaviour passes both `sql_parity` and the conformance suite. A
  mutation test removed the transaction of `delete_integration` in
  `DoStore` only: the two old checks passed, and the new test failed.

### Negative result: share the SQL statements only

The seam above (move each statement into a shared module, one table at
a time) does not remove the cost. It moves 13 % of the changed lines.
Each of the five commits would still change both crates. Do not
propose it again.

### Do nothing

The copies stay. At the rate of this week (5 commits) and an estimate
of 10 to 15 minutes for each second copy (a paste of the same patch),
the cost is about 1 hour each week, or 1.3 engineer-weeks in 12 months. The new test `body_parity` removes the risk of drift that the
two old checks cannot see.

### Decision

Still deferred. The share that removes the cost is one store body for
both crates: a trait over the parts of `rusqlite` that the store uses
(`Connection`, `Transaction`, `Row`, `params`, `Result`), with one
implementation on `rusqlite` and one on the `sql` shim. Estimate: 2 to 3
engineer-weeks. Reversal: about 1 engineer-week, with no change to a
public interface. So it is a two-way door, and the pull request that
does it decides it, not an ADR.

Do it now and the four open pull requests that change both copies must
all move their changes into the new body. Their merge is the cheaper
time. The measured cost (1.3 engineer-weeks in 12 months) is below the
estimate (2 to 3 engineer-weeks), so the cost case alone does not clear
the floor.

- Default path: two copies. `crates/san-mateo-workers/tests/body_parity.rs`
  holds each function body equal, and `sql_parity` holds the SQL equal.
  So the two copies stay one body in two places, and the share stays a
  move, not a merge.
- Seam to keep open: the `sql` module of `san-mateo-workers` keeps the
  shape of the `rusqlite` API, and each new function goes in both files
  with the same body. A function that must be different goes in
  `DIFFERENT_FNS` with its reason.
- Abort point of the share: step 1 is the trait with its two
  implementations and one function group (for example the records) on
  it. It ships alone. The other functions stay as copies until a later
  step moves them.

### Triggers to look at it again

- #137, #138, #139 and #142 are merged or closed, and 3 commits in the
  next 30 days change both copies. Then do the share (step 1 first).
- An entry in `DIFFERENT_FNS` for a reason that is not a limit of the
  Durable Object or of `rusqlite`.
- A bug that comes from a difference between the two copies.
- A third store on the SQLite dialect.
