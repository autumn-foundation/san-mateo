# ADR 0036: Keep two copies of the SQLite store SQL (deferred)

- Status: Deferred
- Date: 2026-12-14
- Review: 2027-06-14, or earlier at a trigger below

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
