# sync_run: profiles of one sync run

`cargo xtask bench sync_run --calls 10 --size 1000` writes these numbers.
See `docs/xtask.md` and the bench in `crates/san-mateo/benches/sync_run.rs`.
One call is one `SanMateo::run_sync`, as the scheduler does for each
connection. The sync function reads 1,000 contacts with
`SyncContext::paginate` (10 pages of 100, a cursor in the reply body) and
saves them with `SyncContext::batch_save`. The provider is a fake
`HttpTransport` and the store is a `MemoryStore`. The contacts do not change
between the runs. The counts are for one run, from valgrind callgrind
(instructions) and DHAT (heap). They do not use the clock. They change by
less than 1 % between runs. Valgrind hides the SHA instructions of the CPU,
so SHA-256 costs more here than on most servers.

## Baseline: two copies of each page (main @ a3d696f)

| Counter | Value for each run |
|---|---|
| Instructions | 122,922,678 |
| Heap blocks | 102,989 |
| Heap bytes | 8,033,888 |

The cost of one run (callgrind, inclusive):

| Function | Instructions for each run | Part of the run |
|---|---|---|
| `records::hash_data` (1,000 records) | 37,388,008 | 30.4 % |
| `serde_json::from_slice` of the 10 page bodies | 21,442,117 | 17.4 % |
| `KeyRing::seal_json` (1,000 records) | 16,086,391 | 13.1 % |
| `Paginator::advance` (10 pages) | 12,833,354 | 10.4 % |
| drop of the 10 page bodies | 10,059,949 | 8.2 % |
| `Paginator::records` (10 pages) | 7,873,693 | 6.4 % |

`Paginator::records` gives a deep copy of the records of a page.
`SanMateo::paginate` calls it one time to get the records.
`Paginator::advance` calls it again, only to count the records, and drops
the copy. Then `paginate` drops the page, with the first set of records in
it. The two copies and the drop of the page are 25.0 % of the instructions.

## After: count the records in place and move them out

`Paginator::advance` counts the records through a reference. Then
`Paginator::take_records` moves the array out of the parsed page.
`Paginator::records` and `records_from` still give a copy, as before.

| Counter | Baseline | After | Change |
|---|---|---|---|
| Instructions | 122,922,678 | 91,953,008 | -25.2 % |
| Heap blocks | 102,989 | 42,970 | -58.3 % |
| Heap bytes | 8,033,888 | 4,859,385 | -39.5 % |

## What is left (after the change)

| Function | Instructions for each run | Part of the run |
|---|---|---|
| `records::hash_data` (1,000 records, most of it SHA-256) | 37,356,571 | 40.6 % |
| `serde_json::from_slice` of the 10 page bodies | 20,780,727 | 22.6 % |
| `KeyRing::seal_json` (1,000 records) | 15,958,997 | 17.4 % |
| drop of the records after the save | 4,916,270 | 5.3 % |

`save_records` seals each record before the store compares the data hash.
For a record with no change, the store does not use the sealed text (only
the restore of a pruned record does). To seal only the changed records, the
store must give the stored hashes first. That is a change to the `Store` trait.
