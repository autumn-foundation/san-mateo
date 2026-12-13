# records_save: profiles of the record batch save

`cargo xtask bench records_save --size N` writes these numbers. See
`docs/xtask.md` and the bench in `crates/san-mateo/benches/records_save.rs`.
The workload is the `batch_save` of a sync function: `SanMateo::save_records`
with a batch of `N` contacts (about 300 bytes of JSON each, all ids
different) on a `MemoryStore`. A save before the measured calls adds the
records, so each measured call updates all of them. The counts are for one
call (one batch), from valgrind callgrind (instructions) and DHAT (heap).
They do not use the clock. They change by less than 1 % between runs.

Valgrind hides SHA-NI, so `sha2` runs its soft backend: the SHA-256 cost of
the data hash and the record id is about 10 times more than on a CPU with
SHA-NI.

## Baseline (main @ 28cb99e)

| Batch size | Calls | Instructions for each call | For each record | Heap blocks for each call | Heap bytes for each call |
|---|---|---|---|---|---|
| 100 | 20 | 9,509,202 | 95,092 | 9,327 | 466,288 |
| 1,000 | 5 | 110,144,452 | 110,144 | 93,033 | 4,614,207 |
| 5,000 | 5 | 889,224,096 | 177,845 | 465,039 | 23,791,375 |

The cost for each record goes up with the batch size. The cause is
`service::records::dedupe`, which merges records with the same id. For each
record it does a linear search of the records before it, so a batch of `n`
records with no duplicate ids does `n (n - 1) / 2` id compares.

| Batch size | `dedupe` (inclusive) for each call | Part of the call |
|---|---|---|
| 100 | 219,696 | 2.3 % |
| 1,000 | 17,168,635 | 15.6 % |
| 5,000 | 418,910,446 | 47.1 % |

The other top costs at 1,000 records (inclusive, part of the program):
`records::data_hash` 50.6 % (of which `write_canonical` 19.5 % and the
soft SHA-256), `KeyRing::seal_json` 11.9 %, `records::record_id` 4.4 %,
`MemoryStore::upsert_records` 3.5 %.

## After: a hash index in `dedupe`

`dedupe` gets the id of each record, then finds the first use of each id in
a `HashMap<&str, usize>`. The cost is linear in the batch size. A batch with
no duplicate ids comes back as it is. A batch with duplicates keeps the
order of first use and the last record for each id, as before. The proptest
`dedupe_matches_the_linear_model` compares it with the old linear search.

| Batch size | Instructions before | Instructions after | Change | After, for each record | Heap blocks | Heap bytes |
|---|---|---|---|---|---|---|
| 100 | 9,509,202 | 9,381,480 | -1.3 % | 93,815 | 9,327 -> 9,333 | 466,288 -> 478,274 (+2.6 %) |
| 1,000 | 110,144,452 | 93,877,498 | -14.8 % | 93,877 | 93,033 -> 93,043 | 4,614,207 -> 4,731,887 (+2.6 %) |
| 5,000 | 889,224,096 | 475,249,700 | -46.6 % | 95,050 | 465,039 -> 465,054 | 23,791,375 -> 24,678,287 (+3.7 %) |

The cost for each record is now about the same at each size. The index
adds one heap block (and its growth) for each batch: about 24 bytes for
each record.
