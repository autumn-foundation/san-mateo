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

## Baseline: the purpose key of the data hash (main @ 8776d52)

`cargo xtask bench records_save --size 1000` (200 calls):

| Counter | For each call (1,000 records) |
|---|---|
| Instructions | 93,824,681 |
| Heap blocks | 93,042 |
| Heap bytes | 4,730,111 |

Inclusive costs for each call, from callgrind (part of the call):

| Function | Instructions | Part |
|---|---|---|
| `records::data_hash` | 56,207,428 | 59.9 % |
| `KeyRing::keyed_hash` | 34,331,687 | 36.6 % |
| `crypto::hmac` (in `keyed_hash`) | 24,661,695 | 26.3 % |
| `records::write_canonical` | 21,661,796 | 23.1 % |
| `KeyRing::seal_json` | 13,102,680 | 14.0 % |

`keyed_hash` makes the key for its purpose again for each record (one
HMAC: 2 SHA-256 compressions), then makes a new HMAC with that key (2
compressions for the key pads) before it hashes the data.

## After: one hasher for each batch

`KeyRing::keyed_hasher` makes the HMAC with the key for a purpose one time.
`save_records` makes it before the loop (`records::data_hasher`) and each
record clones it (`records::hash_data`). The hash values do not change: the
golden tests in `crypto.rs` and `records.rs` stay the same.

| Counter (for each call, 1,000 records) | Before | After | Change |
|---|---|---|---|
| Instructions | 93,824,681 | 79,073,758 | -15.7 % |
| Heap blocks | 93,042 | 92,044 | -1.1 % |
| Heap bytes | 4,730,111 | 4,714,225 | -0.3 % |
| Data hash key and HMAC, inclusive (`keyed_hash`, then `KeyedHasher::hash`) | 34,331,687 | 19,470,189 | -43.3 % |

The heap blocks go down by one for each record: the `purpose:records` text
is made one time. Callgrind runs the soft SHA-256 backend, so on a CPU with
SHA-NI the instruction change is smaller.

## Baseline: the canonical JSON of the data hash (main @ 9402745)

`cargo xtask bench records_save --size 1000 --calls 20`:

| Counter | For each call (1,000 records) |
|---|---|
| Instructions | 73,293,424 |
| Heap blocks | 75,044 |
| Heap bytes | 4,393,832 |

Inclusive costs for each call, from callgrind (part of the call):

| Function | Instructions | Part |
|---|---|---|
| `records::hash_data` | 37,101,504 | 50.6 % |
| `KeyedHasher::hash` | 20,458,135 | 27.9 % |
| `records::write_canonical` | 16,420,994 | 22.4 % |
| `KeyRing::seal_json` | 13,625,462 | 18.6 % |

DHAT: `write_canonical` makes 31,000 of the 75,044 heap blocks of a call
(41 %), 31 for each record of 8 text fields. For each key it clones the
key into a `Value::String` and writes that value to a new `String` (2
blocks). For each text value it writes the value to a new `String` (1
block). It collects the keys in a `Vec` (1 block), and the output `String`
grows from empty (6 blocks).

## After: canonical JSON with no heap blocks

`write_canonical` writes to any `fmt::Write`. It writes each key and text
value with its own escape table (the escapes of `serde_json`), and each
number with `Display` (the same bytes as `serde_json`). A `BTreeMap` gives
its keys in order, so it collects and sorts the keys only when they are
not in order. `hash_data` writes the text directly into the HMAC
(`KeyedHasher::hash_text`), so no `String` holds it. `canonical_json`
(the webhook body) still writes to a `String`. The proptest
`canonical_json_matches_the_serde_model` and the test
`canonical_json_escapes_like_serde_json` compare the bytes with the first
version. The golden data hash does not change.

`cargo xtask bench records_save --size 1000 --calls 20`:

| Counter (for each call, 1,000 records) | Before | After | Change |
|---|---|---|---|
| Instructions | 73,293,424 | 62,037,490 | -15.4 % |
| Heap blocks | 75,044 | 44,043 | -41.3 % |
| Heap bytes | 4,393,832 | 3,501,192 | -20.3 % |

Steps that were measured on the way (same bench, same machine):

| Step | Instructions | Heap blocks |
|---|---|---|
| A `match` for each byte, output to a `String` | 64,672,363 | 50,043 |
| A `match` for each byte, into the HMAC through `&mut dyn fmt::Write` | 65,664,715 | 44,043 |
| Same, with a 64-byte stack buffer before the HMAC | 66,124,501 | 44,043 |
| Escape table, output to a `String` | 63,984,569 | 50,044 |
| Escape table, into the HMAC (generic), with the stack buffer | 64,662,049 | 44,044 |
| Escape table, into the HMAC (generic), no buffer (shipped) | 62,037,490 | 44,043 |

The stack buffer and the `dyn` calls cost more than the HMAC update of
each small write.

## Baseline: the AAD and the text of each sealed record (main @ 27205db)

`cargo xtask bench records_save --size 1000 --calls 20`:

| Counter (for each call, 1,000 records) | Value |
|---|---|
| Instructions | 62,054,851 |
| Heap blocks | 44,043 |
| Heap bytes | 3,501,410 |

Heap blocks for each call, by site (DHAT). The bench makes the input
records (about 20,000 blocks). Of the other 24,000 blocks:

| Site | Blocks | Cause |
|---|---|---|
| `crypto::aad` | 8,000 | Starts from an empty `Vec` and grows 4 times, 2 times for each record (`record_aad` and `record_id`) |
| `KeyRing::seal` (`format!`) | 4,000 | The output `String` grows from empty |
| `KeyRing::seal` (base64) | 2,000 | A new `String` for the nonce and one for the ciphertext |
| `Uuid::to_string` | 3,000 | 2 in `record_aad`, 1 in `record_id` |

Inclusive instructions for each call (callgrind): `crypto::aad` 3,237,880
(5.2 %), of which the `Vec` growth is 2,866,281 (4.6 %).
`alloc::fmt::format` 3,862,713 (6.2 %). `KeyRing::seal` 9,505,150
(15.3 %), of which base64 2,988,692 (4.8 %). The allocator (`malloc`,
`free`, `realloc`) is about 30 % of the call.

## After: buffers of the full length for the AAD and the sealed text

`crypto::aad` makes its `Vec` with the sum of the part lengths.
`KeyRing::seal` writes the prefix, the key id and the two base64 parts
into one `String` of the full length (`base64::encoded_len`,
`Engine::encode_string`). `record_aad`, `record_id` and `checkpoint_aad`
write each UUID into a stack buffer (`Uuid::encode_buffer`). The bytes do
not change. The tests `aad_bytes_are_golden`,
`aad_matches_the_growing_model`, `sealed_text_has_the_documented_layout`,
`record_aad_matches_the_text_of_the_ids`,
`record_id_matches_the_text_of_the_connection`,
`checkpoint_aad_matches_the_text_of_the_connection` and the golden record
id lock them.

`cargo xtask bench records_save --size 1000 --calls 20`:

| Counter (for each call, 1,000 records) | Before | After | Change |
|---|---|---|---|
| Instructions | 62,054,851 | 56,393,061 | -9.1 % |
| Heap blocks | 44,043 | 30,044 | -31.8 % |
| Heap bytes | 3,501,410 | 2,649,042 | -24.3 % |

The sites in the baseline table made 17,000 heap blocks for each call.
Now they make 3,000 (DHAT): one `Vec` for each AAD (2 for each record) and
one `String` for each sealed text. Each seal still
makes one `getrandom` system call for its nonce (`OsRng`): `strace -c`
counts 21,007 calls in a run of 21 batches. A user-space CSPRNG would
remove them, but it changes the nonce source of the key ring: that is a
decision for a person, not a change of this kind.
