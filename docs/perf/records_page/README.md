# records_page: profiles of the records read

`cargo xtask bench records_page` writes these numbers. See `docs/xtask.md`
and the bench in `crates/san-mateo/benches/records_page.rs`. The workload
sends `GET /records?model=Contact&limit=100` through `api::router`, as an
app does after a sync webhook. The `MemoryStore` holds 100 contacts of
about 400 bytes each. One call reads all 100: the API key check, the
connection read, the store query, one decrypt for each record, the record
metadata and the JSON reply (about 70 KB). The counts are for one call,
from valgrind callgrind (instructions) and DHAT (heap). They do not use the
clock. They change by less than 1 % between runs.

## Baseline: the route copies the page into a new JSON value (main @ fa470ec)

| Counter | Value for each call |
|---|---|
| Instructions | 11,953,152 |
| Heap blocks | 12,182 |
| Heap bytes | 1,338,784 |

The cost of one call (callgrind, inclusive):

| Function | Instructions for each call | Part of the call |
|---|---|---|
| `SanMateo::record_json` (100 records) | 5,108,566 | 42.7 % |
| of it: `KeyRing::open_json::<Value>` (decrypt and parse) | 3,854,251 | 32.2 % |
| `axum::Json::into_response` (write the reply) | 3,136,002 | 26.2 % |
| `serde_json::to_value` of `page.records` in `api::list_records` | 2,270,251 | 19.0 % |
| drop of the `RecordPage` | 844,695 | 7.1 % |

`api::list_records` makes the reply with
`json!({"records": page.records, ...})`. The `json!` macro calls
`serde_json::to_value(&page.records)`. That serializes each record into a
new `Value`: a deep copy of all 100 records. The route then drops the
original page. The copy and the drop are 26.1 % of the instructions.
DHAT gives 5,453 heap blocks for each call in `api::list_records` outside
of the decrypt and the metadata. That is 44.8 % of the blocks.

## After: move the page into the reply

`api::list_reply` and `api::page_reply` move the items into the reply
object. They write the same bytes as `json!` (tests
`list_reply_writes_the_bytes_of_json` and
`page_reply_writes_the_bytes_of_json`). The other list routes that gave a
`Vec<Value>` to `json!` use them too: `/connections`, `/integrations`,
`/providers`, the API keys, the grants, the grant calls and the OCSF audit
page. This workload measures only `/records`.

| Counter | Baseline | After | Change |
|---|---|---|---|
| Instructions | 11,953,152 | 8,379,105 | -29.9 % |
| Heap blocks | 12,182 | 7,081 | -41.9 % |
| Heap bytes | 1,338,784 | 949,392 | -29.1 % |

The route now drops each record one time, after the write of the reply.

## What is left (after the change)

| Function | Instructions for each call | Part of the call |
|---|---|---|
| `SanMateo::record_json` (100 records) | 5,109,043 | 61.0 % |
| of it: `KeyRing::open_json::<Value>` (decrypt and parse) | 3,863,371 | 46.1 % |
| `axum::Json::into_response` (write the reply) | 2,663,288 | 31.8 % |
| drop of the records | 848,453 | 10.1 % |

The route parses each decrypted record into a `Value`, then writes it
again as JSON. A `RawValue` reply could copy the decrypted bytes and add
`_nango_metadata` without the parse, the drop and most of the write. That
changes the public type `RecordPage::records`, so it needs a decision.

## Baseline: the route parses each record and writes it again (main @ 1fbc9d8)

`cargo xtask bench records_page --calls 20`:

| Counter | Value for each call |
|---|---|
| Instructions | 8,018,968 |
| Heap blocks | 6,481 |
| Heap bytes | 914,935 |

The cost of one call (callgrind, inclusive):

| Function | Instructions for each call | Part of the call |
|---|---|---|
| `SanMateo::record_json` (100 records) | 4,856,131 | 60.6 % |
| of it: the parse of the decrypted JSON into a `Value` | 2,611,098 | 32.6 % |
| of it: `KeyRing::open` (base64 and AES-GCM) | 1,220,879 | 15.2 % |
| `axum::Json::into_response` (write the reply) | 2,564,638 | 32.0 % |
| of it: drop of the records | 848,305 | 10.6 % |

`save_records` keeps the JSON bytes of each record value
(`serde_json::to_vec`). The route parses these bytes into a `Value`,
adds `_nango_metadata` and writes the `Value` again. The write gives the
same bytes as the parse input, plus the metadata. The parse, the write
of the record and the drop are about 60 % of the call. DHAT gives about
45 heap blocks for each record in the parse.

## After: write the stored JSON of each record into the reply

`GET /records` uses `SanMateo::list_records_text` (crate only). For each
record, it opens the stored text and finds the place of
`_nango_metadata` among the top-level keys. It does not parse the values:
it skips each one as a `RawValue`. Then it writes the text with the
metadata in that place into one buffer for the page. The reply has the
bytes of the `Value` path when the stored text is the compact text of
`serde_json::to_vec` of an object, as `save_records` writes it. The scan
checks this at the top level: a compact object, keys with no escape, keys
in order. Other text, and a pruned record, take the `Value` path. The
tests `the_spliced_text_is_the_text_of_the_value_path` (proptest),
`the_metadata_goes_in_the_order_of_the_keys`,
`a_text_that_is_not_a_compact_object_takes_the_value_path` and
`the_records_reply_is_the_json_of_the_record_page` (the reply against
`SanMateo::list_records`) lock the bytes. `SanMateo::list_records` does
not change.

One difference: the `Value` path parsed each number again. Without the
`float_roundtrip` feature of `serde_json`, that parse can give a
different `f64`. Now the reply has the digits that were saved
(`a_number_comes_back_with_the_digits_it_was_saved_with`).

`cargo xtask bench records_page --calls 20`, same machine and session:

| Counter | Before | After | Change |
|---|---|---|---|
| Instructions | 8,018,968 | 3,612,750 | -54.9 % |
| Heap blocks | 6,481 | 1,365 | -78.9 % |
| Heap bytes | 914,935 | 510,583 | -44.2 % |

What is left (callgrind, inclusive):

| Function | Instructions for each call | Part of the call |
|---|---|---|
| `metadata_place` (the key scan) | 1,235,658 | 34.2 % |
| `KeyRing::open` (base64 and AES-GCM) | 1,231,823 | 34.1 % |
| `Metadata::of` (times and cursor) | 398,614 | 11.0 % |

## Baseline: the metadata of each record makes six heap blocks (main @ 611e1a4)

`cargo xtask bench records_page --calls 20`:

| Counter | Value for each call |
|---|---|
| Instructions | 3,636,919 |
| Heap blocks | 1,365 |
| Heap bytes | 510,688 |

The cost of the `_nango_metadata` of each record (callgrind, inclusive):

| Function | Instructions for each call | Part of the call |
|---|---|---|
| `Metadata::of` (100 records) | 405,463 | 11.1 % |
| of it: `format!` in `Cursor::encode` | 154,600 | 4.3 % |
| of it: `DateTime::to_rfc3339_opts` (2 for each record) | 147,400 | 4.1 % |
| of it: base64 of the cursor | 80,035 | 2.2 % |
| drop of the `Metadata` | 30,932 | 0.9 % |

DHAT gives 13.65 heap blocks for each record. Six of them are for the
metadata: three for the `format!` text of the cursor (it grows two
times), one for its base64 text and one for each of the two times. That
is 600 of the 1,365 blocks of a call (44 %). The route writes these
strings into the reply and then drops them.

## After: write the metadata into the reply

`write_metadata` writes the JSON text of `_nango_metadata` into the
buffer of the page. `Cursor::write_to` writes the text of the cursor
before base64 into a stack buffer, then writes its base64 into the
buffer of the page. `write_rfc3339` writes each time digit by digit, with
the steps of `chrono` for `SecondsFormat::AutoSi` and `Z`. It uses
`fmt` only for a year out of 0 to 9999. The bytes do not change. The
proptests `the_written_metadata_is_the_json_of_the_metadata`,
`the_written_time_is_the_text_of_rfc3339` (all the range of
`DateTime<Utc>`, leap seconds) and `the_written_cursor_is_the_encoded_cursor`
compare them with `serde_json::to_string(&Metadata::of(row))`,
`rfc3339` and `Cursor::encode`. The `Value` path and the cursor of the
next page do not change.

`cargo xtask bench records_page --calls 20`, same machine and session:

| Counter | Before | After | Change |
|---|---|---|---|
| Instructions | 3,636,919 | 3,197,784 | -12.1 % |
| Heap blocks | 1,365 | 764 | -44.0 % |
| Heap bytes | 510,688 | 484,680 | -5.1 % |

The metadata now costs about 270,000 instructions for each call
(`write_rfc3339` 168,200, `Cursor::write_to` 98,500), not about 560,000.

What is left (callgrind, inclusive):

| Function | Instructions for each call | Part of the call |
|---|---|---|
| `metadata_place` (the key scan) | 1,235,482 | 38.6 % |
| `KeyRing::open` (base64 and AES-GCM) | 1,217,421 | 38.0 % |
| of it: base64 decode of the nonce and the sealed bytes | 525,566 | 16.4 % |

The heap blocks left for each record are the store row (3 blocks in
`MemoryStore`), the two base64 decodes, the decrypt and the AAD.

## Baseline: each open of a sealed value makes three heap blocks (main @ 506c345)

`KeyRing::open` decoded the nonce and the sealed bytes into two new
buffers. Then AES-GCM wrote the plaintext into a third buffer. The open
of each record is 1,223,054 instructions for each call (38.2 %). Of the
7.65 heap blocks of each record, 3 are in `open` (DHAT: 2 in
`base64::Engine::decode`, 1 in `AesGcm::decrypt`).

## After: decode the nonce on the stack and decrypt in place

`open` decodes the nonce into a 12-byte array with `decode_slice` and
decrypts with `decrypt_in_place` in the buffer of the sealed bytes. The
tag goes off the end of that buffer, and the buffer is the plaintext.
The proptests `open_matches_the_model_for_changed_text` and
`open_matches_the_model_for_any_nonce` compare the result with the first
`open`, for good and bad text. Every caller of `open` and `open_json`
gets the change.

`cargo xtask bench records_page --calls 20`, same machine and session:

| Counter | Before | After | Change |
|---|---|---|---|
| Instructions | 3,202,500 | 3,151,807 | -1.6 % |
| Heap blocks | 765 | 565 | -26.1 % |
| Heap bytes | 484,683 | 438,321 | -9.6 % |

`cargo xtask bench proxy_load` (one open for each call): heap blocks
131 to 129, heap bytes 14,740 to 14,562, instructions 89,342 to 89,179.
