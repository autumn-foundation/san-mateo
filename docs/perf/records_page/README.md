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
