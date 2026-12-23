# webhook_receive: profiles of an inbound provider webhook

`cargo xtask bench webhook_receive` writes these numbers. See
`docs/xtask.md` and the bench in `crates/san-mateo/benches/webhook_receive.rs`.
The workload is a GitHub `push` webhook: `POST /webhook/dev/github` on the
REST router, with the built-in `github` provider, a body of 5,173 bytes
(3 commits) and a valid `x-hub-signature-256`. Each call does the HMAC check
with the webhook secret of the integration, finds the connection with the
`/installation/id` routing rule (20 connections on a `MemoryStore`), and
sends one signed `forward` event to the product backend. The transport is a
fake with no I/O. The counts are for one call, from valgrind callgrind
(instructions) and DHAT (heap). They do not use the clock. They change by
less than 1 % between runs.

Valgrind hides SHA-NI, so `sha2` runs its soft backend: the two HMAC-SHA256
passes over the body (the check of the provider signature and the signature
of the forward event) cost about 10 times more than on a CPU with SHA-NI.

## Baseline (main @ 8d62452)

`cargo xtask bench webhook_receive` (200 calls):

| Instructions for each call | Heap blocks for each call | Heap bytes for each call |
|---|---|---|
| 1,487,256 | 1,418 | 142,419 |

The top costs (inclusive, for each call, part of the call):

| Cost | Instructions | Part |
|---|---|---|
| `webhook::hmac_sha256`, 2 passes (soft SHA-256) | 583,308 | 39.2 % |
| Drop of `serde_json::Value` trees | 340,932 | 22.9 % |
| `axum::Json::<Value>::from_bytes` (the body parse) | 317,460 | 21.3 % |
| `WebhookEvent::body` (the forward event JSON) | 259,267 | 17.4 % |
| of which `WebhookEvent::to_json` (a deep copy of the payload) | 114,498 | 7.7 % |
| `String::clone` (the keys and texts of `payload.clone()` for the event) | 107,057 | 7.2 % |

The parse and the HMAC passes are necessary work. The forward event makes
two full copies of the parsed payload: `payload.clone()` in
`receive_webhook`, then `to_json`, which serializes the payload into a new
`Value` before `canonical_json` writes it. DHAT gives about 300 heap blocks
for each copy, and the drop of each copy costs instructions again.

## After: no copy of the payload for the forward event

Two changes, measured one after the other with the same command:

1. `WebhookEvent::body` writes a `forward` event directly:
   `ForwardEvent::body` writes the sorted keys and the payload from its
   place with the canonical writer of `records`. `to_json` makes no copy.
   The proptest `forward_body_is_the_canonical_text_of_to_json` compares
   the bytes with `canonical_json(&to_json())` for payloads with all the
   escape classes.
2. `receive_webhook` gives the payload to its last use (the forward event
   of the last connection, or its last webhook handler). Each use before
   it gets a copy, as before. The test
   `each_forward_event_and_handler_gets_the_whole_payload` (2 connections,
   2 handlers each) checks that each use gets all of the payload.

| Step | Instructions for each call | Heap blocks for each call | Heap bytes for each call |
|---|---|---|---|
| Baseline | 1,487,256 | 1,418 | 142,419 |
| 1. Forward body with no `to_json` copy | 1,317,978 (-11.4 %) | 1,106 (-22.0 %) | 117,422 (-17.6 %) |
| 2. Payload moved into its last use | 1,164,370 (-21.7 %) | 803 (-43.4 %) | 93,764 (-34.2 %) |

The top costs after the change (inclusive, for each call):

| Cost | Instructions | Part |
|---|---|---|
| `webhook::hmac_sha256`, 2 passes (soft SHA-256) | 583,308 | 50.1 % |
| `axum::Json::<Value>::from_bytes` (the body parse) | 317,071 | 27.2 % |
| Drop of `serde_json::Value` trees | 97,274 | 8.4 % |
| `WebhookEvent::body` | 92,992 | 8.0 % |

The rest is necessary work. One item is possibly worth a decision: the
body parse goes through `serde_path_to_error` (`axum::Json::from_bytes`),
which copies each object key for the error path. DHAT gives 132 of the
803 heap blocks to these copies. `CLAUDE.md` makes `axum::Json::from_bytes`
the parser of request bodies (CodeQL `rust/unsafe-deserialization`), so
this change keeps it.
