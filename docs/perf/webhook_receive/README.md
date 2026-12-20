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
