# ADR 0009: ML-KEM key exchange for outbound TLS

- Status: Accepted
- Date: 2026-12-04

## Context

NSA CNSA 2.0 tells operators to move to post-quantum cryptography. A
quantum computer can break X25519 and ECDH. A person who records TLS
traffic today can decrypt it in the future ("harvest now, decrypt later").
The outbound TLS of San Mateo carries OAuth tokens, client secrets, API
keys and records. These values can stay valid for a long time.

The parts of San Mateo that use cryptography:

| Part | Algorithm | Quantum risk |
|---|---|---|
| Seal at rest (ADR 0003) | AES-256-GCM | Low. Grover's algorithm gives AES-256 approximately 128-bit strength. CNSA 2.0 accepts AES-256. |
| Lookup hashes, webhook signatures | HMAC-SHA256 | Low. A symmetric key with 256 bits. |
| Outbound TLS key exchange | X25519 or ECDH through rustls and `ring` | High. Shor's algorithm breaks it. |

So the change goes into the TLS key exchange. The data at rest stays as it
is. ML-KEM is a key encapsulation between two parties. It gives no safety
to a symmetric key that one party keeps.

The `ring` provider of rustls has no ML-KEM. The `aws-lc-rs` provider has
`X25519MLKEM768`, `SECP256R1MLKEM768` and `MLKEM1024` (FIPS 203).

Many upstream APIs do not support ML-KEM at this time. San Mateo cannot
select the TLS stack of an upstream.

## Decision

- `ReqwestTransport` builds its own rustls `ClientConfig` with the
  `aws-lc-rs` provider. It gives the config to reqwest with
  `use_preconfigured_tls`. The roots are the Mozilla roots of
  `webpki-roots`, the same roots as before.
- `KeyExchange` sets the groups that the client offers:

  | Value | Groups, in order | TLS | Cipher suites |
  |---|---|---|---|
  | `prefer-post-quantum` (default) | `X25519MLKEM768`, `SECP256R1MLKEM768`, `X25519`, `secp256r1`, `secp384r1` | 1.3, 1.2 | provider defaults |
  | `post-quantum-only` | `X25519MLKEM768`, `SECP256R1MLKEM768`, `MLKEM1024` | 1.3 | provider defaults |
  | `cnsa2` | `MLKEM1024` | 1.3 | `TLS13_AES_256_GCM_SHA384` |

- The default offers hybrid ML-KEM first. A server with ML-KEM gets a
  post-quantum key exchange. A server without ML-KEM gets a classical key
  exchange. TLS 1.3 signs the full handshake, so an attacker cannot force
  the classical group when both sides support ML-KEM.
- The strict values fail the handshake when the server has no ML-KEM
  group. San Mateo then sends no request, so a token never goes on a
  classical key exchange.
- Settings: `SanMateoBuilder::tls_key_exchange`,
  `ReqwestTransport::with_key_exchange`, the server variable
  `SAN_MATEO_TLS_KEY_EXCHANGE`, and the plugin key `tls_key_exchange`.
  `SanMateo::tls_key_exchange` returns the value. It returns `None` for a
  custom transport. The server logs the value at start.

## Reasons

- Hybrid groups keep the safety of X25519 if a defect is found in ML-KEM,
  and add the safety of ML-KEM against a quantum computer.
- The default must not break integrations. Upstreams without ML-KEM still
  work.
- An operator who must obey CNSA 2.0 can select a strict value and see
  which upstreams fail.

## Results

- Good: the traffic to each upstream with ML-KEM has a post-quantum key
  exchange, with no change to the configuration.
- Good: tests make real TLS handshakes on the loopback interface. They
  check the negotiated group and cipher suite for each value.
- Bad: the core crate builds `aws-lc-sys`, which needs a C compiler.
  Linux builds do not need CMake.
- Bad: reqwest keeps its `rustls-tls` feature, so `ring` stays in the
  build. Other reqwest clients in an app need a default provider. The San
  Mateo transport does not use `ring`.
- Bad: the ClientHello is approximately 1.2 KB larger with
  `X25519MLKEM768`. `cnsa2` can cost one more round trip (a
  HelloRetryRequest) when the server prefers a different group.

## Not in scope

- The server certificate and its signature (ML-DSA). The upstream selects
  them.
- Inbound TLS. `san-mateo` serves plain HTTP. Put a TLS proxy with ML-KEM
  in front of it.
- Postgres TLS. `PgStore::connect` has no TLS. Use `PgStore::new` with a
  pool that has a TLS setup with ML-KEM. The Postgres TLS of
  `autumn-harvest` is in that crate.
- The FIPS module of `aws-lc-rs`. It needs CMake and Go to build. A later
  feature can add it.
