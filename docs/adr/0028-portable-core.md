# ADR 0028: A portable core for WebAssembly hosts

- Status: Accepted
- Date: 2026-12-09

## Context

An owner wants to run San Mateo in a Cloudflare Worker, with the store in
the SQLite of a Durable Object. A Worker runs Rust as
`wasm32-unknown-unknown` in a JavaScript isolate. The isolate has one
thread, no socket API, no file system and no Tokio runtime. It has
`fetch`, timers, `crypto.getRandomValues` and `Date.now`.

The core crate `san-mateo` does not build for that target:

| Part | Use in the core | Why it fails on `wasm32-unknown-unknown` |
|---|---|---|
| `getrandom` (through `rand`, `uuid`, `aes-gcm`) | key ring nonces, tokens, ids | Needs its JavaScript backend. |
| Tokio `rt-multi-thread`, `net`, `signal`, `time` | `spawn`, `sleep`, `timeout`, `interval`, the background loop | `mio` has no WebAssembly port. The isolate has no Tokio timer driver. |
| `aws-lc-rs` | JWT checks (ADR 0021), RS256 signing (ADR 0012), TLS key exchange (ADR 0009) | A C library. It has no build for this target. |
| `reqwest` with rustls | `ReqwestTransport` | Needs sockets. A Worker makes outbound calls with `fetch`. |
| `chrono` `Utc::now` | `SystemClock` | `std::time::SystemTime` panics on this target. |
| axum `tokio`, `http1`, `http2` | nothing in the core | They pull in Tokio `net`. |

The core already has seams for the store (`Store`), for outbound HTTP
(`HttpTransport`), for time (`Clock`) and for randomness (`Entropy`). It
has no seam for tasks and timers, and it selects its signature code at
compile time.

## Decision

The core gets one new seam and a feature split. A WebAssembly host builds
the core with `default-features = false, features = ["rustcrypto"]`.
This ADR is the first step. The Workers crate (`DoStore`, a `fetch`
transport, a Worker runtime and the example) is a second change.

1. **The `Runtime` seam** (`runtime.rs`). It spawns a task and makes a
   sleep:

   ```rust
   pub trait Runtime: Send + Sync + 'static {
       fn spawn(&self, task: Task);
       fn sleep(&self, duration: Duration) -> Task;
   }
   ```

   Each background task, retry wait, lease poll, time limit and the
   background loop go through it. `timeout` races a future against
   `sleep`. A spawned task that must give a result sends it on a
   oneshot channel. The `TaskTracker` of the service still counts each
   task, so `flush` waits for each one on every runtime.
   `SanMateo::builder().runtime(..)` sets it. The default is
   `TokioRuntime` when the `tokio` feature is on. Without it, `build`
   fails with `Error::Invalid` when no runtime is set.

2. **Feature split.** The default feature set `native` keeps the build of
   today: `tokio` (the `TokioRuntime`), `reqwest` (`ReqwestTransport` and
   `KeyExchange`, ADR 0009) and `aws-lc` (signatures). The crate builds
   with none of them. Without `reqwest`, `build` fails with
   `Error::Invalid` when no transport is set.

3. **Two signature backends** (`sig.rs`). The core needs RS256 signing
   and RS256, ES256 and Ed25519 checks. `aws-lc` uses aws-lc-rs, as today.
   `rustcrypto` uses `rsa` 0.10, `p256` and `ed25519-dalek`. All are pure
   Rust.
   `rsa` 0.10 has the constant-time fix of RUSTSEC-2023-0071 (the
   Marvin attack). When both features are on, `aws-lc` signs and checks.
   The crate fails to compile when neither is on. RSA PKCS#1 v1.5 is
   deterministic, so a test signs with each backend and requires the
   same bytes. It also checks each signature with the other backend.

4. **Target dependencies.** On `wasm32-unknown-unknown`, the crate turns
   on the JavaScript backend of `getrandom` 0.2 and the
   `wasmbind` feature of `chrono`. The app needs no extra flag.

5. **A gate.** `cargo xtask wasm` runs clippy on the core for
   `wasm32-unknown-unknown` with `rustcrypto` only, warnings denied. Then
   it runs the signature tests with both backends on the host. CI runs
   it in the job `wasm`.

The `Send + Sync` bounds of `Store`, `HttpTransport` and `Runtime` stay.
A Worker value is not `Send`. The Workers crate wraps it in a
`SendWrapper`, which is sound because the isolate has one thread.

## Consequences

- Good: the core builds for a Worker. A host supplies a store, a
  transport and a runtime. The rest of the core, the Verus-checked
  policy included, is the same code on each host.
- Good: tests on Tokio do not change. `TokioRuntime` uses the Tokio
  timer, so paused-time tests still work.
- Good: the `rustcrypto` backend has its own test, and it must agree
  with `aws-lc` byte for byte.
- Bad: the background loop now sleeps for `tick` after each tick ends.
  Before, a Tokio interval kept a fixed rate. A slow tick now moves the
  next one later.
- Bad: the lease wait polls a fixed number of times
  (`refresh_lease_wait / LEASE_POLL`). It does not read a monotonic clock,
  because the target has none.
- Bad: a crate that depends on the core with `default-features = false`
  must pick a signature backend.
- Out of scope: the Workers crate and its example. ML-KEM on a Worker:
  `fetch` owns the TLS of the isolate.
