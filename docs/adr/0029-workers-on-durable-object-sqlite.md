# ADR 0029: San Mateo in a Cloudflare Worker, on Durable Object SQLite

- Status: Accepted
- Date: 2026-12-09

## Context

ADR 0028 made the core build for `wasm32-unknown-unknown`. A Worker still
needs three parts that the core does not have: a `Store`, an
`HttpTransport` and a `Runtime` for the isolate.

The store has three candidates on Cloudflare:

| Store | Fit |
|---|---|
| Workers KV | Rejected. It has no compare-and-swap, and a write takes up to about 60 s to show in other places. `try_lease`, single-use refresh tokens, connect sessions and OAuth state all need an atomic check and write. |
| D1 | Possible. It is SQLite, but each query is a network round trip, and it has no interactive transaction. The store runs read, check and write in one transaction. |
| Durable Object SQLite | Chosen. The database is in the same thread as the code. `transactionSync` gives a real transaction. One object is one writer, which is the model of `SqliteStore` (ADR 0007). |

## Decision

A new crate, `san-mateo-workers`, and a new example, `examples/workers`.

1. **`DoStore`.** It runs the SQL of `SqliteStore`, nearly line for line,
   on the SQL API of a Durable Object.
   - The schema comes from `san-mateo-sqlite` with
     `default-features = false`. That build has the migrations only, and
     no `rusqlite`. So the two stores cannot drift, and the Worker does
     not link a second SQLite.
   - The module `sql` copies the small part of the `rusqlite` API that
     the store uses (`execute`, `query_row`, `prepare`, `query_map`,
     `params!`, `OptionalExtension`, `write_tx`). It runs on the trait
     `Exec`. `DoExec` implements `Exec` on `SqlStorage`. A test
     implements it on `rusqlite`.
   - A Durable Object refuses `BEGIN`. Each `write` runs in
     `transactionSync`. A write that opens `write_tx` and does not call
     `commit` rolls back, as in `rusqlite`, and still gives its value.
   - `execute` reads `SELECT changes()`. The `rowsWritten` count of a
     cursor also counts index writes.
   - A Durable Object takes an integer parameter only up to 2^53 - 1,
     because a JS number holds it. A time saturates at that bound, about
     the year 2255. The saturation keeps the order, so `MAX_UTC` and
     other sentinels still sort last. Any other integer out of range is
     an error (`IntegerOutOfRange`), never a silent change. The test
     executor refuses the same integers, so the host suite finds the
     same faults.

2. **`FetchTransport`.** It sends each call with `fetch`, with
   `redirect: "manual"`, so it never follows a redirect. An
   `AbortController` ends a call at its time limit. The body is read in
   chunks up to its size limit. The Worker does the TLS. So the ML-KEM
   key exchange of ADR 0009 does not apply here. The SSRF checks of the
   proxy (literal IP classes and the host rule) are the same.

3. **`WorkerRuntime`.** `spawn` uses `spawn_local`. `sleep` uses a
   Worker timer. The futures of a Worker are not `Send`. `SendFuture`
   wraps them, which is sound because the isolate has one thread.

4. **Background work.** A Worker has no long task. The service gets a
   public `background_tick`, one pass of the refresh sweep, the sync
   scheduler and the session purge. The alarm of the Durable Object calls
   it and sets the next alarm. After each reply, `state.wait_until` keeps
   the object alive until `flush` ends the tasks of the request, such as a
   webhook delivery.

5. **The example.** The Worker sends each request to one Durable Object,
   `san-mateo`. The object migrates in `block_concurrency_while`, then
   serves the axum router of the core. The key ring comes from the
   secret `SAN_MATEO_KEY`, never from storage. So a copy of the data
   without the secret gives no token. The example is a separate cargo
   workspace, as `harvest-camel` is (ADR 0006), because it builds only
   for `wasm32-unknown-unknown`.

6. **The gate.** `cargo xtask workers` builds the example with the
   feature `conformance` and runs it under `wrangler dev`. That runs the
   real `workerd` with Durable Object SQLite. It runs the full store
   conformance suite in the object, checks the API (a wrong key gets
   401, an integration is kept), then starts again on the same state and
   reads the integration back. No log may hold a secret. `cargo xtask
   wasm` lints the crate and the example for `wasm32-unknown-unknown`.

## Consequences

- One object is one writer. All requests of a deployment go through one
  thread. That is enough for the load of one team. A larger deployment
  can keep one object for each environment.
- A Durable Object holds up to 10 GB.
- The release build of the example is about 4.3 MB, 1.3 MB with gzip.
  The limit of a Worker is 3 MB (free plan) or 10 MB (paid), after
  compression.
- The gate checks the store, the API and the restart. It does not call
  a provider through `fetch`, because `wrangler dev` has no provider to
  call, and the SSRF checks refuse a loopback upstream. The `http` module
  tests the method, size and length rules on the host. The alarm path
  is not checked by the gate.
- `DoStore` and `SqliteStore` had the same SQL in two files. Since
  2026-12-28 they compile one body, and `DoStore` and the module `sql` are
  in `san-mateo-sqlite` (feature `exec`). See ADR 0036. The conformance
  suite runs on both.
