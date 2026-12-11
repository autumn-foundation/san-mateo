# ADR 0032: Syncs and actions as WASM guests

- Status: Accepted
- Date: 2026-12-11

## Context

San Mateo runs syncs and actions that an app writes in Rust
(`SyncFunction`, `ActionFunction`). The app compiles them in. Nango runs
functions that its users upload, in a sandbox. A hosted San Mateo, such as
the one zerg runs for its agents, has the same need: a team adds a
function without a new build of the server, and the function must not
see a token.

A Rust function runs in the process. It can read memory, open sockets
and call any `SanMateo` method. That is correct for code that the app
owns. It is not correct for code that a tenant or an agent wrote.

autumn-harvest already has a wasmtime sandbox for its WASM activities.
It was inside the engine crate, so San Mateo could not use it without
the whole engine. autumn-harvest #3087 moves it into its own crate,
`autumn-harvest-wasm`, with Verus proofs of its budget kernels and
host-call budgets that a caller can set.

## Decision

- A new cargo feature `wasm-functions` of `san-mateo` adds the module
  `san_mateo::wasm`. It depends on `autumn-harvest-wasm`. It is off by
  default, because wasmtime is large, needs Rust 1.97 and has no
  `wasm32-unknown-unknown` build.
- `WasmHost` owns one `WasmEngine` and compiles each module once, by its
  SHA-256. `WasmSync` and `WasmAction` wrap a module and a spec, and
  implement `SyncFunction` and `ActionFunction`. A `Registry` takes them
  as it takes a Rust function, so `run_sync`, `run_action`, the
  scheduler, the tools API and the MCP server need no change.
- The guest reaches San Mateo only through the host calls of the
  sandbox. There are seven: `proxy`, `batch_save`, `batch_delete`,
  `get_checkpoint`, `save_checkpoint`, `clear_checkpoint` and
  `metadata`. Each one calls the method of the same name on the
  `SyncContext` or `ActionContext` of the run. So each call runs as the
  connection of the run, through the same proxy checks, and the guest
  never holds a token.
- The guest `proxy` request has `method`, `endpoint`, `headers`,
  `params`, `data` and `retries`. It has no base URL override and
  refuses unknown fields. The host adds the credentials.
- Capabilities. A function declares a set of four capabilities:
  `proxy`, `records`, `checkpoint` and `metadata`. It gets
  `policy::function_grants(kind, declared)`: the declared set, cut to
  what its kind allows. An action gets `proxy` and `metadata` at most,
  so an action never writes records or a checkpoint.
  `verus/policy.rs` proves this (`lemma_an_action_never_writes_records`,
  and the `ensures` of `function_grants` and `function_may`).
- The host grants only the calls of the granted capabilities. The
  sandbox denies any other call in-band (code `-1`), and a guest that
  imports anything other than `harvest::host_call` fails to start
  (`SandboxDenied`).
- A sync writes only the models of its spec. A `batch_save` or
  `batch_delete` for another model gets a final error in its reply
  envelope.
- A request error (`Invalid`, `MissingField`, `Forbidden`) is a final
  answer that the guest gets. Another error, such as a store or upstream
  failure, fails the run.
- Limits. `WasmFunctionLimits` holds the sandbox limits (fuel, memory,
  wall clock) and the host-call budgets of one run. The defaults are
  1,024 calls, 4 MiB for each request or reply, and 64 MiB for all
  calls of a run. The sandbox proves the budget arithmetic in
  `formal/verus/src/wasm_sandbox.rs` of autumn-harvest.
- The guest runs on its own OS thread. A host call goes over a channel
  to the async task of the run, which serves it, then the guest thread
  goes on. A busy guest never blocks the async runtime. A dropped run
  cancels its guest through a `CancellationToken`.

## Consequences

- A hosted San Mateo can run functions that it did not compile, with no
  access to tokens, the network or the store, except through the seven
  calls.
- The guest ABI is JSON over linear memory. Any language that builds a
  core WASM module can write a function. There is no guest SDK yet. A
  Rust SDK needs `unsafe` for its exports, and this workspace forbids
  `unsafe`, so it belongs in another repository.
- An in-process WASM run is not durable, as a Rust run is not. The
  sandbox journal is not kept across runs. A durable WASM sync is a
  later step in `san-mateo-harvest`, where the journal can replay.
- The guest thread is a `std::thread`, not a `Runtime` spawn. This is an
  exception to ADR 0028. The feature builds only on native targets, and
  a blocking guest must not run on an async worker.
- Until autumn-harvest publishes `autumn-harvest-wasm`, the root
  `[patch.crates-io]` table pins it to a git revision. Drop the pin with
  the other two at the next autumn-harvest release.
- There is no upload route yet. An app loads module bytes and registers
  the function in code. Upload, versioning and a store for modules are
  follow-up work.
