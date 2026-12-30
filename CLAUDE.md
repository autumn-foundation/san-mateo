# CLAUDE.md

San Mateo: a Rust integration auth platform with the Nango public API.
Style for all docs and comments: ASD-STE100.

## Layout

Search the tree to find a file. Do not add a file list or a feature list
here: each branch then changes the same line. The design is in
`docs/plan.md` and `docs/adr/`. `examples/harvest-camel` (ADR 0006) and
`examples/workers` (wasm32 only, ADR 0029) are separate workspaces.

## Commands

```bash
git config core.hooksPath .githooks   # pre-commit: cargo xtask pre-commit
cargo xtask pre-commit                # fmt, clippy, test
cargo xtask fmt
cargo xtask clippy
cargo xtask doc
SAN_MATEO_TEST_DATABASE_URL=postgres://sm:sm@localhost/sm_test cargo xtask test
SAN_MATEO_TEST_DATABASE_URL=postgres://sm:sm@localhost/sm_test cargo xtask coverage
cargo xtask self-check                # the xtask tests: the repository guards
cargo xtask server-test               # the server tests without the sqlite feature
cargo xtask doctest
cargo test -p san-mateo-server --features sqlite
cargo xtask verus                     # or: verus verus/policy.rs
cargo xtask wasm                      # the core, san-mateo-workers and the workers example on wasm32
cargo xtask workers-setup             # installs the pinned worker-build
cargo xtask workers                   # the workers example in a real Durable Object (node, worker-build)
cargo xtask msrv-core                 # Rust 1.89, the core crates
cargo xtask msrv                      # Rust 1.97, the workspace
cargo xtask example-embedded
cargo xtask example-desktop
cargo xtask smoke-autumn-app
DATABASE_URL=postgres://sm:sm@localhost/sm_test cargo xtask example-harvest-workflow
cargo xtask python test --coverage 85  # Python bindings: maturin develop + pytest
cargo xtask python wheel --manylinux 2_28 --sdist
# The separate workspace: the root commands do not see it.
cargo xtask camel lock
cargo xtask camel fmt
cargo xtask camel clippy
SAN_MATEO_TEST_DATABASE_URL=postgres://sm:sm@localhost/sm_test cargo xtask camel test
DATABASE_URL=postgres://sm:sm@localhost/sm_test cargo xtask camel run
cargo xtask camel msrv
```

## Rules

- A task that repeats, and each CI step, is a `cargo xtask` command built
  on smop. Each `run:` step is one `cargo xtask <command>` line. Do not
  add a shell or Python script, or a raw cargo step. The xtask tests fail
  on one. A one-off can stay
  a script outside the repo. ADR 0015.
- A release is `cargo xtask release`, run by hand. Never add a release or
  publish job, or a publish token, to CI. The PyPI upload is
  `cargo xtask python publish`, also by hand.
- A changelog entry is a new file in `changelog.d/` (see its README). Do
  not edit `CHANGELOG.md`: only `cargo xtask changelog` writes there,
  before a release.
- Do not list bench or ledger workloads in `docs/xtask.md`. Describe a
  workload in the header of its bench source.
- The Python bindings wrap the Rust API. Do not change the core for them.
  A new binding needs a Python test. `.py` files go only in the package
  and its tests (ADR 0019).
- README Rust snippets are doctests. Make them compile; use `no_run`, not `ignore`.
  `tests/doc_snippets.rs` checks the TOML snippets and the version pins in the docs.
- Write the test first. See it fail. Then write the code.
- A change to `policy.rs` needs the same change in `verus/policy.rs`. Run
  Verus. The test `verus_bodies_match` compares the two. Do not accept a
  clippy auto-fix in `policy.rs`. Add an `allow` with a reason.
- Only `transport.rs` does network I/O. Other code in `src/` uses
  `HttpTransport`.
- The core builds for `wasm32-unknown-unknown` (`cargo xtask wasm`).
  Spawn and sleep only through `Runtime`, never `tokio::spawn` or
  `tokio::time`. Sign and check only through `sig`. ADR 0028.
- Seal each secret with the AAD of its row. Never store a plaintext secret.
- A new sealed column needs a `SealedColumn`. Without it, `san-mateo keys`
  can call a key unused while the column needs it. ADR 0052.
- Store tokens, secret keys and OAuth state only as lookup hashes.
- Never follow a redirect in the proxy or the OAuth client.
- `ReqwestTransport` uses only its own rustls config (`transport/tls.rs`)
  with `aws-lc-rs`. Do not let it fall back to the `ring` provider: `ring`
  has no ML-KEM.
- Never retry a non-idempotent call after a 5xx or a network error, unless
  the caller opts in.
- In `SqliteStore`, send each operation through `read` (one `SELECT`
  statement) or `write`. Put each write with more than one statement in
  `write_tx`. A `with_connector` store has no connection mutex. In it, set
  no pragma other than the busy timeout and `foreign_keys`. Keep
  `SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE` on each of its connections.
- A new `Store` method needs a case in `store/conformance.rs`. It runs on
  `MemoryStore`, `PgStore` and `SqliteStore`. Change the SQL of both
  database stores, and give each a migration.
- Keep `rusqlite` on the version of `autumn-harvest-sqlite`, not only on its
  `libsqlite3-sys`. `san-mateo-sqlite` re-exports `rusqlite`, and
  `SqliteStore::with_connector` takes its `Connection`, so an app that shares
  one connection type needs one `rusqlite`. A move is a breaking change.
  `crates/san-mateo-harvest/tests/sqlite_with_harvest.rs` checks it.
- Postgres tests: one pool for each test, unique ids, far-future times for
  rows that the purge must not touch.
- No `unwrap` or `expect` in `src/` outside tests.
- No `unsafe`.
- Do not log bodies, tokens or secrets. Use `Secret` for secret values.
  Test failure messages must not print credentials either (CodeQL
  `rust/cleartext-logging`).
- A new route goes in `api::ROUTES` with its scope, and in `openapi.yaml`
  with the same `x-scope`.
- Parse request bodies with `axum::Json::from_bytes`, not
  `serde_json::from_slice` (CodeQL `rust/unsafe-deserialization`).
- An MCP tool calls one REST route as the caller. Do not give a tool its
  own access path.
- `DoStore` (`san-mateo-workers`) has the SQL and the code of
  `SqliteStore`. Change both. The tests `sql_parity` (the SQL) and
  `body_parity` (each function body) compare them (ADR 0036). A Durable
  Object takes integers only up to 2^53 - 1: no `i64::MIN` or
  `i64::MAX` sentinel. The host test executor refuses them too.
- Do not copy Nango code or data. Read only the Nango file format.
- Do mutation tests on a `git clone` in the scratchpad. Never in the repo.
- Webhooks are at least once. Do not claim exactly once.
- A new example needs `test = true`, a CI step, a README row, a
  `RUN_TIMEOUT`, a `check` function and a failure test. The test
  `examples_wired` checks these items by text.
- After a dependency change in `san-mateo` or `san-mateo-camel`, update
  `examples/harvest-camel/Cargo.lock`:
  `cargo update --manifest-path examples/harvest-camel/Cargo.toml -p san-mateo -p san-mateo-camel`.
  After one in `san-mateo` or `san-mateo-workers`, update
  `examples/workers/Cargo.lock` too:
  `cargo update --manifest-path examples/workers/Cargo.toml -p san-mateo -p san-mateo-workers`.
