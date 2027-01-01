# `cargo xtask`

Each CI step and each repeatable local task is a command of the
`xtask` crate, built on [smop](https://crates.io/crates/smop). See
[ADR 0015](adr/0015-xtask-automation.md). The alias in `.cargo/config.toml`
runs it with `--locked`.

| Command | What it does |
|---|---|
| `cargo xtask fmt` | `cargo fmt --all --check` |
| `cargo xtask clippy` | `cargo clippy --workspace --all-targets --all-features -- -D warnings` |
| `cargo xtask test` | `cargo test --workspace --features san-mateo-harvest/agent,san-mateo/wasm-functions,san-mateo/schemars`. The `agent` feature turns on the grant tool tests, `wasm-functions` turns on the WASM function tests (ADR 0032), and `schemars` turns on the settings schema tests (ADR 0017). |
| `cargo xtask bench [WORKLOAD] [--calls N] [--size N]` | Runs a workload (a bench target: `proxy_load`, the default, `audit_export`, `connection_read`, `connections_list`, `providers_list`, `records_page`, `records_save`, `webhook_receive`, `grant_mcp`, `mcp_session`, `grant_proxy`, `grant_reads` or `sync_run`) under valgrind callgrind and DHAT, with no calls and with `N` calls (default 200). Prints the instructions, heap blocks and heap bytes of one call, and keeps the profiles in `target/bench/WORKLOAD`. `--size` sets `SAN_MATEO_BENCH_SIZE`, the input size of one call, for a workload that reads it (`records_save`: the records of one batch; `sync_run`: the contacts of one run; `providers_list`: the providers; default 1000; `connections_list`: the connections, default 500; `audit_export`: the events of one page, 1 to 1,000, default 1,000; `grant_reads`: the end users, each with four grants, default 100; `grant_proxy`: the body bytes of one `POST`, default 0, a `GET`). Instruction counts change by less than 1 % between runs. Clock time is not a measure on a shared machine. Needs `valgrind`. |
| `cargo xtask rerun -p PACKAGE [--test TARGET] [--features F] [--runs N] [FILTER]` | The same-commit rerun protocol. Builds one test target (the integration test `TARGET`, or the library unit tests) one time, then runs the same executable `N` times (default 20) with the libtest `FILTER`. Prints the failed runs, and each failure signature (the test, the panic location and the first line of the message) with the number of runs that had it. Fails when one run or more failed. It does not retry. Use it to measure a flaky test before and after a fix. |
| `cargo xtask doc` | `RUSTDOCFLAGS='-D warnings' cargo doc --workspace --no-deps --lib --examples` |
| `cargo xtask deps [--check]` | The dependency ledger. For each build profile (`core`: the default core; `core-wasm`: the core of a Worker; `server`: the binary with both stores; `workspace`: every crate and feature) it reads `cargo tree --locked -e normal,build` and prints the count of third-party packages and each crate at more than one version. With `--check` it fails when a profile has more duplicate crates than its ceiling in `xtask/src/deps.rs`. A change that adds a duplicate raises the ceiling in the same commit, with the reason. A change that removes one lowers it. Needs only cargo. |
| `cargo xtask ci-cache --since TIME --until TIME [--budget MIB] [--without CACHE,..]` | The census of the CI caches. Reads the job logs of the CI runs in the window with `gh` and prints, for each cache, its size, how often a job found it, and the median job time with and without it. Then it replays the same jobs against a model of the GitHub cache store (10 GB, the least recently used goes first) as if each branch saves, and as if only `main` saves. The set of all caches must fit in the budget. Keeps the logs in `target/ci-cache`. Only reads. See `docs/perf/ci_cache/`. |
| `cargo xtask coverage` | `cargo llvm-cov --workspace --exclude xtask --all-targets --features san-mateo-server/sqlite,san-mateo-harvest/agent,san-mateo/schemars --fail-under-lines 85 --lcov --output-path lcov.info`. xtask drives tools, so the bound leaves it out. |
| `cargo xtask self-check` | `cargo test --locked -p xtask`: the repository guards. Each `run:` step of a workflow must be one `cargo xtask` command that exists. |
| `cargo xtask server-test` | `cargo test -p san-mateo-server --all-targets`: the server tests without the `sqlite` feature. |
| `cargo xtask doctest` | `cargo test --workspace --doc` |
| `cargo xtask latest-deps` | `cargo update`. Weekly and manual CI runs use the newest compatible dependencies. |
| `cargo xtask example-embedded` | `cargo run --locked -p san-mateo --example embedded` |
| `cargo xtask example-desktop` | `cargo run --locked -p san-mateo-sqlite --example desktop` |
| `cargo xtask example-harvest-workflow` | `cargo run --locked -p san-mateo-harvest --example harvest_workflow`. Needs `DATABASE_URL`. |
| `cargo xtask workers-setup` | `cargo install worker-build --locked --version 0.9.0` |
| `cargo xtask workers-fmt` | `cargo fmt --manifest-path examples/workers/Cargo.toml --check` |
| `cargo xtask msrv-core` | `cargo +1.89.0 check --locked --all-targets` on the core crates and the server with `sqlite`, and the core with `schemars`. |
| `cargo xtask msrv` | `cargo +1.97.0 check --workspace --all-targets --locked`. autumn-web 0.11 and autumn-harvest 0.11 need Rust 1.97. |
| `cargo xtask pre-commit` | `fmt`, then `clippy`, then `test`. The hook in `.githooks/pre-commit` runs it. |
| `cargo xtask smoke-autumn-app` | Builds the `autumn_app` example and boots it in the dev and prod profiles with random secrets. Checks the routes, the connect page and the health report over HTTP, then wants exit code 0 after SIGTERM. A boot with no encryption key must fail and name the variable. No log may show a secret. Unix only. |
| `cargo xtask harvest-workflow-twice` | Runs two `harvest_workflow` examples at the same time on `DATABASE_URL`. Both must pass. |
| `cargo xtask quickstart` | Follows the README section "Quick start: the server" in one `sh` session with a clean environment. It types each `sh` block as the README shows it. Two changes only: the `cargo run` line goes to the background, and the proxy block (it needs a browser sign-in at a real provider) is skipped. Each request block must exit 0 with `"data"` and no `"error"` in its replies, and SIGTERM must stop the server with exit code 0. Prints the blocks, the command lines, the failures and the minutes. The masked log is in `target/quickstart/session.log`. Needs port 3003, `openssl` and `curl`. Unix only. |
| `cargo xtask quickstart-embed [--published]` | Follows the README section "Embed the core" as a new user does. It makes a project with `cargo new` in an empty directory, types the `sh` blocks before the code, writes the first `rust` block as GitHub shows it to `src/main.rs`, runs `cargo run`, and sends the `curl` block after the code. The reply must hold `"data"`. It also counts the `rust` blocks of the README that a reader cannot paste, because they hold rustdoc lines that start with `# `. Two changes only: `cargo add san-mateo` takes the crate of this checkout, with the versions of its `Cargo.lock`, and the server goes to the background. With `--published`, the first change is left out: the app builds from crates.io. The masked log is in `target/quickstart/embed.log`. Needs port 3003, `openssl` and `curl`. Unix only. |
| `cargo xtask quickstart-autumn [--published]` | The same run for the README section "autumn-web", with the crate `autumn-plugin-san-mateo`. It also writes the `toml` block of the section to `autumn.toml`, but only when the text before the block names that file; else the run counts a failure. The masked log is in `target/quickstart/autumn.log`. Needs port 3000, `openssl` and `curl`. Unix only. |
| `cargo xtask camel lock` | Fails when `examples/harvest-camel/Cargo.lock` is out of date, and prints the `cargo update` command. |
| `cargo xtask camel latest-deps`, `fmt`, `clippy`, `test`, `run`, `msrv` | `cargo update`, `fmt --check`, `clippy -D warnings`, `test`, `run` and `+1.97.0 check` on `examples/harvest-camel/Cargo.toml`. `test` needs `SAN_MATEO_TEST_DATABASE_URL` and `run` needs `DATABASE_URL`. |
| `cargo xtask camel one-version` | Fails when the harvest-camel example locks two versions of a camel crate or of `autumn-harvest`. |
| `cargo xtask nango-catalog [--out FILE]` | Downloads the Nango `providers.yaml` at the pinned commit for the AC1 parse test. In GitHub Actions it sets `SAN_MATEO_NANGO_PROVIDERS` through `GITHUB_ENV`. Elsewhere it prints the `export` line. |
| `cargo xtask verus [--src DIR]` | Builds Verus at the pinned commit in `~/verus-src` (z3 from the pinned PyPI wheel, SHA-256 checked) and verifies `verus/policy.rs`. Set `VERUS` and `VERUS_Z3_PATH` to use a local build, or `VERUS_Z3_WHEEL` to use a wheel on disk. |
| `cargo xtask ledger [--store sqlite\|postgres\|all] [--sizes 500,2000,8000] [--out DIR]` | Runs the `ledger` bench of `san-mateo-server`. It fills each store with a production-shaped fixture (a year of connections over 12 integrations with a Zipf skew, sync states, a `dev` environment), then runs these workloads through the public entry points: one background tick, `GET /sync/status`, proxy calls, connection reads, record batches, inbound webhooks, connection imports, grant calls, grant reads (tree, runway and fit), security events, record pages, record prunes, the audit export, one hour of the refresh sweep, the polls of the approval inbox, ten held grant calls, and the end of an encryption key rotation (`san-mateo keys` and `san-mateo reseal`). It writes a profile for each store and size to `target/ledger`: the plans, then the statements ranked by cost and by calls. SQLite counts statements and VM steps (`sqlite3_stmt_status`). Postgres counts calls and shared buffers (`pg_stat_statements`). Each workload also gives a digest of its result, to show that a change keeps the result. Postgres needs `SAN_MATEO_LEDGER_DATABASE_URL` and `shared_preload_libraries = 'pg_stat_statements'`. **It deletes all data in that database.** See `docs/perf/ledger/`. |
| `cargo xtask wasm` | Runs clippy on `san-mateo` for `wasm32-unknown-unknown` with `--no-default-features --features rustcrypto`, warnings denied, and again with `schemars` added. Then runs clippy on `san-mateo-sqlite` with only the feature `exec` (ADR 0036), on `san-mateo-workers` and on the `workers` example for the same target. Then runs the `sig` tests on the host with both signature backends, which must agree byte for byte. Needs the `wasm32-unknown-unknown` target (`rustup target add wasm32-unknown-unknown`). See ADR 0028 and ADR 0029. |
| `cargo xtask workers` | Builds the `workers` example with its `conformance` feature and runs it under `wrangler dev` (pinned, through `npx`), which runs `workerd` with Durable Object SQLite. Runs the store conformance suite in the object, checks the API (a wrong key gets 401, an integration is kept), starts again on the same state and reads the integration back. Fails when the log holds a secret. Needs node and `worker-build` 0.9.0 (`cargo install worker-build --locked --version 0.9.0`). See ADR 0029. |
| `cargo xtask release --rev SHA --notes FILE [--title T] [--no-github-release] [--execute]` | Manual only. See below. |
| `cargo xtask python test [--python EXE] [--coverage PERCENT \| --wheels DIR]` | Builds the Python bindings into `target/python/dev` with `maturin develop` and runs the Python tests. `--coverage` builds with `cargo llvm-cov` instrumentation and fails under that percent of the binding lines. `--wheels` installs the wheel of this platform from `DIR` instead. See ADR 0019. |
| `cargo xtask python wheel [--manylinux 2_28] [--target T] [--sdist] [--out DIR]` | Builds the abi3 release wheel into `target/wheels`. `--manylinux` links with zig for that glibc (Linux only). `--sdist` adds the source distribution. |
| `cargo xtask python publish (--run ID \| --dir DIR) [--repository NAME] [--execute]` | Manual only. See below. |
| `cargo xtask python quickstart [--python EXE] [--wheels DIR]` | Follows the quick start of `crates/san-mateo-python/README.md` in an empty directory with a new virtual environment and a clean environment. It runs the `sh` blocks before the first heading (the install line) and in the section "Embedded: grants for an agent", writes the `toml` block of that section to the file that the Python code loads, and runs the `python` block as `main.py`. Each step must exit 0. `--wheels` installs the wheel from `DIR` in place of `pip install san-mateo` from PyPI; that is the only change to the text. Prints the steps, the command lines, the failures and the minutes. The masked log is in `target/quickstart/python.log`. Needs port 3003. Unix only. |

## Release

`cargo xtask release` runs on a maintainer machine. It refuses to run when
`CI`, `GITHUB_ACTIONS`, `GITLAB_CI` or `BUILDKITE` is set. CI has no
release job and no publish token, and the xtask tests fail on one.

Without `--execute`, it prints the plan and changes nothing:

```sh
cargo xtask release --rev 209a286 --notes release-notes.md
```

First it asks crates.io for each publishable crate. A crate version that
crates.io has is left out of the release: an earlier release tagged and
published it, so its tag can point to an older commit. Thus a release of
only some crates (a plugin crate with its own version line) works too. When
crates.io has each version, the command stops with "nothing to release".

With `--execute`, it:

1. Checks that the commit is on `origin/main` (`--remote`, `--branch`).
2. Makes a temporary git worktree at the commit. Your checkout stays as it is.
3. Tags each crate of the release as `<name>-v<version>` at the commit, and
   pushes those tags by name.
4. Drafts the GitHub release on the `san-mateo` tag with `gh`, with the
   notes file. When `san-mateo` is left out, it uses the tag of the first
   crate. The title is `San Mateo <version>` unless `--title` is set.
5. Publishes each crate of the release with `cargo publish --locked`,
   dependencies first.

Each step skips work that is done: a tag at the same commit, a release that
exists, a version that crates.io has. So after a failure, run the same
command again. A tag of a crate in the release at another commit stops the
run.

## Python release

`cargo xtask python publish` runs on a maintainer machine. Like
`cargo xtask release`, it refuses to run in CI. CI builds and tests the
wheels and keeps them as the `wheels-*` artifacts of the run.

```sh
cargo xtask python publish --run 1234567890            # the plan
cargo xtask python publish --run 1234567890 --execute  # the upload
```

It downloads the artifacts of the run with `gh`, checks that each file has
the version of `san-mateo-python` and that each wheel is abi3, and needs
one sdist. Then `maturin upload --skip-existing` sends them. maturin reads
the token from `MATURIN_PYPI_TOKEN`, `~/.pypirc` or a prompt. Use
`--repository testpypi` for a trial.

## Repository guards

The tests of the `xtask` crate (`cargo test -p xtask`, a CI step) check that:

- the repository tracks no `.sh`, `.bash` or `.py` file, except the
  `.py` files of the Python package and its tests in
  `crates/san-mateo-python` (ADR 0019);
- each git hook is one `exec cargo xtask ...` line;
- no workflow runs a script, has a multi-line `run: |` step, or holds a
  release step, a publish token, a secret, maturin, twine or
  `id-token: write`;
- this page lists each command.
