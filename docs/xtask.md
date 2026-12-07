# `cargo xtask`

Each CI step with logic and each repeatable local task is a command of the
`xtask` crate, built on [smop](https://crates.io/crates/smop). See
[ADR 0015](adr/0015-xtask-automation.md). The alias in `.cargo/config.toml`
runs it with `--locked`.

| Command | What it does |
|---|---|
| `cargo xtask fmt` | `cargo fmt --all --check` |
| `cargo xtask clippy` | `cargo clippy --workspace --all-targets --all-features -- -D warnings` |
| `cargo xtask test` | `cargo test --workspace` |
| `cargo xtask pre-commit` | `fmt`, then `clippy`, then `test`. The hook in `.githooks/pre-commit` runs it. |
| `cargo xtask smoke-autumn-app` | Builds the `autumn_app` example and boots it in the dev and prod profiles with random secrets. Checks the routes, the connect page and the health report over HTTP, then wants exit code 0 after SIGTERM. A boot with no encryption key must fail and name the variable. No log may show a secret. Unix only. |
| `cargo xtask harvest-workflow-twice` | Runs two `harvest_workflow` examples at the same time on `DATABASE_URL`. Both must pass. |
| `cargo xtask camel lock` | Fails when `examples/harvest-camel/Cargo.lock` is out of date, and prints the `cargo update` command. |
| `cargo xtask camel one-version` | Fails when the harvest-camel example locks two versions of a camel crate or of `autumn-harvest`. |
| `cargo xtask nango-catalog [--out FILE]` | Downloads the Nango `providers.yaml` at the pinned commit for the AC1 parse test. In GitHub Actions it sets `SAN_MATEO_NANGO_PROVIDERS` through `GITHUB_ENV`. Elsewhere it prints the `export` line. |
| `cargo xtask verus [--src DIR]` | Builds Verus at the pinned commit in `~/verus-src` (z3 from the pinned PyPI wheel, SHA-256 checked) and verifies `verus/policy.rs`. Set `VERUS` and `VERUS_Z3_PATH` to use a local build, or `VERUS_Z3_WHEEL` to use a wheel on disk. |
| `cargo xtask release --rev SHA --notes FILE [--title T] [--no-github-release] [--execute]` | Manual only. See below. |

## Release

`cargo xtask release` runs on a maintainer machine. It refuses to run when
`CI`, `GITHUB_ACTIONS`, `GITLAB_CI` or `BUILDKITE` is set. CI has no
release job and no publish token, and the xtask tests fail on one.

Without `--execute`, it prints the plan and changes nothing:

```sh
cargo xtask release --rev 209a286 --notes release-notes.md
```

With `--execute`, it:

1. Checks that the commit is on `origin/main` (`--remote`, `--branch`).
2. Makes a temporary git worktree at the commit. Your checkout stays as it is.
3. Tags each publishable crate as `<name>-v<version>` at the commit, and
   pushes those tags by name.
4. Drafts the GitHub release on the `san-mateo` tag with `gh`, with the
   notes file. The title is `San Mateo <version>` unless `--title` is set.
5. Publishes each crate with `cargo publish --locked`, dependencies first.

Each step skips work that is done: a tag at the same commit, a release that
exists, a version that crates.io has. So after a failure, run the same
command again. A tag at another commit stops the run.

## Repository guards

The tests of the `xtask` crate (`cargo test -p xtask`, a CI step) check that:

- the repository tracks no `.sh`, `.bash` or `.py` file;
- each git hook is one `exec cargo xtask ...` line;
- no workflow runs a script, has a multi-line `run: |` step, or holds a
  release step, a publish token or a secret;
- this page lists each command.
