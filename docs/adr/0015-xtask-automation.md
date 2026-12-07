# ADR 0015: Repository automation in `cargo xtask`

- Status: Accepted
- Date: 2026-12-06

## Context

CI ran a 180-line bash smoke script, bash in `run: |` steps (two parallel
example runs, two lock checks, the Nango download, the Verus build) and
Python one-liners inside them. The release was a shell script outside the
repository. Shell has no types and no tests, and it fails quietly. The
ShellCheck step caught only part of it.

## Decision

- Each repeatable task, and each CI step with logic, is a command of the
  `xtask` crate. It is built on smop (`sh`, `fs`, `http`, `archive`,
  `hash`, `cli`).
- A CI step calls one command: `cargo xtask <command>`. A plain `cargo`
  command stays as it is.
- The repository tracks no shell or Python script. A one-off can be a
  script outside the repository.
- A release is `cargo xtask release`, run by hand. It refuses to run in
  CI. No workflow has a release job, a publish token or a secret. A publish
  path in CI is an attack vector: a compromised action or dependency in the
  workflow could publish a crate.
- The tests of the `xtask` crate check each rule above. The coverage bound
  leaves the crate out, because it drives external tools. Its tests run in
  their own CI step.

## Consequences

- Each script is Rust: clippy pedantic, unit tests for its pure parts.
- The smoke check uses its own HTTP/1.0 client for the loopback app. A
  general client reads the proxy variables, and a proxy must not see the
  secret key of the check.
- The Verus build no longer needs pip or Python: xtask reads the z3 wheel
  from PyPI and checks its pinned SHA-256.
- The release continues after a failure: each step skips done work.
- The Verus CI cache key is the hash of `xtask/src/verus.rs`, which holds
  the pin. An edit to that file builds Verus again.
