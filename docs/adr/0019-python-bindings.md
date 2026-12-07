# ADR 0019: Python bindings with PyO3, published to PyPI by hand

- Status: Accepted
- Date: 2026-12-07

## Context

Most agent frameworks are Python: LangGraph, the OpenAI Agents SDK,
PydanticAI, CrewAI and the MCP Python SDK. An agent builder in Python can
call the REST API of a hosted San Mateo today. But the builder must write
the HTTP calls, and cannot embed San Mateo in the agent process at all.

The 0.3.0 surface that an agent needs is small and stable: grants and
narrowing (ADR 0014), the `ProviderCaller` trait with `GrantCaller` and
`RemoteClient`, the shared `[san_mateo]` TOML table (ADR 0017), and the
SQLite store for one embedded file (ADR 0007).

## Decision

- A new crate, `crates/san-mateo-python`, holds the bindings. It is built
  with PyO3 0.30 and maturin. The Rust core does not change for it. The
  crate has `publish = false`: it goes to PyPI as the `san-mateo` wheel,
  never to crates.io.
- The wheel is abi3 for CPython 3.10 and later. One wheel for each
  platform serves each Python version. The Linux wheel is
  `manylinux_2_28`. maturin links it with zig, so CI needs no container.
- The Python package is `san_mateo`. The native module is
  `san_mateo._native`, and `python/san_mateo/__init__.py` re-exports it with
  a type stub (`_native.pyi`) and `py.typed`.
- The Python surface:
  - `SanMateo.open(...)` and `SanMateo.from_settings(settings, ...)` open an
    embedded San Mateo with the SQLite store (`sqlite=path`) or the memory
    store. They give grants (`create_grant`, `list_grants`, `get_grant`,
    `revoke_grant`, `grant_calls`), connections (`import_connection`,
    `list_connections`, `delete_connection`), connect sessions, the app
    proxy, and `serve()` for the REST API, the connect pages and the OAuth
    callback.
  - `GrantCaller` and `RemoteClient` have the same `call`, `narrow` and
    `token`. A `ProviderCaller` protocol names that surface, so agent code
    does not change between embedded and hosted.
  - `Settings` reads the `[san_mateo]` table. Secrets come from `*_env`
    variables, read from `os.environ` or from an `env` mapping.
  - `FakeTransport` is the fake network of `MemoryTransport`, for the tests
    of an app.
- Each method that waits gives an asyncio awaitable. The work runs on the
  tokio runtime of `pyo3-async-runtimes`, without the GIL.
- A San Mateo error is a Python exception with the `code` and the `status`
  of the REST API. Each kind that an agent acts on has its own class:
  `GrantRefused`, `UnknownGrant`, `RefreshExhausted`, `UpstreamError`.
  `InvalidInput` is also a `ValueError`. The classes are plain Python
  (`_errors.py`), because a PyO3 class cannot extend `Exception` on abi3
  before Python 3.12.
- A repr never shows a token. `token` is a property that the caller reads
  on purpose.
- The crate has no Rust tests. With the `extension-module` feature, a
  workspace build does not link libpython, so a test binary cannot link.
  The Python tests in `crates/san-mateo-python/tests` cover the crate.
  `cargo xtask python test --coverage 85` builds the module with
  `cargo llvm-cov` instrumentation and fails under 85% of its lines.
- The tooling is `cargo xtask python` (ADR 0015): `test`, `wheel` and
  `publish`. Each command makes its own virtual environment under
  `target/python/` with pinned maturin, pytest and zig. The repository
  holds no Python script. The `.py` files are the package and its tests,
  and the xtask guard allows `.py` only in those two directories.
- CI builds the wheel on Linux, macOS (universal2) and Windows, tests the
  installed wheel on Python 3.10, and keeps the wheels as artifacts.
- `cargo xtask python publish` uploads to PyPI. It runs by hand on a
  maintainer machine, like `cargo xtask release`, and refuses to run in CI.
  It takes the wheels of a CI run (`--run <id>`) or a directory, checks that
  each file has the crate version and is abi3, and needs one sdist. Without
  `--execute` it prints the plan. No workflow holds a PyPI token or
  `id-token: write`, and the xtask guards fail on one.

## Consequences

- A Python agent embeds San Mateo with one `pip install san-mateo`, or
  calls a hosted one with the same code.
- The bindings follow the Rust API. A change to a type that the bindings
  use breaks the build of the bindings crate in the same PR, so the two
  cannot drift.
- PyPI does not support Trusted Publishing without a CI job. A maintainer
  keeps a PyPI token on the release machine (`MATURIN_PYPI_TOKEN` or
  `~/.pypirc`).
- Not in the bindings yet: syncs and actions (Rust functions), the
  Postgres store, and the MCP sign-in. Each can come later without a
  change to the classes above.
