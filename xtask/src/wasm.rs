//! `cargo xtask wasm`: the gate of the portable core (ADR 0028) and of
//! the Workers crate and its example (ADR 0029).
//!
//! The core must build for `wasm32-unknown-unknown` with the portable
//! features only. A Cloudflare Worker runs it there. The two signature
//! backends must agree, so the gate also runs their tests on the host.

use smop::prelude::*;

/// The target of a Worker.
pub const TARGET: &str = "wasm32-unknown-unknown";

/// Clippy on the core for [`TARGET`], with no Tokio, no reqwest and no
/// aws-lc.
pub const CLIPPY: &[&str] = &[
    "clippy",
    "--locked",
    "-p",
    "san-mateo",
    "--lib",
    "--target",
    TARGET,
    "--no-default-features",
    "--features",
    "rustcrypto",
    "--",
    "-D",
    "warnings",
];

/// [`CLIPPY`] with the settings schema too (ADR 0017).
pub const CLIPPY_SCHEMA: &[&str] = &[
    "clippy",
    "--locked",
    "-p",
    "san-mateo",
    "--lib",
    "--target",
    TARGET,
    "--no-default-features",
    "--features",
    "rustcrypto,schemars",
    "--",
    "-D",
    "warnings",
];

/// Clippy on the SQLite crate for [`TARGET`], with `DoStore` and without
/// `rusqlite` (ADR 0036).
pub const CLIPPY_SQLITE: &[&str] = &[
    "clippy",
    "--locked",
    "-p",
    "san-mateo-sqlite",
    "--lib",
    "--target",
    TARGET,
    "--no-default-features",
    "--features",
    "exec",
    "--",
    "-D",
    "warnings",
];

/// Clippy on the Workers crate for [`TARGET`]. Its Worker modules build
/// only there (ADR 0029).
pub const CLIPPY_WORKERS: &[&str] = &[
    "clippy",
    "--locked",
    "-p",
    "san-mateo-workers",
    "--lib",
    "--target",
    TARGET,
    "--",
    "-D",
    "warnings",
];

/// Clippy on the example Worker, a separate workspace, with its
/// conformance route on.
pub const CLIPPY_EXAMPLE: &[&str] = &[
    "clippy",
    "--locked",
    "--manifest-path",
    "examples/workers/Cargo.toml",
    "--target",
    TARGET,
    "--features",
    "conformance",
    "--",
    "-D",
    "warnings",
];

/// The signature tests with both backends on. A test signs with each
/// backend and checks with the other.
pub const SIG_TESTS: &[&str] = &[
    "test",
    "--locked",
    "-p",
    "san-mateo",
    "--lib",
    "--features",
    "rustcrypto",
    "sig::",
];

/// Runs the gate.
pub fn run() -> Result<()> {
    super::cargo(CLIPPY)?;
    super::cargo(CLIPPY_SCHEMA)?;
    super::cargo(CLIPPY_SQLITE)?;
    super::cargo(CLIPPY_WORKERS)?;
    super::cargo(CLIPPY_EXAMPLE)?;
    super::cargo(SIG_TESTS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wasm_lint_has_no_native_feature() {
        for lint in [CLIPPY, CLIPPY_SCHEMA, CLIPPY_SQLITE] {
            assert!(lint.contains(&"--no-default-features"));
            assert!(lint.contains(&TARGET));
            assert!(lint.ends_with(&["-D", "warnings"]));
        }
        for lint in [CLIPPY_WORKERS, CLIPPY_EXAMPLE] {
            assert!(lint.contains(&TARGET));
            assert!(lint.ends_with(&["-D", "warnings"]));
        }
    }

    #[test]
    fn the_sig_tests_turn_on_both_backends() {
        // The default features hold aws-lc. The flag adds rustcrypto.
        assert!(!SIG_TESTS.contains(&"--no-default-features"));
        assert!(SIG_TESTS.contains(&"rustcrypto"));
    }
}
