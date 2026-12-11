//! `cargo xtask camel`: the gates of the harvest-camel example workspace.
//!
//! The example is a separate workspace (ADR 0006), so the root gates do not
//! see it.

use std::path::Path;

use smop::prelude::*;

use crate::steps;

/// The manifest of the example workspace, from the repository root.
pub const MANIFEST: &str = "examples/harvest-camel/Cargo.toml";

/// Crates that must have one version only. With two versions, the types
/// of the example and of its dependencies do not match.
const SINGLE: &[&str] = &[
    "camel-core",
    "camel-api",
    "camel-component-api",
    "autumn-harvest",
];

/// The checks of `cargo xtask camel`.
#[derive(Debug, Clone, Copy, Subcommand)]
pub enum Check {
    /// Fail when `examples/harvest-camel/Cargo.lock` is out of date.
    Lock,
    /// Fail when the example locks two versions of camel or autumn-harvest.
    OneVersion,
    /// Move the example to the newest compatible dependencies.
    LatestDeps,
    /// Check the format of the example.
    Fmt,
    /// Run clippy on the example with warnings denied.
    Clippy,
    /// Run the tests of the example. Needs `SAN_MATEO_TEST_DATABASE_URL`.
    Test,
    /// Run the `harvest_camel` example. Needs `DATABASE_URL`.
    Run,
    /// Check the example with Rust 1.97.
    Msrv,
}

/// Runs one check.
pub fn run(root: &Path, check: Check) -> Result<()> {
    match check {
        Check::Lock => lock(root),
        Check::OneVersion => one_version(root),
        Check::LatestDeps => steps::CAMEL_LATEST_DEPS.run(root),
        Check::Fmt => steps::CAMEL_FMT.run(root),
        Check::Clippy => steps::CAMEL_CLIPPY.run(root),
        Check::Test => steps::CAMEL_TEST.run(root),
        Check::Run => steps::CAMEL_RUN.run(root),
        Check::Msrv => steps::CAMEL_MSRV.run(root),
    }
}

/// The hint for an out-of-date lock file.
fn lock_hint(stderr: &str) -> Option<String> {
    stderr.contains("needs to be updated").then(|| {
        format!(
            "::error::examples/harvest-camel/Cargo.lock is out of date. Run: cargo update --manifest-path {MANIFEST} -p san-mateo -p san-mateo-camel"
        )
    })
}

fn lock(root: &Path) -> Result<()> {
    let result = sh::cargo()
        .args([
            "metadata",
            "--locked",
            "--format-version",
            "1",
            "--manifest-path",
            MANIFEST,
        ])
        .dir(root)
        .capture()?;
    if result.success() {
        return Ok(());
    }
    eprint!("{}", result.stderr());
    if let Some(hint) = lock_hint(result.stderr()) {
        println!("{hint}");
    }
    bail!("cargo metadata --locked failed for {MANIFEST}")
}

/// The lines of `cargo tree -d` that name a crate of [`SINGLE`].
fn duplicates(tree: &str) -> Vec<&str> {
    tree.lines()
        .filter(|line| {
            SINGLE
                .iter()
                .any(|name| line.starts_with(&format!("{name} v")))
        })
        .collect()
}

fn one_version(root: &Path) -> Result<()> {
    let tree = sh::cargo()
        .args([
            "tree",
            "--locked",
            "-e",
            "normal",
            "-d",
            "--manifest-path",
            MANIFEST,
        ])
        .dir(root)
        .output()?;
    let found = duplicates(&tree);
    if found.is_empty() {
        return Ok(());
    }
    for line in &found {
        println!("{line}");
    }
    println!("::error::two versions of a crate above: the types do not match");
    bail!("{} duplicated crate versions", found.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_listed_crates_are_duplicates() {
        let tree = "camel-core v0.72.0\n└── x v1\n\ncamel-core v0.57.0\nserde v1.0.0\nautumn-harvest v0.11.0 (*)\nautumn-harvest-sqlite v0.11.0\n";
        assert_eq!(
            duplicates(tree),
            [
                "camel-core v0.72.0",
                "camel-core v0.57.0",
                "autumn-harvest v0.11.0 (*)"
            ]
        );
        assert!(duplicates("serde v1\n").is_empty());
    }

    #[test]
    fn the_lock_hint_names_the_update_command() {
        let hint = lock_hint("error: the lock file needs to be updated").unwrap();
        assert!(hint.contains("cargo update --manifest-path examples/harvest-camel/Cargo.toml"));
        assert!(lock_hint("error: other").is_none());
    }

    #[test]
    fn the_manifest_exists() {
        assert!(crate::repo_root().join(MANIFEST).is_file());
    }
}
