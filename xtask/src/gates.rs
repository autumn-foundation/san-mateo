//! The CI gates of the root workspace that are more than one fixed cargo
//! call: the docs build, coverage, the tests that coverage leaves out, the
//! examples, the dependency refresh and the MSRV checks.
//!
//! Each CI step calls one of these commands, so a local run takes the same
//! path (ADR 0015).

use std::path::{Path, PathBuf};

use smop::prelude::*;

/// The arguments of `cargo xtask coverage`.
#[derive(Debug, Args)]
pub struct CoverageArgs {
    /// The lowest line coverage that passes, in percent.
    #[arg(long, default_value_t = 85)]
    pub fail_under: u8,
    /// The lcov report to write.
    #[arg(long, default_value = "lcov.info")]
    pub lcov: PathBuf,
}

/// The examples of the root workspace that run as a user runs them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Example {
    /// `san-mateo`'s `embedded` example.
    Embedded,
    /// `san-mateo-sqlite`'s `desktop` example: SQLite, loopback OAuth and
    /// the edge copy.
    Desktop,
    /// `san-mateo-harvest`'s `harvest_workflow` example. Needs
    /// `DATABASE_URL`.
    HarvestWorkflow,
}

impl Example {
    /// The package and the example target name.
    pub const fn target(self) -> (&'static str, &'static str) {
        match self {
            Self::Embedded => ("san-mateo", "embedded"),
            Self::Desktop => ("san-mateo-sqlite", "desktop"),
            Self::HarvestWorkflow => ("san-mateo-harvest", "harvest_workflow"),
        }
    }
}

/// The MSRV of the core crates. autumn-web 0.11 and autumn-harvest 0.11
/// need [`MSRV_WORKSPACE`], so the plugin and the harvest crate need it too.
pub const MSRV_CORE: &str = "1.89.0";

/// The MSRV of the whole workspace and of the harvest-camel example.
pub const MSRV_WORKSPACE: &str = "1.97.0";

/// The core crates that keep [`MSRV_CORE`].
const CORE_CRATES: &[&str] = &[
    "san-mateo",
    "san-mateo-postgres",
    "san-mateo-sqlite",
    "san-mateo-server",
];

fn cargo(root: &Path, args: &[&str]) -> Result<()> {
    sh::cargo().args(args).dir(root).echo().run()
}

/// Builds the docs of every library and example, with warnings denied.
pub fn doc(root: &Path) -> Result<()> {
    sh::cargo()
        .args(["doc", "--workspace", "--no-deps", "--lib", "--examples"])
        .env("RUSTDOCFLAGS", "-D warnings")
        .dir(root)
        .echo()
        .run()
}

/// The arguments of the coverage run. The server runs with its `sqlite`
/// feature here and without it in [`test_rest`]. The `agent` feature of
/// san-mateo-harvest turns on its grant tool tests. xtask drives tools, so
/// the bound leaves it out.
pub fn coverage_args(args: &CoverageArgs) -> Vec<String> {
    let fixed = [
        "llvm-cov",
        "--workspace",
        "--exclude",
        "xtask",
        "--all-targets",
        "--features",
        "san-mateo-server/sqlite,san-mateo-harvest/agent",
        "--fail-under-lines",
    ];
    fixed
        .iter()
        .map(ToString::to_string)
        .chain([
            args.fail_under.to_string(),
            "--lcov".to_owned(),
            "--output-path".to_owned(),
            args.lcov.display().to_string(),
        ])
        .collect()
}

/// Runs the tests under coverage and fails under the bound.
pub fn coverage(root: &Path, args: &CoverageArgs) -> Result<()> {
    path::which("cargo-llvm-cov")
        .context("install cargo-llvm-cov: `cargo install cargo-llvm-cov --locked`")?;
    sh::cargo().args(coverage_args(args)).dir(root).echo().run()
}

/// The test runs that the coverage run leaves out.
pub const TEST_REST: &[&[&str]] = &[
    // The tests of xtask hold the repository guards (ADR 0015).
    &["test", "--locked", "--package", "xtask"],
    // The server without its `sqlite` feature.
    &["test", "--package", "san-mateo-server", "--all-targets"],
    // `cargo llvm-cov` with `--all-targets` runs no doctests.
    &["test", "--workspace", "--doc"],
];

/// Runs the tests that the coverage run leaves out.
pub fn test_rest(root: &Path) -> Result<()> {
    TEST_REST.iter().try_for_each(|args| cargo(root, args))
}

/// Runs one example as a user does. Each example checks its result and
/// exits with an error when it is wrong.
pub fn example(root: &Path, example: Example) -> Result<()> {
    let (package, name) = example.target();
    cargo(
        root,
        &["run", "--locked", "--package", package, "--example", name],
    )
}

/// Moves the lock file of the root workspace to the newest compatible
/// dependencies. The weekly CI run does this to find upstream rot.
pub fn update(root: &Path) -> Result<()> {
    cargo(root, &["update"])
}

/// Runs `cargo +toolchain` through the rustup proxy.
///
/// `cargo run` sets `RUSTUP_TOOLCHAIN` for xtask, and it wins over the
/// `+toolchain` argument, so the call removes it.
pub fn cargo_with(root: &Path, toolchain: &str, args: &[&str]) -> Result<()> {
    sh::cmd("cargo")
        .arg(format!("+{toolchain}"))
        .args(args)
        .env_remove("RUSTUP_TOOLCHAIN")
        .dir(root)
        .echo()
        .run()
}

/// The arguments of the MSRV check of the core crates.
pub fn msrv_core_args() -> Vec<&'static str> {
    let mut args = vec!["check", "--locked", "--all-targets"];
    for name in CORE_CRATES {
        args.extend(["--package", name]);
    }
    args.extend(["--features", "san-mateo-server/sqlite"]);
    args
}

/// Checks the core crates with [`MSRV_CORE`] and the workspace with
/// [`MSRV_WORKSPACE`]. Both toolchains must be in rustup. camel 0.72
/// needs Rust 1.96, so san-mateo-camel is in the workspace check only.
pub fn msrv(root: &Path) -> Result<()> {
    cargo_with(root, MSRV_CORE, &msrv_core_args())?;
    cargo_with(
        root,
        MSRV_WORKSPACE,
        &["check", "--workspace", "--all-targets", "--locked"],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coverage_keeps_its_bound_its_report_and_skips_xtask() {
        let args = coverage_args(&CoverageArgs {
            fail_under: 85,
            lcov: PathBuf::from("lcov.info"),
        });
        assert!(args.windows(2).any(|p| p == ["--exclude", "xtask"]));
        assert!(args.windows(2).any(|p| p == ["--fail-under-lines", "85"]));
        assert!(args.windows(2).any(|p| p == ["--output-path", "lcov.info"]));
    }

    #[test]
    fn each_example_target_exists() {
        for example in Example::value_variants() {
            let (package, name) = example.target();
            let dir = crate::repo_root().join("crates").join(package);
            assert!(
                dir.join("examples").join(format!("{name}.rs")).is_file()
                    || dir.join("examples").join(name).is_dir(),
                "{package} has no example {name}"
            );
        }
    }

    #[test]
    fn the_core_msrv_matches_the_workspace_manifest() {
        let manifest = fs::read_string(crate::repo_root().join("Cargo.toml")).unwrap();
        let pinned = MSRV_CORE.trim_end_matches(".0");
        assert!(
            manifest.contains(&format!("rust-version = \"{pinned}\"")),
            "Cargo.toml rust-version is not {pinned}"
        );
    }

    #[test]
    fn the_core_msrv_check_names_each_core_crate() {
        let args = msrv_core_args();
        for name in CORE_CRATES {
            assert!(args.contains(name), "{name}");
        }
    }
}
