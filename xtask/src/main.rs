//! `cargo xtask`: the automation entry point of San Mateo.
//!
//! Each step that CI runs and each repeatable local task runs through this
//! binary. The alias in `.cargo/config.toml` maps `cargo xtask <command>` to
//! `cargo run -p xtask -- <command>`. `docs/xtask.md` lists each command.
//! Do not add a shell or Python script for a repeatable task: add a command
//! here (ADR 0015).

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use smop::prelude::*;

mod bench;
mod camel;
mod changelog;
mod ci_cache;
mod deps;
mod embed;
mod http1;
mod ledger;
mod nango;
mod python;
mod python_quickstart;
mod quickstart;
mod release;
mod repo;
mod rerun;
mod smoke;
mod steps;
mod verus;
mod wasm;
mod workers;
mod workflow;

/// Repository automation for San Mateo.
#[derive(Debug, Parser)]
#[command(name = "xtask", about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// The commands of `cargo xtask`.
#[derive(Debug, Subcommand)]
enum Command {
    /// Check the format of every crate.
    Fmt,
    /// Run clippy on every target with all features and warnings denied.
    Clippy,
    /// Run every test of the workspace.
    Test,
    /// Count the instructions and heap allocations of one call of a
    /// workload, with valgrind callgrind and DHAT.
    Bench(bench::Args),
    /// Count the third-party packages and the duplicate crates of each
    /// build profile. With `--check`, fail over the ceilings.
    Deps(deps::Args),
    /// Count how often the CI jobs found their cache, and replay the same
    /// jobs with other save rules. Needs `gh`.
    CiCache(ci_cache::Args),
    /// Run fmt, clippy and test, in that order. The pre-commit hook runs
    /// this command.
    PreCommit,
    /// Build the `autumn_app` example, boot it in the dev and prod
    /// profiles and check it over HTTP. Then stop it with SIGTERM.
    SmokeAutumnApp,
    /// Run two `harvest_workflow` examples at the same time on one
    /// database. Both must pass. Needs `DATABASE_URL`.
    HarvestWorkflowTwice,
    /// Follow the README section "Quick start: the server" in a clean
    /// environment and check each step. Needs port 3003.
    Quickstart,
    /// Follow the README section "Embed the core" in a new cargo project,
    /// run the app and ask it. Needs port 3003.
    QuickstartEmbed(embed::Args),
    /// Follow the README section "autumn-web" in a new cargo project, run
    /// the app and ask it. Needs port 3000.
    QuickstartAutumn(embed::Args),
    /// Check the lock file and the crate versions of the harvest-camel
    /// example workspace.
    #[command(subcommand)]
    Camel(camel::Check),
    /// Download the full Nango catalog at the pinned commit for the AC1
    /// parse test.
    NangoCatalog(nango::Args),
    /// Build Verus at the pinned commit and verify `verus/policy.rs`.
    Verus(verus::Args),
    /// Profile the database work of the background tick and of
    /// `GET /sync/status` on SQLite and Postgres, at three fixture sizes.
    Ledger(ledger::Args),
    /// Move the entries of `changelog.d` to `CHANGELOG.md`, before a
    /// release.
    Changelog,
    /// Tag a release commit, draft its GitHub release and publish the
    /// crates. A manual local command: it refuses to run in CI.
    Release(release::Args),
    /// Build and test the Python wheel, or upload it to PyPI by hand.
    #[command(subcommand)]
    Python(python::Command),
    /// Lint the core for `wasm32-unknown-unknown` with the portable
    /// features, then test both signature backends (ADR 0028).
    Wasm,
    /// Build the `workers` example and run it under `wrangler dev`: the
    /// store conformance suite in a Durable Object, an API check and a
    /// restart (ADR 0029). Needs node and worker-build.
    Workers,
    /// Build one test target and run it many times on the same build.
    /// Print the failure rate and the failure signatures.
    Rerun(rerun::Args),
    /// Build the docs with warnings denied.
    Doc,
    /// Run the tests with coverage and fail under 85 % of the lines.
    Coverage,
    /// Run the xtask tests: the repository guards.
    SelfCheck,
    /// Run the server tests without the sqlite feature.
    ServerTest,
    /// Run the doc tests.
    Doctest,
    /// Move to the newest compatible dependencies (`cargo update`).
    LatestDeps,
    /// Run the `embedded` example.
    ExampleEmbedded,
    /// Run the `desktop` example.
    ExampleDesktop,
    /// Run the `harvest_workflow` example. Needs `DATABASE_URL`.
    ExampleHarvestWorkflow,
    /// Install the pinned `worker-build` for `cargo xtask workers`.
    WorkersSetup,
    /// Check the format of the `workers` example.
    WorkersFmt,
    /// Check the core crates with Rust 1.89.
    MsrvCore,
    /// Check the workspace with Rust 1.97.
    Msrv,
}

/// The repository root: the parent of this crate's manifest directory.
pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

fn cargo(args: &[&str]) -> Result<()> {
    sh::cargo().args(args).dir(repo_root()).echo().run()
}

/// The arguments of the format check.
const FMT: &[&str] = &["fmt", "--all", "--check"];

/// The arguments of the clippy run.
const CLIPPY: &[&str] = &[
    "clippy",
    "--workspace",
    "--all-targets",
    "--all-features",
    "--",
    "-D",
    "warnings",
];

/// The arguments of the test run. The `agent` feature turns on the grant
/// tool tests of san-mateo-harvest. The `wasm-functions` feature turns on
/// the WASM function tests of san-mateo (ADR 0032). The `schemars` feature
/// turns on the tests of the settings schema (ADR 0017).
const TEST: &[&str] = &[
    "test",
    "--workspace",
    "--features",
    "san-mateo-harvest/agent,san-mateo/wasm-functions,san-mateo/schemars",
];

fn run(command: Command) -> Result<()> {
    let root = repo_root();
    match command {
        Command::Fmt => cargo(FMT),
        Command::Clippy => cargo(CLIPPY),
        Command::Test => cargo(TEST),
        Command::Bench(args) => bench::run(&root, &args),
        Command::Deps(args) => deps::run(&root, &args),
        Command::CiCache(args) => ci_cache::run(&root, &args),
        Command::PreCommit => {
            cargo(FMT)?;
            cargo(CLIPPY)?;
            cargo(TEST)
        }
        Command::SmokeAutumnApp => smoke::run(&root),
        Command::HarvestWorkflowTwice => workflow::run_twice(&root),
        Command::Quickstart => quickstart::run(&root),
        Command::QuickstartEmbed(args) => embed::run(&root, &embed::EMBED, &args),
        Command::QuickstartAutumn(args) => embed::run(&root, &embed::AUTUMN, &args),
        Command::Camel(check) => camel::run(&root, check),
        Command::NangoCatalog(args) => nango::run(&args),
        Command::Verus(args) => verus::run(&root, &args),
        Command::Ledger(args) => ledger::run(&root, &args),
        Command::Changelog => changelog::run(&root),
        Command::Release(args) => release::run(&root, &args),
        Command::Python(command) => python::run(&root, command),
        Command::Wasm => wasm::run(),
        Command::Workers => workers::run(&root),
        Command::Rerun(args) => rerun::run(&root, &args),
        Command::Doc => steps::DOC.run(&root),
        Command::Coverage => steps::COVERAGE.run(&root),
        Command::SelfCheck => steps::SELF_CHECK.run(&root),
        Command::ServerTest => steps::SERVER_TEST.run(&root),
        Command::Doctest => steps::DOCTEST.run(&root),
        Command::LatestDeps => steps::LATEST_DEPS.run(&root),
        Command::ExampleEmbedded => steps::EXAMPLE_EMBEDDED.run(&root),
        Command::ExampleDesktop => steps::EXAMPLE_DESKTOP.run(&root),
        Command::ExampleHarvestWorkflow => steps::EXAMPLE_HARVEST_WORKFLOW.run(&root),
        Command::WorkersSetup => steps::WORKERS_SETUP.run(&root),
        Command::WorkersFmt => steps::WORKERS_FMT.run(&root),
        Command::MsrvCore => steps::MSRV_CORE.run(&root),
        Command::Msrv => steps::MSRV.run(&root),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli.command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cli_is_valid() {
        use smop::cli::clap::CommandFactory;
        Cli::command().debug_assert();
    }

    /// Each row of `docs/xtask.md` that shows the cargo command line of a
    /// command must show the line that the command runs. A reader copies
    /// the line to run one CI step by hand.
    #[test]
    fn the_xtask_doc_shows_each_command_line() {
        let doc = fs::read_string(repo_root().join("docs/xtask.md")).unwrap();
        let plain = |args: &[&str]| format!("cargo {}", args.join(" "));
        let rows = [
            ("fmt", plain(FMT)),
            ("clippy", plain(CLIPPY)),
            ("test", plain(TEST)),
            ("doc", steps::DOC.line()),
            ("coverage", steps::COVERAGE.line()),
            ("self-check", steps::SELF_CHECK.line()),
            ("server-test", steps::SERVER_TEST.line()),
            ("doctest", steps::DOCTEST.line()),
            ("latest-deps", steps::LATEST_DEPS.line()),
            ("example-embedded", steps::EXAMPLE_EMBEDDED.line()),
            ("example-desktop", steps::EXAMPLE_DESKTOP.line()),
            (
                "example-harvest-workflow",
                steps::EXAMPLE_HARVEST_WORKFLOW.line(),
            ),
            ("workers-setup", steps::WORKERS_SETUP.line()),
            ("workers-fmt", steps::WORKERS_FMT.line()),
            ("msrv", steps::MSRV.line()),
        ];
        for (name, line) in rows {
            assert!(
                doc.contains(&format!("| `cargo xtask {name}` | `{line}`")),
                "docs/xtask.md: the row of {name} must show `{line}`"
            );
        }
    }

    #[test]
    fn the_pre_commit_gate_matches_ci() {
        let ci = fs::read_string(repo_root().join(".github/workflows/ci.yml")).unwrap();
        assert!(ci.contains("cargo xtask fmt"));
        assert!(ci.contains("cargo xtask clippy"));
        assert_eq!(CLIPPY.join(" ").matches("-D warnings").count(), 1);
    }
}
