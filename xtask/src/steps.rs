//! One-command CI steps. Each step is a cargo command with fixed
//! arguments, so the workflow holds only `cargo xtask <step>`.

use std::path::Path;

use smop::prelude::*;

/// A cargo command with fixed arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step {
    /// The rustup toolchain, or `None` for the toolchain of this cargo.
    pub toolchain: Option<&'static str>,
    /// The environment variables of the command.
    pub env: &'static [(&'static str, &'static str)],
    /// The arguments after `cargo`.
    pub args: &'static [&'static str],
}

impl Step {
    const fn cargo(args: &'static [&'static str]) -> Self {
        Self {
            toolchain: None,
            env: &[],
            args,
        }
    }

    /// The command line, as a user types it.
    #[cfg(test)]
    pub fn line(&self) -> String {
        let env = self.env.iter().fold(String::new(), |mut out, (k, v)| {
            out.push_str(k);
            out.push_str("='");
            out.push_str(v);
            out.push_str("' ");
            out
        });
        let toolchain = self.toolchain.map(|t| format!("+{t} ")).unwrap_or_default();
        format!("{env}cargo {toolchain}{}", self.args.join(" "))
    }

    /// Runs the command in `root`.
    pub fn run(&self, root: &Path) -> Result<()> {
        // `rustup run` picks the toolchain and installs it when it is
        // missing. `RUSTUP_TOOLCHAIN` of the outer cargo must not pick it.
        let cmd = self.toolchain.map_or_else(sh::cargo, |toolchain| {
            sh::cmd("rustup")
                .args(["run", "--install", toolchain, "cargo"])
                .env_remove("RUSTUP_TOOLCHAIN")
        });
        self.env
            .iter()
            .fold(cmd.args(self.args).dir(root).echo(), |cmd, (key, value)| {
                cmd.env(key, value)
            })
            .run()
    }
}

/// `cargo xtask doc`: the docs build with no warnings.
pub const DOC: Step = Step {
    toolchain: None,
    env: &[("RUSTDOCFLAGS", "-D warnings")],
    args: &["doc", "--workspace", "--no-deps", "--lib", "--examples"],
};

/// `cargo xtask coverage`: the tests with coverage, 85 % of the lines.
/// xtask drives tools, so the bound leaves it out.
pub const COVERAGE: Step = Step::cargo(&[
    "llvm-cov",
    "--workspace",
    "--exclude",
    "xtask",
    "--all-targets",
    "--features",
    "san-mateo-server/sqlite,san-mateo-harvest/agent,san-mateo/schemars",
    "--fail-under-lines",
    "85",
    "--lcov",
    "--output-path",
    "lcov.info",
]);

/// `cargo xtask self-check`: the xtask tests, which hold the repository
/// guards (ADR 0015).
pub const SELF_CHECK: Step = Step::cargo(&["test", "--locked", "-p", "xtask"]);

/// `cargo xtask server-test`: the server tests without the sqlite feature.
pub const SERVER_TEST: Step = Step::cargo(&["test", "-p", "san-mateo-server", "--all-targets"]);

/// `cargo xtask doctest`: the doc tests.
pub const DOCTEST: Step = Step::cargo(&["test", "--workspace", "--doc"]);

/// `cargo xtask latest-deps`: the newest compatible dependencies.
pub const LATEST_DEPS: Step = Step::cargo(&["update"]);

/// `cargo xtask example-embedded`.
pub const EXAMPLE_EMBEDDED: Step = Step::cargo(&[
    "run",
    "--locked",
    "-p",
    "san-mateo",
    "--example",
    "embedded",
]);

/// `cargo xtask example-desktop`.
pub const EXAMPLE_DESKTOP: Step = Step::cargo(&[
    "run",
    "--locked",
    "-p",
    "san-mateo-sqlite",
    "--example",
    "desktop",
]);

/// `cargo xtask example-harvest-workflow`. Needs `DATABASE_URL`.
pub const EXAMPLE_HARVEST_WORKFLOW: Step = Step::cargo(&[
    "run",
    "--locked",
    "-p",
    "san-mateo-harvest",
    "--example",
    "harvest_workflow",
]);

/// `cargo xtask workers-setup`: installs the pinned `worker-build`.
pub const WORKERS_SETUP: Step =
    Step::cargo(&["install", "worker-build", "--locked", "--version", "0.9.0"]);

/// `cargo xtask workers-fmt`: the format of the `workers` example.
pub const WORKERS_FMT: Step = Step::cargo(&[
    "fmt",
    "--manifest-path",
    "examples/workers/Cargo.toml",
    "--check",
]);

/// `cargo xtask msrv-core`: the core crates keep Rust 1.89.
pub const MSRV_CORE: Step = Step {
    toolchain: Some("1.89.0"),
    env: &[],
    args: &[
        "check",
        "--locked",
        "--all-targets",
        "-p",
        "san-mateo",
        "-p",
        "san-mateo-postgres",
        "-p",
        "san-mateo-sqlite",
        "-p",
        "san-mateo-server",
        "--features",
        "san-mateo-server/sqlite,san-mateo/schemars",
    ],
};

/// `cargo xtask msrv`: autumn-web 0.11 and autumn-harvest 0.11 need Rust
/// 1.97, so the workspace needs it too.
pub const MSRV: Step = Step {
    toolchain: Some("1.97.0"),
    env: &[],
    args: &["check", "--workspace", "--all-targets", "--locked"],
};

/// `cargo xtask camel latest-deps`.
pub const CAMEL_LATEST_DEPS: Step = Step::cargo(&[
    "update",
    "--manifest-path",
    "examples/harvest-camel/Cargo.toml",
]);

/// `cargo xtask camel fmt`.
pub const CAMEL_FMT: Step = Step::cargo(&[
    "fmt",
    "--manifest-path",
    "examples/harvest-camel/Cargo.toml",
    "--check",
]);

/// `cargo xtask camel clippy`.
pub const CAMEL_CLIPPY: Step = Step::cargo(&[
    "clippy",
    "--locked",
    "--manifest-path",
    "examples/harvest-camel/Cargo.toml",
    "--all-targets",
    "--",
    "-D",
    "warnings",
]);

/// `cargo xtask camel test`. Needs `SAN_MATEO_TEST_DATABASE_URL`.
pub const CAMEL_TEST: Step = Step::cargo(&[
    "test",
    "--locked",
    "--manifest-path",
    "examples/harvest-camel/Cargo.toml",
]);

/// `cargo xtask camel run`: the `harvest_camel` example. Needs
/// `DATABASE_URL`.
pub const CAMEL_RUN: Step = Step::cargo(&[
    "run",
    "--locked",
    "--manifest-path",
    "examples/harvest-camel/Cargo.toml",
]);

/// `cargo xtask camel msrv`: the example keeps Rust 1.97.
pub const CAMEL_MSRV: Step = Step {
    toolchain: Some("1.97.0"),
    env: &[],
    args: &[
        "check",
        "--locked",
        "--manifest-path",
        "examples/harvest-camel/Cargo.toml",
        "--all-targets",
    ],
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_shows_the_env_and_the_toolchain() {
        assert_eq!(
            DOC.line(),
            "RUSTDOCFLAGS='-D warnings' cargo doc --workspace --no-deps --lib --examples"
        );
        assert_eq!(
            CAMEL_MSRV.line(),
            "cargo +1.97.0 check --locked --manifest-path examples/harvest-camel/Cargo.toml --all-targets"
        );
    }

    #[test]
    fn the_steps_keep_the_examples_and_the_msrv() {
        assert_eq!(
            EXAMPLE_EMBEDDED.line(),
            "cargo run --locked -p san-mateo --example embedded"
        );
        assert_eq!(
            EXAMPLE_DESKTOP.line(),
            "cargo run --locked -p san-mateo-sqlite --example desktop"
        );
        assert_eq!(
            EXAMPLE_HARVEST_WORKFLOW.line(),
            "cargo run --locked -p san-mateo-harvest --example harvest_workflow"
        );
        assert_eq!(
            CAMEL_RUN.line(),
            "cargo run --locked --manifest-path examples/harvest-camel/Cargo.toml"
        );
        assert_eq!(MSRV_CORE.toolchain, Some("1.89.0"));
        assert_eq!(MSRV.toolchain, Some("1.97.0"));
        assert!(COVERAGE.args.contains(&"--fail-under-lines"));
    }
}
