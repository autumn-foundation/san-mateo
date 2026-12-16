//! `cargo xtask deps`: the dependency ledger.
//!
//! The command reads the resolved graph of `Cargo.lock` with `cargo tree`
//! for each build profile that a user compiles. For each profile it counts
//! the third-party packages and the crates that are in the graph at more
//! than one version. It needs no tool other than cargo.
//!
//! With `--check`, the command fails when a profile has more duplicate
//! crates than its ceiling in [`PROFILES`]. A change that adds a duplicate
//! must raise the ceiling in the same commit, so a reviewer sees it. A
//! change that removes one lowers the ceiling.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use smop::prelude::*;

/// The arguments of `cargo xtask deps`.
#[derive(Debug, clap::Args)]
pub struct Args {
    /// Fail when a profile has more duplicate crates than its ceiling.
    #[arg(long)]
    pub check: bool,
}

/// One build of the workspace that a user compiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Profile {
    /// The name in the report.
    pub name: &'static str,
    /// The `cargo tree` arguments that select the build.
    pub args: &'static [&'static str],
    /// The most crates that can be in the graph at more than one version.
    pub max_duplicates: usize,
}

/// The profiles of the ledger.
pub const PROFILES: &[Profile] = &[
    // The crates.io core with its default features (`native`).
    Profile {
        name: "core",
        args: &["-p", "san-mateo"],
        max_duplicates: 4,
    },
    // The portable core of a Worker (ADR 0028).
    Profile {
        name: "core-wasm",
        args: &[
            "-p",
            "san-mateo",
            "--no-default-features",
            "--features",
            "rustcrypto",
            "--target",
            crate::wasm::TARGET,
        ],
        max_duplicates: 7,
    },
    // The `san-mateo` binary with both stores.
    Profile {
        name: "server",
        args: &["-p", "san-mateo-server", "--features", "sqlite"],
        max_duplicates: 13,
    },
    // Every crate with every feature: the build of `cargo xtask clippy`.
    // autumn-web 0.12 uses croner 4 and autumn-harvest 0.12 uses croner 5.
    // Both come from upstream releases, so the workspace has two copies.
    Profile {
        name: "workspace",
        args: &["--workspace", "--all-features"],
        max_duplicates: 43,
    },
];

/// The facts of one profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ledger {
    /// The third-party packages, as `name version`.
    pub packages: BTreeSet<(String, String)>,
    /// The crates at more than one version, with their versions.
    pub duplicates: BTreeMap<String, Vec<String>>,
}

/// The `cargo tree` arguments of `profile`: normal and build edges, one
/// package on each line, no indent.
pub fn tree_args(profile: &Profile) -> Vec<&'static str> {
    let mut args = vec![
        "tree",
        "--locked",
        "-e",
        "normal,build",
        "--prefix",
        "none",
        "--format",
        "{p}",
    ];
    args.extend_from_slice(profile.args);
    args
}

/// Reads the output of `cargo tree --prefix none --format {p}`.
///
/// A line is `name vX.Y.Z`, with an optional source in parentheses and
/// an optional `(*)` or `(proc-macro)` mark. A package from a local path is
/// a workspace member, and the ledger does not count it.
pub fn parse(tree: &str) -> Ledger {
    let packages: BTreeSet<(String, String)> = tree
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let name = words.next()?;
            let version = words.next()?.strip_prefix('v')?;
            let local = words.any(|w| w.starts_with("(/") || w.starts_with("(file:"));
            (!local).then(|| (name.to_owned(), version.to_owned()))
        })
        .collect();
    let mut versions: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, version) in &packages {
        versions
            .entry(name.clone())
            .or_default()
            .push(version.clone());
    }
    versions.retain(|_, v| v.len() > 1);
    Ledger {
        packages,
        duplicates: versions,
    }
}

/// Builds the ledger of `profile` in `root`.
fn ledger(root: &Path, profile: &Profile) -> Result<Ledger> {
    let tree = sh::cargo()
        .args(tree_args(profile))
        .dir(root)
        .output()
        .with_context(|| format!("cargo tree failed for profile {}", profile.name))?;
    Ok(parse(&tree))
}

/// Writes the report of one profile to stdout.
fn report(profile: &Profile, ledger: &Ledger) {
    println!(
        "{}: {} packages, {} duplicate crates (ceiling {})",
        profile.name,
        ledger.packages.len(),
        ledger.duplicates.len(),
        profile.max_duplicates
    );
    for (name, versions) in &ledger.duplicates {
        println!("  {name} {}", versions.join(", "));
    }
}

/// Runs `cargo xtask deps`.
pub fn run(root: &Path, args: &Args) -> Result<()> {
    let mut over = Vec::new();
    for profile in PROFILES {
        let ledger = ledger(root, profile)?;
        report(profile, &ledger);
        if ledger.duplicates.len() > profile.max_duplicates {
            over.push(format!(
                "{} has {} duplicate crates, ceiling {}",
                profile.name,
                ledger.duplicates.len(),
                profile.max_duplicates
            ));
        }
    }
    if args.check && !over.is_empty() {
        bail!(
            "{}. Remove the duplicate, or raise the ceiling in xtask/src/deps.rs with the reason",
            over.join("; ")
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TREE: &str = "\
san-mateo v0.2.0 (/repo/crates/san-mateo)
sha2 v0.10.9
digest v0.10.7
sha2 v0.11.1
digest v0.11.3
digest v0.11.3 (*)
serde_derive v1.0.229 (proc-macro)
autumn-harvest v0.11.0 (https://github.com/autumn-foundation/autumn-harvest?rev=7ef2fb6#7ef2fb6e)

";

    #[test]
    fn parse_counts_third_party_packages_once() {
        let ledger = parse(TREE);
        let names: Vec<_> = ledger.packages.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            [
                "autumn-harvest",
                "digest",
                "digest",
                "serde_derive",
                "sha2",
                "sha2"
            ]
        );
    }

    #[test]
    fn parse_lists_each_crate_at_two_versions() {
        let ledger = parse(TREE);
        assert_eq!(ledger.duplicates.len(), 2);
        assert_eq!(ledger.duplicates["sha2"], ["0.10.9", "0.11.1"]);
        assert_eq!(ledger.duplicates["digest"], ["0.10.7", "0.11.3"]);
    }

    #[test]
    fn parse_skips_workspace_members_and_blank_lines() {
        let ledger = parse("san-mateo v0.2.0 (/repo/crates/san-mateo)\n\n");
        assert!(ledger.packages.is_empty());
        assert!(ledger.duplicates.is_empty());
    }

    #[test]
    fn tree_args_are_locked_and_skip_dev_edges() {
        for profile in PROFILES {
            let args = tree_args(profile);
            assert!(args.contains(&"--locked"), "{}", profile.name);
            let edges = args.iter().position(|a| *a == "-e").unwrap();
            assert_eq!(args[edges + 1], "normal,build");
        }
    }

    #[test]
    fn the_ci_runs_the_ledger_check() {
        let ci = fs::read_string(crate::repo_root().join(".github/workflows/ci.yml")).unwrap();
        assert!(ci.contains("run: cargo xtask deps --check"));
    }
}
