//! Guards of the repository layout. They run as the tests of this crate.
//!
//! - CI runs no shell or Python script. A repeatable task is a command of
//!   `cargo xtask` (ADR 0015).
//! - CI has no release or publish path. A release is a manual local
//!   command, `cargo xtask release`.

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use smop::prelude::*;

    use crate::repo_root;

    /// Extensions of script files that the repository must not hold.
    const SCRIPT_EXTENSIONS: &[&str] = &["sh", "bash", "py"];

    /// Text that a workflow must not hold: a script run, a release step or
    /// a publish token.
    const FORBIDDEN_IN_CI: &[&str] = &[
        "python",
        "pip ",
        "bash ",
        "shellcheck",
        "scripts/",
        "cargo publish",
        "xtask release",
        "gh release",
        "CARGO_REGISTRY_TOKEN",
        "secrets.",
        "contents: write",
    ];

    fn tracked_files() -> Vec<PathBuf> {
        sh::cmd("git")
            .args(["ls-files"])
            .dir(repo_root())
            .quiet()
            .output_lines()
            .unwrap()
            .into_iter()
            .map(PathBuf::from)
            .collect()
    }

    fn workflows() -> Vec<(PathBuf, String)> {
        tracked_files()
            .into_iter()
            .filter(|p| p.starts_with(".github/workflows"))
            .map(|p| {
                let text = fs::read_string(repo_root().join(&p)).unwrap();
                (p, text)
            })
            .collect()
    }

    #[test]
    fn the_repository_holds_no_script_files() {
        let scripts: Vec<PathBuf> = tracked_files()
            .into_iter()
            .filter(|p| {
                p.extension()
                    .is_some_and(|e| SCRIPT_EXTENSIONS.iter().any(|s| e == *s))
            })
            .collect();
        assert!(scripts.is_empty(), "add a cargo xtask command: {scripts:?}");
    }

    #[test]
    fn each_git_hook_only_calls_xtask() {
        for path in tracked_files()
            .into_iter()
            .filter(|p| p.starts_with(".githooks"))
        {
            let text = fs::read_string(repo_root().join(&path)).unwrap();
            let commands: Vec<&str> = text
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .collect();
            assert_eq!(commands.len(), 1, "{}: {commands:?}", path.display());
            assert!(
                commands[0].starts_with("exec cargo xtask "),
                "{}: {}",
                path.display(),
                commands[0]
            );
        }
    }

    #[test]
    fn ci_runs_no_script_and_has_no_release_path() {
        let found = workflows();
        assert!(!found.is_empty());
        for (path, text) in found {
            for line in text.lines().filter(|l| !l.trim_start().starts_with('#')) {
                for bad in FORBIDDEN_IN_CI {
                    assert!(
                        !line.contains(bad),
                        "{}: `{bad}` in `{}`",
                        path.display(),
                        line.trim()
                    );
                }
            }
        }
    }

    #[test]
    fn each_multi_line_run_step_is_gone() {
        for (path, text) in workflows() {
            for line in text.lines() {
                let step = line.trim_start().trim_start_matches("- ");
                assert!(
                    !(step.starts_with("run: |") || step.starts_with("run: >")),
                    "{}: move the script to cargo xtask",
                    path.display()
                );
            }
        }
    }

    #[test]
    fn the_xtask_doc_lists_each_command() {
        use smop::cli::clap::CommandFactory;
        let doc = fs::read_string(repo_root().join("docs/xtask.md")).unwrap();
        let cli = crate::Cli::command();
        for command in cli.get_subcommands() {
            let name = command.get_name();
            if name == "help" {
                continue;
            }
            assert!(
                doc.contains(&format!("`cargo xtask {name}")),
                "docs/xtask.md does not list {name}"
            );
        }
        assert!(Path::new(&repo_root().join(".cargo/config.toml")).is_file());
    }
}
