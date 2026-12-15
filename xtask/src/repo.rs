//! Guards of the repository layout. They run as the tests of this crate.
//!
//! - CI runs no shell or Python script. A repeatable task is a command of
//!   `cargo xtask` (ADR 0015).
//! - Each `run:` step of a workflow is one `cargo xtask` command, and the
//!   command exists. The workflows hold no other logic.
//! - CI has no release or publish path. A release is a manual local
//!   command, `cargo xtask release`.

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use smop::prelude::*;

    use crate::repo_root;

    /// Extensions of script files that the repository must not hold.
    const SCRIPT_EXTENSIONS: &[&str] = &["sh", "bash", "py"];

    /// Directories whose `.py` files are the Python package of the
    /// bindings and its tests, not tool scripts (ADR 0019).
    const PYTHON_PACKAGE_DIRS: &[&str] = &[
        "crates/san-mateo-python/python/",
        "crates/san-mateo-python/tests/",
    ];

    /// Text that a workflow may hold although it names Python: the xtask
    /// command of the wheel and the action that installs an interpreter.
    const ALLOWED_IN_CI: &[&str] = &[
        "cargo xtask python",
        "actions/setup-python",
        "python-version",
    ];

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
        "maturin",
        "twine",
        "PYPI",
        "pypi",
        "id-token: write",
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
            .filter(|p| !is_python_package(p))
            .collect();
        assert!(scripts.is_empty(), "add a cargo xtask command: {scripts:?}");
    }

    /// Whether `path` is a file of the Python package or its tests.
    fn is_python_package(path: &Path) -> bool {
        let text = path.to_string_lossy().replace('\\', "/");
        PYTHON_PACKAGE_DIRS.iter().any(|d| text.starts_with(d))
            && path.extension().is_some_and(|e| e == "py")
    }

    #[test]
    fn only_the_python_package_may_hold_py_files() {
        assert!(is_python_package(Path::new(
            "crates/san-mateo-python/python/san_mateo/__init__.py"
        )));
        assert!(is_python_package(Path::new(
            "crates/san-mateo-python/tests/test_grants.py"
        )));
        assert!(!is_python_package(Path::new("scripts/release.py")));
        assert!(!is_python_package(Path::new(
            "crates/san-mateo-python/build.sh"
        )));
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
                let line = ALLOWED_IN_CI
                    .iter()
                    .fold(line.to_owned(), |l, ok| l.replace(ok, ""));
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

    /// The `cargo xtask` command of a `run:` line, or `None` for another
    /// line.
    fn run_value(line: &str) -> Option<&str> {
        let step = line.trim_start().trim_start_matches("- ");
        step.strip_prefix("run:")
            .map(|v| v.trim().trim_matches('"'))
    }

    /// Checks that `value` names a command of the xtask CLI. Gives the
    /// fault, or `None`.
    fn xtask_fault(value: &str) -> Option<String> {
        use smop::cli::clap::CommandFactory;
        let Some(rest) = value.strip_prefix("cargo xtask ") else {
            return Some(format!("`{value}` is not one `cargo xtask` command"));
        };
        if ["&&", "||", ";", "|", "$("]
            .iter()
            .any(|op| rest.contains(op))
        {
            return Some(format!("`{value}` holds more than one command"));
        }
        let cli = crate::Cli::command();
        let mut words = rest.split_whitespace();
        let name = words.next().unwrap_or_default();
        let Some(command) = cli.find_subcommand(name) else {
            return Some(format!("`cargo xtask {name}` does not exist"));
        };
        if command.has_subcommands() {
            let sub = words.next().unwrap_or_default();
            if command.find_subcommand(sub).is_none() {
                return Some(format!("`cargo xtask {name} {sub}` does not exist"));
            }
        }
        None
    }

    #[test]
    fn the_run_guard_finds_each_fault() {
        assert_eq!(xtask_fault("cargo xtask fmt"), None);
        assert_eq!(xtask_fault("cargo xtask camel msrv"), None);
        assert_eq!(xtask_fault("cargo xtask python wheel --sdist"), None);
        assert!(xtask_fault("cargo test --workspace").is_some());
        assert!(xtask_fault("cargo xtask nothing").is_some());
        assert!(xtask_fault("cargo xtask camel nothing").is_some());
        assert!(xtask_fault("cargo xtask fmt && rm -rf x").is_some());
        assert_eq!(
            run_value("      - run: cargo xtask doc"),
            Some("cargo xtask doc")
        );
        assert_eq!(run_value("        name: x"), None);
    }

    #[test]
    fn each_run_step_is_one_xtask_command() {
        for (path, text) in workflows() {
            for value in text.lines().filter_map(run_value) {
                if let Some(fault) = xtask_fault(value) {
                    panic!("{}: {fault}", path.display());
                }
            }
        }
    }

    /// Two ADR files with one number make each "ADR NNNN" reference
    /// ambiguous. Parallel branches can each take the next free number.
    #[test]
    fn each_adr_has_its_own_number() {
        let mut seen = std::collections::BTreeMap::new();
        for entry in std::fs::read_dir(repo_root().join("docs/adr")).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            let Some(number) = name
                .get(..4)
                .filter(|n| n.bytes().all(|b| b.is_ascii_digit()))
            else {
                continue;
            };
            if let Some(other) = seen.insert(number.to_owned(), name.clone()) {
                panic!(
                    "docs/adr: {other} and {name} have the same number; take the next free number"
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
