//! `cargo xtask python quickstart`: a clean-room run of the quick start in
//! the README of the Python package (`crates/san-mateo-python/README.md`).
//!
//! The run follows the README as a new user does, in an empty directory
//! with a new virtual environment. It reads these blocks:
//!
//! - each `sh` block before the first `## ` heading (the install line),
//! - each `sh` block of the section "Embedded: grants for an agent",
//! - the first `toml` block of that section, written to the file that
//!   the Python block gives to `Settings.load`, when the section has one,
//! - the one `python` block of that section, written to `main.py`.
//!
//! One `sh` session with a clean environment (no `SAN_MATEO_*` variable of
//! the machine) runs the shell blocks in order, then `python main.py`.
//! Each step must exit 0. With `--wheels DIR`, the line
//! `pip install san-mateo` installs the wheel from `DIR`, not from PyPI.
//! This is the only change to the text, and the report shows it. The
//! masked log stays in `target/quickstart/python.log`. Unix only. Port
//! 3003 must be free, because the README uses it.

use std::fmt::Write as _;
use std::fs::File;
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use smop::prelude::*;

use crate::quickstart::{KEPT_VARS, block_output, fenced, marker, mask, section};

/// The README that the run follows.
pub const README: &str = "crates/san-mateo-python/README.md";

/// The heading of the quick start section.
pub const HEADING: &str = "## Embedded: grants for an agent";

/// The install line of the README.
pub const INSTALL: &str = "pip install san-mateo";

/// The port of the README code.
const PORT: u16 = 3003;

/// The longest run. An install from the source builds the Rust crates.
const LIMIT: Duration = Duration::from_secs(30 * 60);

/// The pause between two checks of the session.
const POLL: Duration = Duration::from_millis(250);

/// One step of the run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Commands from a `sh` block.
    Shell(String),
    /// A file that the README shows: the name and the text.
    File(String, String),
    /// `python main.py`, with the text of the `python` block.
    Python(String),
}

/// Returns the file name that `code` gives to `Settings.load`, if any.
pub fn loaded_file(code: &str) -> Option<String> {
    let after = code.split("Settings.load(").nth(1)?;
    let quote = after.chars().next().filter(|c| *c == '"' || *c == '\'')?;
    let rest = &after[1..];
    rest.find(quote).map(|end| rest[..end].to_string())
}

/// Sorts the blocks of `readme` into steps.
pub fn plan(readme: &str) -> Result<Vec<Step>> {
    let intro = readme.find("\n## ").map_or(readme, |at| &readme[..at]);
    let mut steps: Vec<Step> = fenced(intro, "sh").into_iter().map(Step::Shell).collect();
    ensure!(
        steps
            .iter()
            .any(|s| matches!(s, Step::Shell(t) if t.contains(INSTALL))),
        "the README has no `{INSTALL}` line before the first heading"
    );
    let body = section(readme, HEADING)?;
    steps.extend(fenced(body, "sh").into_iter().map(Step::Shell));
    let code = fenced(body, "python");
    ensure!(
        code.len() == 1,
        "want 1 python block in {HEADING:?}, found {}",
        code.len()
    );
    let code = code.into_iter().next().unwrap_or_default();
    if let (Some(name), Some(toml)) = (loaded_file(&code), fenced(body, "toml").into_iter().next())
    {
        steps.push(Step::File(name, toml));
    }
    steps.push(Step::Python(code));
    Ok(steps)
}

/// Replaces the install line with an install from the wheels in `dir`.
/// Gives the number of changed lines.
pub fn local_install(steps: &mut [Step], dir: &Path) -> usize {
    let line = format!(
        "pip install --no-index --find-links '{}' san-mateo",
        dir.display()
    );
    let mut changed = 0;
    for step in steps {
        if let Step::Shell(text) = step {
            let mut out = String::new();
            for l in text.lines() {
                if l.trim() == INSTALL {
                    changed += 1;
                    out.push_str(&line);
                } else {
                    out.push_str(l);
                }
                out.push('\n');
            }
            *text = out;
        }
    }
    changed
}

/// Returns the `sh` script of the run. Each step that runs a command
/// writes its markers. The virtual environment comes first.
pub fn script(python: &str, steps: &[Step]) -> String {
    let mut out = String::new();
    // Writes to a String do not fail.
    let _ = writeln!(out, "'{python}' -m venv venv && . venv/bin/activate");
    for (i, step) in steps.iter().enumerate() {
        let text = match step {
            Step::Shell(text) => text.clone(),
            Step::Python(_) => "python main.py\n".to_string(),
            Step::File(..) => continue,
        };
        let _ = writeln!(
            out,
            "echo {m}_start\n{text}echo {m}_end $?",
            m = marker(i + 1)
        );
    }
    let _ = writeln!(out, "exit 0");
    out
}

/// One finding of the run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// The number of the step, from 1.
    pub step: usize,
    /// `ok` or `FAILED`.
    pub status: &'static str,
    /// What happened.
    pub detail: String,
}

/// Gives one outcome for each step from the log of the session.
pub fn outcomes(steps: &[Step], log: &str) -> Vec<Outcome> {
    steps
        .iter()
        .enumerate()
        .map(|(i, step)| {
            let n = i + 1;
            let what = match step {
                Step::Shell(t) => format!("sh: {}", first_command(t)),
                Step::File(name, _) => format!("write {name}"),
                Step::Python(_) => "python main.py".to_string(),
            };
            let (status, detail) = match step {
                Step::File(..) => ("ok", what),
                _ => match block_output(log, n) {
                    Some((_, exit)) if exit.trim() == "0" => ("ok", what),
                    Some((_, exit)) => ("FAILED", format!("{what}: exit code {}", exit.trim())),
                    None => ("FAILED", format!("{what}: no end")),
                },
            };
            Outcome {
                step: n,
                status,
                detail,
            }
        })
        .collect()
}

/// The first line of `text` that is not a comment.
fn first_command(text: &str) -> &str {
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .unwrap_or("")
}

/// Returns the report of a run as text.
pub fn report(steps: &[Step], outcomes: &[Outcome], minutes: f64, changes: usize) -> String {
    let lines: usize = steps
        .iter()
        .map(|s| match s {
            Step::Shell(t) => t
                .lines()
                .filter(|l| {
                    let l = l.trim();
                    !l.is_empty() && !l.starts_with('#')
                })
                .count(),
            Step::File(..) | Step::Python(_) => 1,
        })
        .sum();
    let failed = outcomes.iter().filter(|o| o.status == "FAILED").count();
    let mut out = String::new();
    let _ = writeln!(out, "python quickstart: {README} {HEADING}");
    for o in outcomes {
        let _ = writeln!(out, "  step {}: {} ({})", o.step, o.status, o.detail);
    }
    let _ = writeln!(
        out,
        "  steps {}, command lines {lines}, failures {failed}, minutes {minutes:.1}",
        steps.len()
    );
    let change = if changes > 0 {
        "`pip install san-mateo` installs the local wheel"
    } else {
        "none"
    };
    let _ = writeln!(out, "  changes to the text: {change}");
    out
}

/// Runs the script in `work` with a clean environment. Gives the log.
fn session(work: &Path, script_text: &str) -> Result<String> {
    let path = work.join("quickstart.sh");
    std::fs::write(&path, script_text)?;
    let log = work.join("session.log");
    let out = File::create(&log)?;
    let mut command = Command::new("sh");
    command.arg(&path).env_clear();
    for name in KEPT_VARS {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    let mut child = command
        .current_dir(work)
        .stdin(Stdio::null())
        .stderr(out.try_clone()?)
        .stdout(out)
        .spawn()
        .context("starting sh")?;
    let end = Instant::now() + LIMIT;
    while child.try_wait()?.is_none() {
        if Instant::now() >= end {
            child.kill().ok();
            child.wait().ok();
            break;
        }
        thread::sleep(POLL);
    }
    Ok(std::fs::read_to_string(&log).unwrap_or_default())
}

/// Runs the Python quick start from a clean environment.
///
/// # Errors
///
/// A step that fails, a README with no quick start, or a used port.
pub fn run(root: &Path, python: &str, wheels: Option<&Path>) -> Result<()> {
    let readme = fs::read_string(root.join(README))?;
    let mut steps = plan(&readme)?;
    let changes = match wheels {
        Some(dir) => {
            let dir = std::fs::canonicalize(root.join(dir))
                .with_context(|| format!("no wheel directory {}", dir.display()))?;
            let n = local_install(&mut steps, &dir);
            ensure!(n > 0, "no `{INSTALL}` line to change");
            n
        }
        None => 0,
    };
    TcpListener::bind(("127.0.0.1", PORT))
        .with_context(|| format!("port {PORT} is in use; the README code uses it"))?;
    let work = fs::temp_dir()?;
    for step in &steps {
        match step {
            Step::File(name, text) => std::fs::write(work.path().join(name), text)?,
            Step::Python(code) => std::fs::write(work.path().join("main.py"), code)?,
            Step::Shell(_) => {}
        }
    }
    let started = Instant::now();
    let log = session(work.path(), &script(python, &steps))?;
    let minutes = started.elapsed().as_secs_f64() / 60.0;
    let found = outcomes(&steps, &log);
    let keep = root.join("target/quickstart");
    std::fs::create_dir_all(&keep)?;
    std::fs::write(keep.join("python.log"), mask(&log))?;
    println!("{}", report(&steps, &found, minutes, changes));
    if found.iter().any(|o| o.status == "FAILED") {
        let lines: Vec<&str> = log.lines().collect();
        let tail = lines[lines.len().saturating_sub(20)..].join("\n");
        bail!(
            "the Python quick start fails. Last lines of the session:\n{}",
            mask(&tail)
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC: &str = "# P\n\n```sh\npip install san-mateo\n```\n\n## Embedded: grants for an agent\n\n```sh\nexport K=1\n```\n\n```toml\n[san_mateo]\n```\n\n```python\nimport san_mateo\n\n\nasync def main() -> None:\n    s = san_mateo.Settings.load(\"agent.toml\")\n```\n\n## Next\n\n```python\nnot this\n```\n";

    #[test]
    fn the_plan_follows_the_readme_in_order() {
        let steps = plan(DOC).unwrap();
        assert_eq!(steps.len(), 4);
        assert_eq!(steps[0], Step::Shell("pip install san-mateo\n".into()));
        assert_eq!(steps[1], Step::Shell("export K=1\n".into()));
        assert_eq!(
            steps[2],
            Step::File("agent.toml".into(), "[san_mateo]\n".into())
        );
        let Step::Python(code) = &steps[3] else {
            panic!("want the python step last");
        };
        assert!(code.contains("\n    s = san_mateo"), "the indent stays");
    }

    #[test]
    fn a_section_with_no_toml_writes_no_file() {
        let doc = DOC.replace("```toml\n[san_mateo]\n```\n\n", "");
        let steps = plan(&doc).unwrap();
        assert!(!steps.iter().any(|s| matches!(s, Step::File(..))));
    }

    #[test]
    fn a_plan_needs_the_install_line_and_one_python_block() {
        assert!(plan(&DOC.replace("pip install san-mateo", "pip install x")).is_err());
        let two = DOC.replace("## Next", "```python\nx\n```\n\n## Next");
        assert!(plan(&two).is_err());
    }

    #[test]
    fn the_loaded_file_is_read_from_the_code() {
        assert_eq!(
            loaded_file("x = Settings.load('a.toml')"),
            Some("a.toml".into())
        );
        assert_eq!(loaded_file("Settings.load(path)"), None);
        assert_eq!(loaded_file("print()"), None);
    }

    #[test]
    fn a_local_install_changes_only_the_install_line() {
        let mut steps = plan(DOC).unwrap();
        assert_eq!(local_install(&mut steps, Path::new("/w")), 1);
        assert_eq!(
            steps[0],
            Step::Shell("pip install --no-index --find-links '/w' san-mateo\n".into())
        );
        assert_eq!(steps[1], Step::Shell("export K=1\n".into()));
    }

    #[test]
    fn the_script_marks_each_command_step() {
        let steps = plan(DOC).unwrap();
        let text = script("python3", &steps);
        assert!(text.starts_with("'python3' -m venv venv && . venv/bin/activate\n"));
        assert!(text.contains(&format!("{}_start\npip install", marker(1))));
        assert!(text.contains(&format!("{}_start\npython main.py\n", marker(4))));
        assert!(!text.contains(&format!("{}_start", marker(3))));
    }

    #[test]
    fn outcomes_need_exit_zero() {
        let steps = plan(DOC).unwrap();
        let log = format!(
            "{a}_start\n{a}_end 0\n{b}_start\n{b}_end 1\n{d}_start\nTraceback\n",
            a = marker(1),
            b = marker(2),
            d = marker(4)
        );
        let found = outcomes(&steps, &log);
        let status: Vec<_> = found.iter().map(|o| o.status).collect();
        assert_eq!(status, ["ok", "FAILED", "ok", "FAILED"]);
        assert!(found[1].detail.contains("exit code 1"));
        assert!(found[3].detail.contains("no end"));
    }

    #[test]
    fn the_package_readme_has_a_plan() {
        let readme = fs::read_string(crate::repo_root().join(README)).unwrap();
        let steps = plan(&readme).unwrap();
        assert!(matches!(steps.last(), Some(Step::Python(_))));
    }
}
