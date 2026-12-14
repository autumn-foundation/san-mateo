//! `cargo xtask rerun`: the same-commit rerun protocol.
//!
//! The command builds one test target one time, then runs the same
//! executable `--runs` times. A test that both passes and fails on the same
//! build is flaky, and its failure rate is a number. The command groups the
//! failures by signature: the test, the panic location and the first line of
//! the panic message. It exits with an error when one run or more failed.
//!
//! The command does not retry. Each run counts.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use smop::prelude::*;

/// Arguments of `cargo xtask rerun`.
#[derive(Debug, clap::Args)]
pub struct Args {
    /// The package of the test target.
    #[arg(short = 'p', long)]
    package: String,
    /// The integration test target (a file in `tests/`). Without it, the
    /// command runs the unit tests of the library.
    #[arg(long)]
    test: Option<String>,
    /// The features to build the target with.
    #[arg(long)]
    features: Option<String>,
    /// The number of runs on the same build.
    #[arg(long, default_value_t = 20)]
    runs: u32,
    /// The test name filter, as `cargo test` takes it.
    filter: Option<String>,
}

/// One failure signature: the test and the first panic of that test.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Signature {
    /// The name of the test.
    pub test: String,
    /// `file:line:column` of the panic, or empty when the output has none.
    pub location: String,
    /// The first line of the panic message, or empty.
    pub message: String,
}

/// Reads the failure signatures from the stdout of one libtest run.
///
/// libtest prints `---- NAME stdout ----` and then the output of the
/// failed test, with `thread 'NAME' (ID) panicked at FILE:LINE:COL:` and the
/// message on the next line. A test with no panic line (for example, a
/// test that returns `Err`) has an empty location and message.
#[must_use]
pub fn signatures(stdout: &str) -> Vec<Signature> {
    let mut out = Vec::new();
    let mut lines = stdout.lines().peekable();
    while let Some(line) = lines.next() {
        let Some(test) = line
            .strip_prefix("---- ")
            .and_then(|rest| rest.strip_suffix(" stdout ----"))
        else {
            continue;
        };
        let mut sig = Signature {
            test: test.to_owned(),
            location: String::new(),
            message: String::new(),
        };
        while let Some(next) = lines.peek() {
            if next.starts_with("---- ") || *next == "failures:" {
                break;
            }
            let next = lines.next().unwrap_or_default();
            if sig.location.is_empty()
                && let Some(at) = next.split_once(" panicked at ").map(|(_, at)| at)
            {
                at.trim_end_matches(':').clone_into(&mut sig.location);
                lines
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .clone_into(&mut sig.message);
            }
        }
        out.push(sig);
    }
    out
}

/// The result of the rerun protocol.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Tally {
    /// The number of runs.
    pub runs: u32,
    /// The number of runs that failed.
    pub failed_runs: u32,
    /// The number of runs in which each signature occurred.
    pub signatures: BTreeMap<Signature, u32>,
}

impl Tally {
    /// Adds one run: its exit status and its stdout.
    pub fn add(&mut self, passed: bool, stdout: &str) {
        self.runs += 1;
        if passed {
            return;
        }
        self.failed_runs += 1;
        let mut found = signatures(stdout);
        found.dedup();
        if found.is_empty() {
            found.push(Signature {
                test: "(no test failed: the executable failed)".to_owned(),
                location: String::new(),
                message: String::new(),
            });
        }
        for sig in found {
            *self.signatures.entry(sig).or_default() += 1;
        }
    }

    /// The report: the failure rate and each signature with its count.
    #[must_use]
    pub fn report(&self) -> String {
        use std::fmt::Write as _;
        let mut out = format!("failed runs: {}/{}\n", self.failed_runs, self.runs);
        let mut ranked: Vec<_> = self.signatures.iter().collect();
        ranked.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        for (sig, count) in ranked {
            let _ = writeln!(out, "{count}/{} {}", self.runs, sig.test);
            if !sig.location.is_empty() {
                let _ = writeln!(out, "    at {}: {}", sig.location, sig.message);
            }
        }
        out
    }
}

/// Finds the test executable of the target in cargo JSON lines. `test` is
/// the integration test target, or `None` for the library unit tests.
#[must_use]
pub fn executable(json_lines: &str, test: Option<&str>) -> Option<PathBuf> {
    json_lines.lines().find_map(|line| {
        let v: smop::serde_json::Value = smop::serde_json::from_str(line).ok()?;
        if v.get("reason")? != "compiler-artifact" || v.get("profile")?.get("test")? != true {
            return None;
        }
        let target = v.get("target")?;
        let kinds = target.get("kind")?.as_array()?;
        let wanted = match test {
            Some(name) => kinds.iter().any(|k| k == "test") && target.get("name")? == name,
            None => kinds.iter().any(|k| k == "lib" || k == "rlib"),
        };
        if !wanted {
            return None;
        }
        v.get("executable")?.as_str().map(PathBuf::from)
    })
}

/// Builds the test target one time and gives its executable.
fn build(root: &Path, args: &Args) -> Result<PathBuf> {
    let mut cargo_args = vec![
        "test".to_owned(),
        "--locked".to_owned(),
        "--no-run".to_owned(),
        "--message-format=json".to_owned(),
        "-p".to_owned(),
        args.package.clone(),
    ];
    match &args.test {
        Some(test) => cargo_args.extend(["--test".to_owned(), test.clone()]),
        None => cargo_args.push("--lib".to_owned()),
    }
    if let Some(features) = &args.features {
        cargo_args.extend(["--features".to_owned(), features.clone()]);
    }
    let out = sh::cargo().args(&cargo_args).dir(root).output()?;
    executable(&out, args.test.as_deref())
        .ok_or_else(|| anyhow!("cargo gave no test executable for {}", args.package))
}

/// Runs the rerun protocol.
pub fn run(root: &Path, args: &Args) -> Result<()> {
    if args.runs == 0 {
        bail!("--runs must be 1 or more");
    }
    let exe = build(root, args)?;
    eprintln!("rerun: {} runs of {}", args.runs, exe.display());
    // cargo runs a test in the directory of its package.
    let dir = Some(root.join("crates").join(&args.package))
        .filter(|dir| dir.is_dir())
        .unwrap_or_else(|| root.to_path_buf());
    let mut tally = Tally::default();
    for n in 1..=args.runs {
        let mut command = Command::new(&exe);
        command.current_dir(&dir);
        if let Some(filter) = &args.filter {
            command.arg(filter);
        }
        let out = command.output()?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        tally.add(out.status.success(), &stdout);
        if !out.status.success() {
            eprintln!("rerun: run {n} failed");
        }
    }
    print!("{}", tally.report());
    if tally.failed_runs > 0 {
        bail!("{} of {} runs failed", tally.failed_runs, tally.runs);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE_FAILURE: &str = "\
running 3 tests
test a ... ok
test b::open ... ok
test b::connector ... FAILED

failures:

---- b::connector stdout ----

thread 'b::connector' (6427) panicked at crates/x/tests/x.rs:392:5:
assertion failed: !stored.credentials.contains(\"at2\")
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace


failures:
    b::connector

test result: FAILED. 2 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out
";

    #[test]
    fn a_panic_gives_its_test_location_and_message() {
        assert_eq!(
            signatures(ONE_FAILURE),
            vec![Signature {
                test: "b::connector".into(),
                location: "crates/x/tests/x.rs:392:5".into(),
                message: "assertion failed: !stored.credentials.contains(\"at2\")".into(),
            }]
        );
    }

    #[test]
    fn a_pass_has_no_signature() {
        assert!(signatures("running 1 test\ntest a ... ok\n\ntest result: ok.").is_empty());
    }

    #[test]
    fn a_failure_with_no_panic_has_an_empty_location() {
        let out = "failures:\n\n---- t stdout ----\nError: boom\n\nfailures:\n    t\n";
        assert_eq!(
            signatures(out),
            vec![Signature {
                test: "t".into(),
                location: String::new(),
                message: String::new(),
            }]
        );
    }

    #[test]
    fn two_failures_give_two_signatures() {
        let out = "failures:\n\n---- a stdout ----\nthread 'a' (1) panicked at f.rs:1:1:\nx\n\n---- b stdout ----\nthread 'b' (2) panicked at f.rs:2:2:\ny\n\nfailures:\n";
        let sigs = signatures(out);
        assert_eq!(sigs.len(), 2);
        assert_eq!(sigs[0].location, "f.rs:1:1");
        assert_eq!(sigs[1].message, "y");
    }

    #[test]
    fn the_tally_counts_runs_and_signatures() {
        let mut tally = Tally::default();
        tally.add(true, "");
        tally.add(false, ONE_FAILURE);
        tally.add(false, ONE_FAILURE);
        tally.add(false, "error: could not run");
        assert_eq!((tally.runs, tally.failed_runs), (4, 3));
        let report = tally.report();
        assert!(report.starts_with("failed runs: 3/4\n"), "{report}");
        assert!(report.contains("2/4 b::connector\n    at crates/x/tests/x.rs:392:5"));
        assert!(report.contains("1/4 (no test failed: the executable failed)"));
    }

    #[test]
    fn the_executable_is_the_named_test_target() {
        let lines = [
            r#"{"reason":"compiler-artifact","profile":{"test":false},"target":{"kind":["lib"],"name":"x"},"executable":null}"#,
            r#"{"reason":"compiler-artifact","profile":{"test":true},"target":{"kind":["lib"],"name":"x"},"executable":"/t/x-lib"}"#,
            r#"{"reason":"compiler-artifact","profile":{"test":true},"target":{"kind":["test"],"name":"other"},"executable":"/t/other"}"#,
            r#"{"reason":"compiler-artifact","profile":{"test":true},"target":{"kind":["test"],"name":"sqlite"},"executable":"/t/sqlite"}"#,
        ]
        .join("\n");
        assert_eq!(
            executable(&lines, Some("sqlite")),
            Some(PathBuf::from("/t/sqlite"))
        );
        assert_eq!(executable(&lines, None), Some(PathBuf::from("/t/x-lib")));
        assert_eq!(executable(&lines, Some("none")), None);
    }
}
