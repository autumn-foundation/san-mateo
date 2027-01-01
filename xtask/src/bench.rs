//! `cargo xtask bench`: count the cost of a workload with valgrind.
//!
//! A workload is a bench target with `harness = false` that reads the
//! number of calls from `SAN_MATEO_BENCH_CALLS`. The command runs it two
//! times under each tool: with no calls and with `--calls` calls. The
//! difference, divided by the calls, is the cost of one call. The startup and
//! the setup do not count.
//!
//! The counters come from callgrind (instructions) and DHAT (heap blocks and
//! bytes). They do not change between runs on the same machine, so they can
//! show a small change. A clock on a shared machine cannot.

use std::path::{Path, PathBuf};

use smop::prelude::*;

/// The variable that gives the number of calls to a workload.
const CALLS_VARIABLE: &str = "SAN_MATEO_BENCH_CALLS";

/// The variable that gives the size of the input of one call, for a workload
/// that reads it.
const SIZE_VARIABLE: &str = "SAN_MATEO_BENCH_SIZE";

/// The workloads, with the package that holds each one.
const WORKLOADS: &[(&str, &str)] = &[
    ("audit_export", "san-mateo"),
    ("connect_flow", "san-mateo"),
    ("connection_read", "san-mateo"),
    ("connections_list", "san-mateo"),
    ("providers_list", "san-mateo"),
    ("proxy_load", "san-mateo"),
    ("records_page", "san-mateo"),
    ("records_save", "san-mateo"),
    ("webhook_receive", "san-mateo"),
    ("grant_proxy", "san-mateo"),
    ("grant_mcp", "san-mateo"),
    ("mcp_session", "san-mateo"),
    ("grant_reads", "san-mateo"),
    ("sync_run", "san-mateo"),
];

/// Arguments of `cargo xtask bench`.
#[derive(Debug, clap::Args)]
pub struct Args {
    /// The workload: a bench target in [`WORKLOADS`].
    #[arg(default_value = "proxy_load")]
    workload: String,
    /// The number of calls in the measured run.
    #[arg(long, default_value_t = 200)]
    calls: u64,
    /// The size of the input of one call (`SAN_MATEO_BENCH_SIZE`), for a
    /// workload that reads it. For example, the records of one batch.
    #[arg(long)]
    size: Option<u64>,
}

/// The counters of one run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counters {
    /// Instructions (callgrind `Ir`).
    pub instructions: u64,
    /// Heap blocks that the run allocated (DHAT).
    pub blocks: u64,
    /// Heap bytes that the run allocated (DHAT).
    pub bytes: u64,
}

impl Counters {
    /// The cost of one call: `(self - base) / calls`, rounded down.
    #[must_use]
    pub fn per_call(self, base: Self, calls: u64) -> Self {
        let calls = calls.max(1);
        Self {
            instructions: self.instructions.saturating_sub(base.instructions) / calls,
            blocks: self.blocks.saturating_sub(base.blocks) / calls,
            bytes: self.bytes.saturating_sub(base.bytes) / calls,
        }
    }
}

/// Reads the instruction total from a callgrind output file.
pub fn callgrind_total(text: &str) -> Option<u64> {
    text.lines()
        .find_map(|line| line.strip_prefix("summary:"))
        .or_else(|| text.lines().find_map(|line| line.strip_prefix("totals:")))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse().ok())
}

/// Reads `(bytes, blocks)` from the DHAT summary line
/// `==1== Total:     512,050 bytes in 3,746 blocks`.
pub fn dhat_total(log: &str) -> Option<(u64, u64)> {
    let rest = log.lines().find_map(|line| {
        line.split_once("Total:")
            .map(|(_, rest)| rest)
            .filter(|rest| rest.contains(" bytes in "))
    })?;
    let mut words = rest.split_whitespace();
    let bytes = number(words.next()?)?;
    let blocks = number(words.nth(2)?)?;
    Some((bytes, blocks))
}

fn number(text: &str) -> Option<u64> {
    text.replace(',', "").parse().ok()
}

/// Builds the bench target with line tables and gives its executable.
fn build(root: &Path, package: &str, workload: &str) -> Result<PathBuf> {
    let out = sh::cargo()
        .args([
            "bench",
            "--locked",
            "--no-run",
            "--message-format=json",
            "-p",
            package,
            "--bench",
            workload,
        ])
        .env("CARGO_PROFILE_BENCH_DEBUG", "line-tables-only")
        .dir(root)
        .output()?;
    executable(&out, workload).ok_or_else(|| anyhow!("cargo gave no executable for {workload}"))
}

/// Finds the executable of the bench target `workload` in cargo JSON lines.
pub fn executable(json_lines: &str, workload: &str) -> Option<PathBuf> {
    json_lines.lines().find_map(|line| {
        let v: smop::serde_json::Value = smop::serde_json::from_str(line).ok()?;
        let target = v.get("target")?;
        let is_bench = target.get("kind")?.as_array()?.iter().any(|k| k == "bench");
        if v.get("reason")? != "compiler-artifact" || !is_bench || target.get("name")? != workload {
            return None;
        }
        v.get("executable")?.as_str().map(PathBuf::from)
    })
}

/// Refuses the counters of a run that failed. Valgrind gives the exit code of
/// the workload, and it writes a profile also when the workload stops at the
/// first call: such counters look like a very fast workload.
fn workload_passed(calls: u64, success: bool, stderr: &str) -> Result<()> {
    ensure!(success, "the run with {calls} calls failed:\n{stderr}");
    Ok(())
}

/// Runs the workload with `calls` calls under callgrind and DHAT.
fn measure(exe: &Path, dir: &Path, calls: u64, size: Option<u64>) -> Result<Counters> {
    let size = size.map(|n| n.to_string()).unwrap_or_default();
    let cg = dir.join(format!("callgrind.{calls}.out"));
    let log = sh::cmd("valgrind")
        .arg("--tool=callgrind")
        .arg(format!("--callgrind-out-file={}", cg.display()))
        .arg(exe)
        .env(CALLS_VARIABLE, calls.to_string())
        .env(SIZE_VARIABLE, &size)
        .quiet()
        .capture()?;
    workload_passed(calls, log.success(), log.stderr())?;
    let instructions = callgrind_total(&fs::read_string(&cg)?)
        .ok_or_else(|| anyhow!("no total in {}", cg.display()))?;
    let dh = dir.join(format!("dhat.{calls}.json"));
    let log = sh::cmd("valgrind")
        .arg("--tool=dhat")
        .arg(format!("--dhat-out-file={}", dh.display()))
        .arg(exe)
        .env(CALLS_VARIABLE, calls.to_string())
        .env(SIZE_VARIABLE, &size)
        .quiet()
        .capture()?;
    workload_passed(calls, log.success(), log.stderr())?;
    let (bytes, blocks) =
        dhat_total(log.stderr()).ok_or_else(|| anyhow!("no DHAT total for {calls} calls"))?;
    Ok(Counters {
        instructions,
        blocks,
        bytes,
    })
}

/// Builds the workload, measures it and prints the cost of one call.
pub fn run(root: &Path, args: &Args) -> Result<()> {
    let Some((name, package)) = WORKLOADS.iter().find(|(n, _)| *n == args.workload) else {
        let names: Vec<_> = WORKLOADS.iter().map(|(n, _)| *n).collect();
        bail!(
            "unknown workload {}; use one of {}",
            args.workload,
            names.join(", ")
        );
    };
    ensure!(
        sh::cmd("valgrind").arg("--version").quiet().success()?,
        "cargo xtask bench needs valgrind on PATH"
    );
    let exe = build(root, package, name)?;
    let dir = root.join("target/bench").join(name);
    fs::create_dir_all(&dir)?;
    let base = measure(&exe, &dir, 0, args.size)?;
    let full = measure(&exe, &dir, args.calls, args.size)?;
    let one = full.per_call(base, args.calls);
    match args.size {
        Some(size) => println!("workload: {name} ({} calls, size {size})", args.calls),
        None => println!("workload: {name} ({} calls)", args.calls),
    }
    println!("instructions per call: {}", one.instructions);
    println!("heap blocks per call:  {}", one.blocks);
    println!("heap bytes per call:   {}", one.bytes);
    println!("profiles: {}", dir.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_callgrind_total_is_read() {
        let text = "events: Ir\nfl=x\n1 2\nsummary: 30576869\ntotals: 30576869\n";
        assert_eq!(callgrind_total(text), Some(30_576_869));
        assert_eq!(callgrind_total("totals: 7\n"), Some(7));
        assert_eq!(callgrind_total("events: Ir\n"), None);
    }

    #[test]
    fn the_dhat_total_is_read() {
        let log = "==1== \n==1== Total:     512,050 bytes in 3,746 blocks\n\
                   ==1== At t-gmax: 149,745 bytes in 580 blocks\n";
        assert_eq!(dhat_total(log), Some((512_050, 3_746)));
        assert_eq!(dhat_total("==1== nothing\n"), None);
    }

    #[test]
    fn a_failed_run_gives_no_counters() {
        assert!(workload_passed(5, true, "").is_ok());
        let e = workload_passed(5, false, "a step of the flow failed").unwrap_err();
        assert!(e.to_string().contains("a step of the flow failed"), "{e}");
    }

    #[test]
    fn the_cost_of_one_call_removes_the_setup() {
        let base = Counters {
            instructions: 1_000,
            blocks: 10,
            bytes: 100,
        };
        let full = Counters {
            instructions: 21_000,
            blocks: 410,
            bytes: 4_100,
        };
        let one = full.per_call(base, 200);
        assert_eq!(
            one,
            Counters {
                instructions: 100,
                blocks: 2,
                bytes: 20
            }
        );
        assert_eq!(full.per_call(base, 0).instructions, 20_000);
    }

    #[test]
    fn the_bench_executable_is_found() {
        let lines = concat!(
            r#"{"reason":"compiler-artifact","target":{"kind":["lib"],"name":"san_mateo"},"executable":null}"#,
            "\n",
            r#"{"reason":"compiler-artifact","target":{"kind":["bench"],"name":"proxy_load"},"executable":"/t/proxy_load-1"}"#,
            "\n",
            r#"{"reason":"build-finished","success":true}"#,
        );
        assert_eq!(
            executable(lines, "proxy_load"),
            Some(PathBuf::from("/t/proxy_load-1"))
        );
        assert_eq!(executable(lines, "other"), None);
    }

    /// Each new workload changed one long table row, so parallel branches
    /// had a conflict there. The row names the default workload only.
    #[test]
    fn the_xtask_doc_does_not_list_the_workloads() {
        let doc = fs::read_string(crate::repo_root().join("docs/xtask.md")).unwrap();
        for (name, _) in WORKLOADS.iter().filter(|(n, _)| *n != "proxy_load") {
            assert!(
                !doc.contains(&format!("`{name}`")),
                "docs/xtask.md names {name}: describe it in its bench source"
            );
        }
    }

    #[test]
    fn each_workload_is_a_bench_target() {
        for (name, package) in WORKLOADS {
            let manifest = fs::read_string(
                crate::repo_root()
                    .join("crates")
                    .join(package)
                    .join("Cargo.toml"),
            )
            .unwrap();
            assert!(manifest.contains(&format!("name = \"{name}\"")), "{name}");
            let source = crate::repo_root()
                .join("crates")
                .join(package)
                .join("benches")
                .join(format!("{name}.rs"));
            let text = fs::read_string(&source).unwrap();
            assert!(text.contains(CALLS_VARIABLE), "{name} reads the calls");
        }
    }
}
