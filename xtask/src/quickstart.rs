//! `cargo xtask quickstart`: a clean-room run of the README section
//! "Quick start: the server".
//!
//! The run follows the section as a new user does, in one terminal. It
//! reads the `sh` blocks from `README.md` and types each block into one
//! `sh` session that has a clean environment: no `SAN_MATEO_*` variable
//! and no `DATABASE_URL` of the machine. The run makes these changes to
//! the text, and the report shows each change:
//!
//! - The `cargo run` line of the server goes to the background, as in a
//!   second terminal. The session records the server PID and its exit
//!   code.
//! - A block that calls the provider through the proxy needs a browser
//!   sign-in at a real provider. The run skips it.
//!
//! Each other block must exit 0 and its replies must hold `"data"` and no
//! `"error"`. Then SIGTERM must stop the server with exit code 0. The
//! report and the log mask each secret. The log stays in
//! `target/quickstart/session.log`. Unix only. Port 3003 must be free,
//! because the README uses it.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::File;
use std::io::Write as _;
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use smop::prelude::*;

use crate::http1;

/// The heading of the section that the run follows.
pub const HEADING: &str = "## Quick start: the server";

/// The port of the README commands.
const PORT: u16 = 3003;

/// The longest wait for the server: the release build is in this time.
const BUILD_LIMIT: Duration = Duration::from_secs(30 * 60);

/// The longest wait for one block of `curl` commands.
const STEP_LIMIT: Duration = Duration::from_secs(60);

/// The longest wait for the exit after SIGTERM.
const STOP_LIMIT: Duration = Duration::from_secs(15);

/// The pause between two checks of a condition.
const POLL: Duration = Duration::from_millis(250);

/// The text after which a value is a secret. The run masks the value.
const SECRET_PREFIXES: &[&str] = &["sk_dev_", "smk_", "smcs_"];

/// The variables that the session gets from the machine. All other
/// variables are removed.
pub const KEPT_VARS: &[&str] = &[
    "PATH",
    "HOME",
    "TMPDIR",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "CARGO_TARGET_DIR",
];

/// What the run does with one `sh` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// A block of commands that must only exit 0, for example `cargo add`.
    Setup(String),
    /// The block that starts the server. The text has the background
    /// change.
    Server(String),
    /// A block of requests to the running server.
    Requests(String),
    /// A block that the run cannot do here, with the reason.
    Skip(String, &'static str),
}

/// Returns the lines of `readme` from `heading` to the next `## ` heading.
pub fn section<'a>(readme: &'a str, heading: &str) -> Result<&'a str> {
    let start = readme
        .find(&format!("\n{heading}\n"))
        .with_context(|| format!("README.md has no heading {heading:?}"))?
        + 1;
    let rest = &readme[start + heading.len()..];
    let end = rest.find("\n## ").map_or(rest.len(), |at| at + 1);
    Ok(&readme[start..start + heading.len() + end])
}

/// Returns the text of each fenced `sh` block in `text`.
pub fn sh_blocks(text: &str) -> Vec<String> {
    fenced(text, "sh")
}

/// Returns the text of each fenced block in `text` with the language
/// `lang`. Each line loses the indent of its fence, so a block in a list
/// item keeps the indent of its own text (Python needs it).
pub fn fenced(text: &str, lang: &str) -> Vec<String> {
    let start = format!("```{lang}");
    let mut blocks = Vec::new();
    let mut open: Option<(usize, String)> = None;
    for line in text.lines() {
        let fence = line.trim_start();
        let indent = line.len() - fence.len();
        match &mut open {
            None if fence == start => open = Some((indent, String::new())),
            Some((_, block)) if fence == "```" => {
                blocks.push(std::mem::take(block));
                open = None;
            }
            Some((width, block)) => {
                let cut = line.len() - line.trim_start_matches(' ').len();
                block.push_str(&line[cut.min(*width)..]);
                block.push('\n');
            }
            None => {}
        }
    }
    blocks
}

/// True when `line` is a command that is not a comment.
fn is_command(line: &str, start: &str) -> bool {
    line.trim_start().starts_with(start)
}

/// Puts the `cargo run` line of `block` in the background. The session
/// writes the server PID to `$SM_QS_PID` and its exit code to
/// `$SM_QS_EXIT`.
pub fn background_server(block: &str) -> Result<String> {
    let mut out = String::new();
    let mut found = false;
    for line in block.lines() {
        if !found && is_command(line, "cargo run") {
            found = true;
            writeln!(
                out,
                "( {} & echo $! > \"$SM_QS_PID\"; wait $!; echo $? > \"$SM_QS_EXIT\" ) &",
                line.trim()
            )?;
        } else {
            writeln!(out, "{line}")?;
        }
    }
    ensure!(found, "the server block has no `cargo run` line");
    Ok(out)
}

/// Sorts the `sh` blocks of the section into steps.
pub fn plan(blocks: &[String]) -> Result<Vec<Step>> {
    let mut steps = Vec::new();
    let mut servers = 0;
    for block in blocks {
        if block.lines().any(|l| is_command(l, "cargo run")) {
            servers += 1;
            steps.push(Step::Server(background_server(block)?));
        } else if block.contains("/proxy/") {
            steps.push(Step::Skip(
                block.clone(),
                "needs a browser sign-in at a real provider",
            ));
        } else {
            steps.push(Step::Requests(block.clone()));
        }
    }
    ensure!(servers == 1, "want 1 server block, found {servers}");
    ensure!(
        matches!(steps.first(), Some(Step::Server(_))),
        "the first block must start the server"
    );
    Ok(steps)
}

/// Returns `text` with each value after a secret prefix replaced by `***`.
pub fn mask(text: &str) -> String {
    let mut out = text.to_string();
    for prefix in SECRET_PREFIXES {
        let mut result = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(at) = rest.find(prefix) {
            let after = &rest[at + prefix.len()..];
            let len = after
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                .unwrap_or(after.len());
            result.push_str(&rest[..at + prefix.len()]);
            if len > 0 {
                result.push_str("***");
            }
            rest = &after[len..];
        }
        result.push_str(rest);
        out = result;
    }
    out
}

/// Wants exit code 0 of a block.
fn check_exit(_output: &str, exit: &str) -> Option<String> {
    (exit.trim() != "0").then(|| format!("the block exited with {}", exit.trim()))
}

/// Checks the output of a request block. Gives the reason for a failure.
pub fn check_replies(output: &str, exit: &str) -> Option<String> {
    if let Some(why) = check_exit(output, exit) {
        return Some(why);
    }
    if output.contains("\"error\"") {
        return Some("a reply holds an error".into());
    }
    if !output.contains("\"data\"") {
        return Some("no reply holds data".into());
    }
    None
}

/// The marker line that ends the output of one block.
pub fn marker(n: usize) -> String {
    format!("__sm_quickstart_block_{n}__")
}

/// Returns the text after the start marker of block `n`, up to its end
/// marker, and the exit code on the end marker line.
pub fn block_output(log: &str, n: usize) -> Option<(String, String)> {
    let start = format!("{}_start\n", marker(n));
    let end = format!("{}_end ", marker(n));
    let from = log.find(&start)? + start.len();
    let to = log[from..].find(&end)? + from;
    let exit = log[to + end.len()..].lines().next()?.to_string();
    Some((log[from..to].to_string(), exit))
}

/// One finding of the run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// The number of the `sh` block, from 1.
    pub block: usize,
    /// `ok`, `skipped` or `FAILED`.
    pub status: &'static str,
    /// What happened.
    pub detail: String,
}

/// Where and with what a session runs.
#[derive(Debug)]
pub struct Place<'a> {
    /// The directory of the user.
    pub dir: &'a Path,
    /// The directory for the log and the server files.
    pub work: &'a Path,
    /// Variables that the session gets on top of [`KEPT_VARS`].
    pub env: &'a [(&'a str, OsString)],
    /// The port of the server.
    pub port: u16,
}

/// The state of one run.
struct Session {
    child: Child,
    stdin: ChildStdin,
    log: std::path::PathBuf,
    pid_file: std::path::PathBuf,
    exit_file: std::path::PathBuf,
    port: u16,
}

impl Drop for Session {
    fn drop(&mut self) {
        // Stop a server that is still up. An error changes nothing here.
        if let Ok(pid) = std::fs::read_to_string(&self.pid_file) {
            sh::cmd("kill")
                .args(["-KILL", pid.trim()])
                .quiet()
                .run()
                .ok();
        }
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

impl Session {
    fn start(place: &Place<'_>) -> Result<Self> {
        let work = place.work;
        let log = work.join("session.log");
        let pid_file = work.join("server.pid");
        let exit_file = work.join("server.exit");
        let out = File::create(&log)?;
        let mut command = Command::new("sh");
        command.arg("-s").env_clear();
        for name in KEPT_VARS {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        let mut child = command
            .env("SM_QS_PID", &pid_file)
            .env("SM_QS_EXIT", &exit_file)
            .envs(place.env.iter().map(|(name, value)| (name, value)))
            .current_dir(place.dir)
            .stdin(Stdio::piped())
            .stderr(out.try_clone()?)
            .stdout(out)
            .spawn()
            .context("starting sh")?;
        let stdin = child.stdin.take().context("sh has no stdin")?;
        Ok(Self {
            child,
            stdin,
            log,
            pid_file,
            exit_file,
            port: place.port,
        })
    }

    fn type_text(&mut self, text: &str) -> Result<()> {
        self.stdin.write_all(text.as_bytes())?;
        self.stdin.flush()?;
        Ok(())
    }

    fn log_text(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    fn server_exit(&self) -> Option<String> {
        std::fs::read_to_string(&self.exit_file)
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().to_string())
    }

    /// Waits for `GET /health`. Gives the failure when the server stops
    /// first or does not answer in time.
    fn wait_up(&self) -> Option<String> {
        let url = format!("http://127.0.0.1:{}/health", self.port);
        let end = Instant::now() + BUILD_LIMIT;
        loop {
            if let Some(code) = self.server_exit() {
                return Some(format!("the server stopped at start with exit code {code}"));
            }
            if http1::send("GET", &url, &[], None, Duration::from_secs(2))
                .is_ok_and(|r| r.status == 200)
            {
                return None;
            }
            if Instant::now() >= end {
                return Some("no health reply in 30 min".into());
            }
            thread::sleep(POLL);
        }
    }

    /// Types a block and waits for its end. `check` reads its output and
    /// its exit code.
    fn run_block(
        &mut self,
        n: usize,
        block: &str,
        check: fn(&str, &str) -> Option<String>,
    ) -> Result<Option<String>> {
        self.type_text(&format!(
            "echo {m}_start\n{block}\necho {m}_end $?\n",
            m = marker(n)
        ))?;
        let end = Instant::now() + STEP_LIMIT;
        loop {
            if let Some((output, exit)) = block_output(&self.log_text(), n) {
                return Ok(check(&output, &exit));
            }
            if Instant::now() >= end {
                return Ok(Some("no end of the block in 60 s".into()));
            }
            thread::sleep(POLL);
        }
    }

    /// Sends SIGTERM to the server. Gives the failure when the exit code
    /// is not 0.
    fn stop_server(&self) -> Result<Option<String>> {
        let pid = std::fs::read_to_string(&self.pid_file).context("no server PID")?;
        sh::cmd("kill")
            .args(["-TERM", pid.trim()])
            .quiet()
            .run()
            .ok();
        let end = Instant::now() + STOP_LIMIT;
        loop {
            match self.server_exit() {
                Some(code) if code == "0" => return Ok(None),
                Some(code) => return Ok(Some(format!("exit code {code} after SIGTERM"))),
                None if Instant::now() >= end => {
                    return Ok(Some("no stop within 15 s of SIGTERM".into()));
                }
                None => thread::sleep(POLL),
            }
        }
    }
}

/// Gives `FAILED` and the reason for a failure, else `ok` and `ok_detail`.
fn verdict(failure: Option<String>, ok_detail: &str) -> (&'static str, String) {
    failure.map_or_else(|| ("ok", ok_detail.to_string()), |why| ("FAILED", why))
}

/// Runs the steps. Gives one outcome for each block, and one for the stop
/// when `stop` is true. Without it, the end of the run kills the server.
pub fn walk(place: &Place<'_>, steps: &[Step], stop: bool) -> Result<(Vec<Outcome>, String)> {
    let mut session = Session::start(place)?;
    let mut outcomes = Vec::new();
    let mut up = false;
    for (i, step) in steps.iter().enumerate() {
        let block = i + 1;
        let (status, detail) = match step {
            Step::Setup(text) => verdict(
                session.run_block(block, text, check_exit)?,
                "each command exits 0",
            ),
            Step::Server(text) => {
                session.type_text(text)?;
                let failure = session.wait_up();
                up = failure.is_none();
                verdict(failure, "the server answers GET /health")
            }
            Step::Skip(_, why) => ("skipped", (*why).to_string()),
            Step::Requests(_) if !up => ("skipped", "the server is not up".to_string()),
            Step::Requests(text) => verdict(
                session.run_block(block, text, check_replies)?,
                "each reply holds data",
            ),
        };
        outcomes.push(Outcome {
            block,
            status,
            detail,
        });
    }
    if up && stop {
        let (status, detail) = verdict(
            session.stop_server()?,
            "SIGTERM stops the server with exit code 0",
        );
        outcomes.push(Outcome {
            block: steps.len() + 1,
            status,
            detail,
        });
    }
    session.type_text("exit\n").ok();
    let log = session.log_text();
    Ok((outcomes, log))
}

/// Returns the count of command lines in `steps`.
pub fn command_lines(steps: &[Step]) -> usize {
    steps
        .iter()
        .map(|s| match s {
            Step::Setup(t) | Step::Server(t) | Step::Requests(t) | Step::Skip(t, _) => t
                .lines()
                .filter(|l| {
                    let l = l.trim();
                    !l.is_empty() && !l.starts_with('#') && !l.starts_with('-')
                })
                .count(),
        })
        .sum()
}

/// Returns the report of a run as text.
pub fn report(steps: &[Step], outcomes: &[Outcome], minutes: f64) -> String {
    let commands = command_lines(steps);
    let failed = outcomes.iter().filter(|o| o.status == "FAILED").count();
    let mut out = String::new();
    // Writes to a String do not fail.
    let _ = writeln!(out, "quickstart: {HEADING}");
    for o in outcomes {
        let _ = writeln!(out, "  block {}: {} ({})", o.block, o.status, o.detail);
    }
    let _ = writeln!(
        out,
        "  blocks {}, command lines {commands}, failures {failed}, minutes {minutes:.1}",
        steps.len()
    );
    let _ = writeln!(
        out,
        "  changes to the text: the `cargo run` line runs in the background; \
         a proxy block is skipped"
    );
    out
}

/// Runs the quick start of the README from a clean environment.
pub fn run(root: &Path) -> Result<()> {
    let readme = fs::read_string(root.join("README.md"))?;
    let steps = plan(&sh_blocks(section(&readme, HEADING)?))?;
    TcpListener::bind(("0.0.0.0", PORT))
        .with_context(|| format!("port {PORT} is in use; the README commands use it"))?;
    let work = fs::temp_dir()?;
    let started = Instant::now();
    let (outcomes, log) = walk(
        &Place {
            dir: root,
            work: work.path(),
            env: &[],
            port: PORT,
        },
        &steps,
        true,
    )?;
    let minutes = started.elapsed().as_secs_f64() / 60.0;
    let keep = root.join("target/quickstart");
    std::fs::create_dir_all(&keep)?;
    std::fs::write(keep.join("session.log"), mask(&log))?;
    let text = report(&steps, &outcomes, minutes);
    println!("{text}");
    if outcomes.iter().any(|o| o.status == "FAILED") {
        let lines: Vec<&str> = log.lines().collect();
        let tail = lines[lines.len().saturating_sub(20)..].join("\n");
        bail!(
            "the quick start fails. Last lines of the session:\n{}",
            mask(&tail)
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC: &str = "# T\n\n## Quick start: the server\n\n1. Do it:\n\n```sh\nexport A=1\ncargo run -p x --release\n# cargo run -p x --features y\n```\n\n2. Call:\n\n   ```sh\n   curl -s localhost:3003/a\n   ```\n\n```sh\ncurl -s localhost:3003/proxy/user\n```\n\n## Next\n\n```sh\nnot this\n```\n";

    #[test]
    fn the_section_ends_at_the_next_heading() {
        let s = section(DOC, HEADING).unwrap();
        assert!(s.starts_with(HEADING));
        assert!(!s.contains("## Next"));
        assert!(section(DOC, "## Missing").is_err());
    }

    #[test]
    fn sh_blocks_are_found_with_indent() {
        let blocks = sh_blocks(section(DOC, HEADING).unwrap());
        assert_eq!(blocks.len(), 3);
        assert_eq!(blocks[1], "curl -s localhost:3003/a\n");
    }

    #[test]
    fn the_plan_backgrounds_only_the_first_cargo_run() {
        let steps = plan(&sh_blocks(section(DOC, HEADING).unwrap())).unwrap();
        let Step::Server(text) = &steps[0] else {
            panic!("want a server step first");
        };
        assert!(text.contains(
            "( cargo run -p x --release & echo $! > \"$SM_QS_PID\"; wait $!; echo $? > \"$SM_QS_EXIT\" ) &"
        ));
        assert!(text.contains("# cargo run -p x --features y\n"));
        assert!(matches!(steps[1], Step::Requests(_)));
        assert!(matches!(steps[2], Step::Skip(_, _)));
    }

    #[test]
    fn a_plan_needs_one_server_block_first() {
        assert!(plan(&["curl a\n".to_string()]).is_err());
        let two = vec!["cargo run a\n".to_string(), "cargo run b\n".to_string()];
        assert!(plan(&two).is_err());
    }

    #[test]
    fn secrets_are_masked() {
        let text = "Bearer sk_dev_0a1b smk_AbC-9_x\" smcs_ff, sk_dev_ end";
        assert_eq!(
            mask(text),
            "Bearer sk_dev_*** smk_***\" smcs_***, sk_dev_ end"
        );
    }

    #[test]
    fn replies_need_data_and_no_error() {
        assert_eq!(check_replies("{\"data\":{}}", "0"), None);
        assert!(check_replies("{\"data\":{}}", "7").is_some());
        assert!(check_replies("{\"error\":{}}{\"data\":1}", "0").is_some());
        assert!(check_replies("", "0").is_some());
    }

    #[test]
    fn block_output_reads_between_markers() {
        let log = format!("x\n{m}_start\nbody\n{m}_end 0\nmore", m = marker(2));
        assert_eq!(
            block_output(&log, 2),
            Some(("body\n".to_string(), "0".to_string()))
        );
        assert_eq!(block_output(&log, 3), None);
    }

    #[test]
    fn the_readme_has_a_plan() {
        let readme = fs::read_string(crate::repo_root().join("README.md")).unwrap();
        let steps = plan(&sh_blocks(section(&readme, HEADING).unwrap())).unwrap();
        assert!(steps.iter().any(|s| matches!(s, Step::Requests(_))));
    }
}
