//! `cargo xtask quickstart-embed`: a clean-room run of the README section
//! "Embed the core".
//!
//! The run follows the section as a new user does. It makes a project with
//! `cargo new` in an empty directory, outside this workspace. Then it
//! takes the text before the first `### ` heading of the section:
//!
//! - It types each `sh` block before the code.
//! - It writes the first `rust` block to `src/main.rs`, as GitHub and
//!   crates.io show it. They do not hide the `# ` lines of rustdoc, so a
//!   paste has those lines too.
//! - It starts the app with `cargo run`, in the background.
//! - It types each `sh` block after the code. Each one must get a reply
//!   with `"data"` and no `"error"`.
//!
//! `cargo add san-mateo` takes the crate of this checkout, and the project
//! starts with the `Cargo.lock` of this checkout, so that a new release of
//! a dependency cannot break the run. `--published` leaves both changes
//! out, as for a user of crates.io. The masked log stays in
//! `target/quickstart/embed.log`. Unix only. Port 3003 must be free.

use std::net::TcpListener;
use std::path::Path;
use std::time::Instant;

use smop::prelude::*;

use crate::quickstart::{
    Outcome, Place, Step, background_server, command_lines, fenced, mask, section, sh_blocks, walk,
};

/// The heading of the section that the run follows.
pub const HEADING: &str = "## Embed the core";

/// The install line of the README.
pub const INSTALL: &str = "cargo add san-mateo";

/// The port of the README code.
const PORT: u16 = 3003;

/// The variables of the machine that cargo needs to reach crates.io, and
/// the toolchain of the outer cargo.
const CARGO_VARS: &[&str] = &[
    "RUSTUP_TOOLCHAIN",
    "HTTPS_PROXY",
    "https_proxy",
    "NO_PROXY",
    "no_proxy",
    "SSL_CERT_FILE",
    "CARGO_HTTP_CAINFO",
];

/// The arguments of `cargo xtask quickstart-embed`.
#[derive(Debug, smop::cli::clap::Args)]
pub struct Args {
    /// Build the app from crates.io, not from this checkout.
    #[arg(long)]
    published: bool,
}

/// The parts of the section that the run uses.
#[derive(Debug, PartialEq, Eq)]
pub struct Plan {
    /// The text of `src/main.rs`.
    pub code: String,
    /// The blocks to type, in order.
    pub steps: Vec<Step>,
}

/// Reads the plan from the README.
pub fn plan(readme: &str) -> Result<Plan> {
    let body = section(readme, HEADING)?;
    let body = body.find("\n### ").map_or(body, |at| &body[..=at]);
    let code = fenced(body, "rust,no_run")
        .into_iter()
        .next()
        .with_context(|| format!("no `rust,no_run` block in {HEADING:?}"))?;
    let at = body.find("```rust").unwrap_or(body.len());
    let mut steps: Vec<Step> = sh_blocks(&body[..at])
        .into_iter()
        .map(Step::Setup)
        .collect();
    // The code is an app, so the user runs it. The README need not say how.
    steps.push(Step::Server(background_server("cargo run\n")?));
    steps.extend(sh_blocks(&body[at..]).into_iter().map(Step::Requests));
    Ok(Plan { code, steps })
}

/// Makes the install line take the crate of the checkout `root`. Gives the
/// number of changed lines.
pub fn local_install(steps: &mut [Step], root: &Path) -> usize {
    let line = format!("cargo add --path '{}/crates/san-mateo'", root.display());
    let mut changed = 0;
    for step in steps {
        if let Step::Setup(text) = step {
            let lines = text.lines().map(|l| {
                if l.trim() == INSTALL {
                    changed += 1;
                    format!("{line}\n")
                } else {
                    format!("{l}\n")
                }
            });
            *text = lines.collect();
        }
    }
    changed
}

/// Returns the first line and the count of the hidden rustdoc lines of
/// each Rust block that has them. A reader of GitHub or crates.io copies
/// those lines, and `# use x;` is not Rust.
pub fn unpasteable(markdown: &str) -> (usize, Vec<(String, usize)>) {
    let mut total = 0;
    let mut bad = Vec::new();
    for lang in ["rust", "rust,no_run"] {
        for block in fenced(markdown, lang) {
            total += 1;
            let hidden = block
                .lines()
                .map(str::trim_start)
                .filter(|l| *l == "#" || l.starts_with("# "))
                .count();
            if hidden > 0 {
                let first = block.lines().next().unwrap_or_default().to_string();
                bad.push((first, hidden));
            }
        }
    }
    (total, bad)
}

/// Returns the report of a run as text.
fn report(steps: &[Step], outcomes: &[Outcome], minutes: f64, published: bool) -> String {
    let mut lines = vec![format!("embed quickstart: {HEADING}")];
    lines.extend(
        outcomes
            .iter()
            .map(|o| format!("  block {}: {} ({})", o.block, o.status, o.detail)),
    );
    lines.push(format!(
        "  command lines {}, failures {}, minutes {minutes:.1}",
        command_lines(steps),
        outcomes.iter().filter(|o| o.status == "FAILED").count()
    ));
    lines.push(format!(
        "  crates from {}",
        if published {
            "crates.io"
        } else {
            "this checkout"
        }
    ));
    lines.join("\n")
}

/// Runs the section in a new project.
///
/// # Errors
///
/// A step that fails, a README block that a reader cannot paste, or a used
/// port.
pub fn run(root: &Path, args: &Args) -> Result<()> {
    let readme = fs::read_string(root.join("README.md"))?;
    let Plan { code, mut steps } = plan(&readme)?;
    TcpListener::bind(("127.0.0.1", PORT))
        .with_context(|| format!("port {PORT} is in use; the README code uses it"))?;
    let work = fs::temp_dir()?;
    sh::cargo()
        .args(["new", "--quiet", "--vcs", "none", "app"])
        .dir(work.path())
        .run()?;
    let app = work.path().join("app");
    std::fs::write(app.join("src/main.rs"), code)?;
    let mut env: Vec<_> = CARGO_VARS
        .iter()
        .filter_map(|name| Some((*name, std::env::var_os(name)?)))
        .collect();
    if !args.published {
        local_install(&mut steps, root);
        std::fs::copy(root.join("Cargo.lock"), app.join("Cargo.lock"))?;
        // The build shares the dependencies of the checkout.
        if std::env::var_os("CARGO_TARGET_DIR").is_none() {
            env.push(("CARGO_TARGET_DIR", root.join("target").into()));
        }
    }
    let started = Instant::now();
    let place = Place {
        dir: &app,
        work: work.path(),
        env: &env,
    };
    let (outcomes, log) = walk(&place, &steps, false)?;
    let minutes = started.elapsed().as_secs_f64() / 60.0;
    let keep = root.join("target/quickstart");
    std::fs::create_dir_all(&keep)?;
    std::fs::write(keep.join("embed.log"), mask(&log))?;
    println!("{}", report(&steps, &outcomes, minutes, args.published));
    let (total, bad) = unpasteable(&readme);
    println!(
        "  rust blocks of README.md that do not paste: {} of {total}",
        bad.len()
    );
    if outcomes.iter().any(|o| o.status == "FAILED") {
        let lines: Vec<&str> = log.lines().collect();
        let tail = lines[lines.len().saturating_sub(20)..].join("\n");
        bail!(
            "the embed quick start fails. Last lines of the session:\n{}",
            mask(&tail)
        );
    }
    ensure!(
        bad.is_empty(),
        "README.md has rust blocks that do not paste"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC: &str = "# T\n\n## Embed the core\n\n```sh\ncargo add san-mateo\ncargo add axum\n```\n\n```rust,no_run\nfn main() {}\n```\n\n```sh\ncurl -s localhost:3003/a\n```\n\n### More\n\n```sh\nnot this\n```\n\n## Next\n";

    #[test]
    fn the_plan_runs_the_code_between_the_blocks() {
        let plan = plan(DOC).unwrap();
        assert_eq!(plan.code, "fn main() {}\n");
        assert_eq!(plan.steps.len(), 3);
        assert!(matches!(&plan.steps[0], Step::Setup(t) if t.contains("cargo add axum")));
        assert!(matches!(&plan.steps[1], Step::Server(t) if t.contains("cargo run &")));
        assert!(matches!(&plan.steps[2], Step::Requests(t) if t.starts_with("curl")));
    }

    #[test]
    fn a_section_with_no_code_has_no_plan() {
        assert!(plan("# T\n\n## Embed the core\n\ntext\n").is_err());
    }

    #[test]
    fn only_the_core_crate_comes_from_the_checkout() {
        let mut steps = plan(DOC).unwrap().steps;
        assert_eq!(local_install(&mut steps, Path::new("/r")), 1);
        assert_eq!(
            steps[0],
            Step::Setup("cargo add --path '/r/crates/san-mateo'\ncargo add axum\n".into())
        );
    }

    #[test]
    fn hidden_lines_are_found_and_attributes_are_not() {
        let doc = "```rust\n#[derive(Debug)]\nstruct A;\n```\n\n```rust,no_run\nuse a::B;\n# fn demo() {\n#\n# }\n```\n";
        assert_eq!(unpasteable(doc), (2, vec![("use a::B;".to_string(), 3)]));
    }

    /// The doc tests compile what rustdoc sees. With no hidden line, a
    /// reader of GitHub or crates.io copies the same text.
    #[test]
    fn each_readme_rust_block_pastes() {
        let readme = fs::read_string(crate::repo_root().join("README.md")).unwrap();
        let (_, bad) = unpasteable(&readme);
        assert!(
            bad.is_empty(),
            "README.md: GitHub and crates.io show the `# ` lines of these rust blocks. \
             Write the block as a full function: {bad:?}"
        );
    }

    #[test]
    fn the_readme_installs_the_crate_runs_and_asks_it() {
        let readme = fs::read_string(crate::repo_root().join("README.md")).unwrap();
        let mut plan = plan(&readme).unwrap();
        assert_eq!(local_install(&mut plan.steps, Path::new("/r")), 1);
        assert!(matches!(plan.steps.last(), Some(Step::Requests(_))));
    }
}
