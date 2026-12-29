//! `cargo xtask quickstart-embed` and `cargo xtask quickstart-autumn`: a
//! clean-room run of the README section "Embed the core" or "autumn-web".
//!
//! The run follows the section as a new user does. It makes a project with
//! `cargo new` in an empty directory, outside this workspace. Then it
//! takes the text before the next `### ` heading:
//!
//! - It types each `sh` block before the code.
//! - It writes the first `rust` block to `src/main.rs`, as GitHub and
//!   crates.io show it. They do not hide the `# ` lines of rustdoc, so a
//!   paste has those lines too.
//! - It writes the first `toml` block of "autumn-web" to `autumn.toml`,
//!   but only when the text before the block names that file. A reader
//!   cannot know the name else, so the run counts a failure.
//! - It starts the app with `cargo run`, in the background.
//! - It types each `sh` block after the code. Each one must get a reply
//!   with `"data"` and no `"error"`.
//!
//! The install line of the crate takes the crate of this checkout, and the project
//! starts with the `Cargo.lock` of this checkout, so that a new release of
//! a dependency cannot break the run. `--published` leaves both changes
//! out, as for a user of crates.io. The masked log stays in
//! `target/quickstart/embed.log` or `autumn.log`. Unix only. Port 3003
//! (3000 for autumn-web) must be free.

use std::net::TcpListener;
use std::path::Path;
use std::time::Instant;

use smop::prelude::*;

use crate::quickstart::{
    Outcome, Place, Step, background_server, command_lines, fenced, mask, section, sh_blocks, walk,
};

/// One README section that makes an app in a new project.
#[derive(Debug)]
pub struct Guide {
    /// The name in the report and of the log file.
    name: &'static str,
    /// The heading of the section that the run follows.
    heading: &'static str,
    /// The crate of this checkout that the install line adds.
    krate: &'static str,
    /// The port of the app.
    port: u16,
    /// The file for the first `toml` block of the section.
    config: Option<&'static str>,
}

/// The section "Embed the core".
pub const EMBED: Guide = Guide {
    name: "embed",
    heading: "## Embed the core",
    krate: "san-mateo",
    port: 3003,
    config: None,
};

/// The section "autumn-web".
pub const AUTUMN: Guide = Guide {
    name: "autumn",
    heading: "### autumn-web",
    krate: "autumn-plugin-san-mateo",
    port: 3000,
    config: Some("autumn.toml"),
};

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

/// The arguments of `quickstart-embed` and `quickstart-autumn`.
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
    /// The text of the config file, when the section has one.
    pub config: Option<Config>,
    /// The blocks to type, in order.
    pub steps: Vec<Step>,
}

/// The first `toml` block of a section.
#[derive(Debug, PartialEq, Eq)]
pub struct Config {
    /// The text of the block.
    pub text: String,
    /// True when the text before the block names the file.
    pub named: bool,
}

/// Reads the config block for `file` from the section `body`.
fn config(body: &str, file: &str) -> Option<Config> {
    let text = fenced(body, "toml").into_iter().next()?;
    let before = &body[..body.find("```toml")?];
    // Only the text after the last block is about this block.
    let about = before.rsplit("```").next().unwrap_or(before);
    Some(Config {
        text,
        named: about.contains(&format!("`{file}`")),
    })
}

/// Reads the plan from the README.
pub fn plan(readme: &str, guide: &Guide) -> Result<Plan> {
    let body = section(readme, guide.heading)?;
    let body = body.find("\n### ").map_or(body, |at| &body[..=at]);
    let code = fenced(body, "rust,no_run")
        .into_iter()
        .next()
        .with_context(|| format!("no `rust,no_run` block in {:?}", guide.heading))?;
    let at = body.find("```rust").unwrap_or(body.len());
    let mut steps: Vec<Step> = sh_blocks(&body[..at])
        .into_iter()
        .map(Step::Setup)
        .collect();
    // The code is an app, so the user runs it. The README need not say how.
    steps.push(Step::Server(background_server("cargo run\n")?));
    steps.extend(sh_blocks(&body[at..]).into_iter().map(Step::Requests));
    Ok(Plan {
        code,
        config: guide.config.and_then(|file| config(body, file)),
        steps,
    })
}

/// Makes the install line of `krate` take the crate of the checkout `root`.
/// Gives the number of changed lines.
pub fn local_install(steps: &mut [Step], root: &Path, krate: &str) -> usize {
    let install = format!("cargo add {krate}");
    let line = format!("cargo add --path '{}/crates/{krate}'", root.display());
    let mut changed = 0;
    for step in steps {
        if let Step::Setup(text) = step {
            let lines = text.lines().map(|l| {
                if l.trim() == install {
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
fn report(
    guide: &Guide,
    steps: &[Step],
    outcomes: &[Outcome],
    minutes: f64,
    published: bool,
) -> String {
    let mut lines = vec![format!("{} quickstart: {}", guide.name, guide.heading)];
    lines.extend(
        outcomes
            .iter()
            // Block 0 is the config file: the run writes it, it does not type it.
            .map(|o| match o.block {
                0 => format!("  config: {} ({})", o.status, o.detail),
                n => format!("  block {n}: {} ({})", o.status, o.detail),
            }),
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
pub fn run(root: &Path, guide: &Guide, args: &Args) -> Result<()> {
    let readme = fs::read_string(root.join("README.md"))?;
    let Plan {
        code,
        config,
        mut steps,
    } = plan(&readme, guide)?;
    let port = guide.port;
    TcpListener::bind(("127.0.0.1", port))
        .with_context(|| format!("port {port} is in use; the README code uses it"))?;
    let work = fs::temp_dir()?;
    sh::cargo()
        .args(["new", "--quiet", "--vcs", "none", "app"])
        .dir(work.path())
        .run()?;
    let app = work.path().join("app");
    std::fs::write(app.join("src/main.rs"), code)?;
    let mut unnamed = None;
    if let (Some(file), Some(config)) = (guide.config, config) {
        if config.named {
            std::fs::write(app.join(file), config.text)?;
        } else {
            unnamed = Some(Outcome {
                block: 0,
                status: "FAILED",
                detail: format!("the text does not name the file of the toml block, {file}"),
            });
        }
    }
    let mut env: Vec<_> = CARGO_VARS
        .iter()
        .filter_map(|name| Some((*name, std::env::var_os(name)?)))
        .collect();
    if !args.published {
        local_install(&mut steps, root, guide.krate);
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
        port,
    };
    let (mut outcomes, log) = walk(&place, &steps, false)?;
    let minutes = started.elapsed().as_secs_f64() / 60.0;
    outcomes.extend(unnamed);
    let keep = root.join("target/quickstart");
    std::fs::create_dir_all(&keep)?;
    std::fs::write(keep.join(format!("{}.log", guide.name)), mask(&log))?;
    println!(
        "{}",
        report(guide, &steps, &outcomes, minutes, args.published)
    );
    let (total, bad) = unpasteable(&readme);
    println!(
        "  rust blocks of README.md that do not paste: {} of {total}",
        bad.len()
    );
    if outcomes.iter().any(|o| o.status == "FAILED") {
        let lines: Vec<&str> = log.lines().collect();
        let tail = lines[lines.len().saturating_sub(20)..].join("\n");
        bail!(
            "the {} quick start fails. Last lines of the session:\n{}",
            guide.name,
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
        let plan = plan(DOC, &EMBED).unwrap();
        assert_eq!(plan.code, "fn main() {}\n");
        assert_eq!(plan.steps.len(), 3);
        assert!(matches!(&plan.steps[0], Step::Setup(t) if t.contains("cargo add axum")));
        assert!(matches!(&plan.steps[1], Step::Server(t) if t.contains("cargo run &")));
        assert!(matches!(&plan.steps[2], Step::Requests(t) if t.starts_with("curl")));
    }

    #[test]
    fn a_section_with_no_code_has_no_plan() {
        assert!(plan("# T\n\n## Embed the core\n\ntext\n", &EMBED).is_err());
    }

    #[test]
    fn only_the_core_crate_comes_from_the_checkout() {
        let mut steps = plan(DOC, &EMBED).unwrap().steps;
        assert_eq!(local_install(&mut steps, Path::new("/r"), "san-mateo"), 1);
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
        let mut plan = plan(&readme, &EMBED).unwrap();
        assert_eq!(
            local_install(&mut plan.steps, Path::new("/r"), "san-mateo"),
            1
        );
        assert!(matches!(plan.steps.last(), Some(Step::Requests(_))));
    }

    const PLUGIN: &str = "# T\n\n### autumn-web\n\n```sh\ncargo add autumn-plugin-san-mateo\n```\n\n```rust,no_run\nfn main() {}\n```\n\nPut this in `autumn.toml`:\n\n```toml\na = 1\n```\n\n### autumn-harvest\n\n```toml\nb = 1\n```\n";

    #[test]
    fn the_config_needs_a_file_name_in_the_text_before_it() {
        let named = plan(PLUGIN, &AUTUMN).unwrap().config.unwrap();
        assert_eq!((named.text.as_str(), named.named), ("a = 1\n", true));
        // The name in the text before the code is not about the config.
        let moved = PLUGIN.replace("Put this in `autumn.toml`:", "").replace(
            "### autumn-web\n",
            "### autumn-web\n\nIt reads `autumn.toml`.\n",
        );
        assert!(!plan(&moved, &AUTUMN).unwrap().config.unwrap().named);
        assert_eq!(plan(DOC, &EMBED).unwrap().config, None);
    }

    #[test]
    fn the_readme_installs_the_plugin_names_its_config_and_asks_it() {
        let readme = fs::read_string(crate::repo_root().join("README.md")).unwrap();
        let mut plan = plan(&readme, &AUTUMN).unwrap();
        assert_eq!(
            local_install(&mut plan.steps, Path::new("/r"), AUTUMN.krate),
            1
        );
        assert!(plan.config.is_some_and(|c| c.named));
        assert!(matches!(plan.steps.last(), Some(Step::Requests(_))));
    }
}
