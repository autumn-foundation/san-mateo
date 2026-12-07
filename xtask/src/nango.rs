//! `cargo xtask nango-catalog`: download the full Nango catalog.
//!
//! The AC1 parse test reads the catalog when `SAN_MATEO_NANGO_PROVIDERS`
//! names it. The repository does not hold a copy (ADR 0001). The commit is
//! pinned, so a new upstream entry cannot break a run.

use std::io::Write as _;
use std::path::PathBuf;

use smop::prelude::*;

/// The pinned Nango commit.
pub const NANGO_REV: &str = "bd2d9111d640c799cce54e2768dc3b1ef14a00a9";

/// The variable that the parse test reads.
const VARIABLE: &str = "SAN_MATEO_NANGO_PROVIDERS";

/// Arguments of `cargo xtask nango-catalog`.
#[derive(Debug, clap::Args)]
pub struct Args {
    /// Where to write the catalog. The default is `nango-providers.yaml`
    /// in `RUNNER_TEMP`, or in the system temp directory.
    #[arg(long)]
    out: Option<PathBuf>,
}

/// The URL of the catalog at a commit.
pub fn catalog_url(rev: &str) -> String {
    format!(
        "https://raw.githubusercontent.com/NangoHQ/nango/{rev}/packages/providers/providers.yaml"
    )
}

/// Downloads the catalog. In GitHub Actions, it also sets the variable for
/// the next steps through `GITHUB_ENV`.
pub fn run(args: &Args) -> Result<()> {
    let out = args.out.clone().unwrap_or_else(|| {
        std::env::var_os("RUNNER_TEMP")
            .map_or_else(std::env::temp_dir, PathBuf::from)
            .join("nango-providers.yaml")
    });
    let url = catalog_url(NANGO_REV);
    println!("download {url}");
    let text = script::retry(4, std::time::Duration::from_secs(1), || http::get(&url))?;
    ensure!(
        text.contains("display_name:"),
        "{url} is not a Nango catalog"
    );
    fs::write_string(&out, &text)?;
    let line = format!("{VARIABLE}={}", out.display());
    match std::env::var_os("GITHUB_ENV") {
        Some(env_file) => {
            let mut file = std::fs::OpenOptions::new().append(true).open(env_file)?;
            writeln!(file, "{line}")?;
        }
        None => println!("export {line}"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_url_pins_the_commit() {
        let url = catalog_url(NANGO_REV);
        assert!(url.contains(NANGO_REV));
        assert!(url.ends_with("/packages/providers/providers.yaml"));
        assert_eq!(NANGO_REV.len(), 40);
    }
}
