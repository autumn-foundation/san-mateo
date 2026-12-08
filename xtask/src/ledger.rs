//! `cargo xtask ledger`: the database profile of San Mateo.
//!
//! It runs the `ledger` bench of `san-mateo-server`. The bench fills a
//! store with a production-shaped fixture, runs the workloads through the
//! public entry points and writes a profile for each store and size. The
//! counters do not use the clock: SQLite statements and VM steps, and
//! Postgres calls and shared buffers from `pg_stat_statements`.
//!
//! The Postgres profile deletes all data in the database of
//! `SAN_MATEO_LEDGER_DATABASE_URL`. Give it a database of its own, with
//! `shared_preload_libraries = 'pg_stat_statements'`.

use std::path::{Path, PathBuf};

use smop::prelude::*;

/// The variable with the Postgres URL of the profile.
pub const DATABASE_ENV: &str = "SAN_MATEO_LEDGER_DATABASE_URL";

/// The arguments of `cargo xtask ledger`.
#[derive(Debug, clap::Args)]
pub struct Args {
    /// The store to profile: `sqlite`, `postgres` or `all`.
    #[arg(long, default_value = "all")]
    store: String,
    /// The numbers of `prod` connections, one profile for each.
    #[arg(long, default_value = "500,2000,8000")]
    sizes: String,
    /// The directory for the profiles. Relative to the repository root.
    #[arg(long, default_value = "target/ledger")]
    out: PathBuf,
}

/// The `cargo` arguments that run the bench.
fn bench_args(args: &Args, out: &Path) -> Vec<String> {
    let mut v: Vec<String> = [
        "bench",
        "--locked",
        "-p",
        "san-mateo-server",
        "--features",
        "sqlite",
        "--bench",
        "ledger",
        "--",
        "--store",
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    v.push(args.store.clone());
    v.push("--sizes".to_owned());
    v.push(args.sizes.clone());
    v.push("--out".to_owned());
    v.push(out.display().to_string());
    v
}

/// Runs the profile.
pub fn run(root: &Path, args: &Args) -> Result<()> {
    ensure!(
        matches!(args.store.as_str(), "sqlite" | "postgres" | "all"),
        "--store takes sqlite, postgres or all"
    );
    if args.store != "sqlite" {
        ensure!(
            std::env::var_os(DATABASE_ENV).is_some(),
            "set {DATABASE_ENV} to a Postgres database of its own, or use --store sqlite"
        );
    }
    let out = root.join(&args.out);
    sh::cargo()
        .args(bench_args(args, &out))
        .dir(root)
        .echo()
        .run()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bench_gets_an_absolute_out_directory() {
        let args = Args {
            store: "sqlite".to_owned(),
            sizes: "10".to_owned(),
            out: PathBuf::from("target/ledger"),
        };
        let v = bench_args(&args, &Path::new("/repo").join(&args.out));
        let tail: Vec<&str> = v
            .iter()
            .skip_while(|a| *a != "--")
            .map(String::as_str)
            .collect();
        assert_eq!(
            tail,
            [
                "--",
                "--store",
                "sqlite",
                "--sizes",
                "10",
                "--out",
                "/repo/target/ledger"
            ]
        );
        assert!(v.iter().any(|a| a == "--locked"));
    }
}
