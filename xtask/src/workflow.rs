//! `cargo xtask harvest-workflow-twice`: run two `harvest_workflow`
//! examples at the same time on one database.
//!
//! Each run uses its own ids, so two runs must not disturb each other.
//! The check prints the output of both runs, then fails when either one
//! failed.

use std::path::Path;

use smop::prelude::*;

/// Builds the example, starts two runs, and waits for both.
pub fn run_twice(root: &Path) -> Result<()> {
    ensure!(
        std::env::var_os("DATABASE_URL").is_some(),
        "set DATABASE_URL to a Postgres database"
    );
    sh::cargo()
        .args([
            "build",
            "--locked",
            "-p",
            "san-mateo-harvest",
            "--example",
            "harvest_workflow",
        ])
        .dir(root)
        .echo()
        .run()?;
    let metadata = sh::cargo()
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .dir(root)
        .quiet()
        .output()?;
    let bin = crate::smoke::target_directory(&metadata)?.join("debug/examples/harvest_workflow");
    let first = sh::cmd(&bin).dir(root).keep_output().spawn()?;
    let second = sh::cmd(&bin).dir(root).keep_output().spawn()?;
    let results = [first.wait_with_output()?, second.wait_with_output()?];
    for (n, result) in results.iter().enumerate() {
        println!("--- run {} (exit code {}) ---", n + 1, result.code());
        print!("{}{}", result.stdout(), result.stderr());
    }
    ensure!(
        results.iter().all(smop::sh::Captured::success),
        "a harvest_workflow run failed"
    );
    Ok(())
}
