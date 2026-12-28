//! Fitness function for "the SQLite store has one body" (ADR 0036, review
//! of 2026-12-28).
//!
//! `SqliteStore` and `DoStore` compile the same file,
//! `crates/san-mateo-sqlite/src/store.rs`. So no test must compare two
//! copies. This test makes sure that a second copy does not come back.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};

/// The file that holds the body.
const BODY: &str = "san-mateo-sqlite/src/store.rs";

/// Each `.rs` file under `dir`.
fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The non-test code of a file, with no line comments.
fn code_only(src: &str) -> String {
    let end = src.find("\n#[cfg(test)]\nmod tests").unwrap_or(src.len());
    src[..end]
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The files of the two crates whose code has `needle`, from `crates/`.
fn files_with(needle: &str) -> Vec<String> {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut files = Vec::new();
    for name in ["san-mateo-sqlite", "san-mateo-workers"] {
        sources(&crates.join(name).join("src"), &mut files);
    }
    let mut out: Vec<String> = files
        .iter()
        .filter(|f| code_only(&fs::read_to_string(f).unwrap()).contains(needle))
        .map(|f| {
            let path = f.strip_prefix(crates).unwrap();
            path.to_str().unwrap().replace('\\', "/")
        })
        .collect();
    out.sort();
    out
}

#[test]
fn the_sqlite_stores_have_one_body() {
    assert_eq!(
        files_with("impl Store for"),
        [BODY],
        "write a store method once, in {BODY}. SqliteStore and DoStore \
         compile that file (ADR 0036)"
    );
}

#[test]
fn the_statements_on_the_tables_are_in_the_body() {
    // `sm_schema_migrations` in `is_migrated` is only in `SqliteStore`: a
    // Durable Object has no plan command.
    let mut files = files_with(" sm_");
    files.retain(|f| f != BODY && !f.ends_with("/schema.rs"));
    assert!(
        files.is_empty(),
        "write each statement on a San Mateo table in {BODY} (ADR 0036): {files:?}"
    );
}
