//! The docs name each error code of a refused grant call.
//!
//! An agent that gets a refusal has only its code. The README has one table
//! with every code, and the other docs link to it. A new `GRANT_*` verdict
//! fails here until it is in the table.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use san_mateo::Error;
use serde_json::Value;

/// The README section with the table.
const SECTION: &str = "### When a grant refuses a call";

/// The link target of [`SECTION`].
const ANCHOR: &str = "#when-a-grant-refuses-a-call";

fn read(path: &str) -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    std::fs::read_to_string(root.join(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// Each code that a grant refusal can have, with its HTTP status.
fn refusals() -> BTreeMap<String, u16> {
    (0..=u8::MAX)
        .map(Error::GrantRefused)
        .map(|e| (e.code().to_owned(), e.status()))
        .collect()
}

/// The `| status | code | ... |` rows of the README section.
fn documented(readme: &str) -> BTreeMap<String, u16> {
    let section = readme.split_once(SECTION).map_or("", |(_, rest)| rest);
    let section = section.split("\n#").next().unwrap_or_default();
    section
        .lines()
        .filter_map(|line| {
            let mut cells = line.split('|').skip(1).map(str::trim);
            let status = cells.next()?.parse().ok()?;
            Some((cells.next()?.trim_matches('`').to_owned(), status))
        })
        .collect()
}

/// The error statuses that `openapi.yaml` gives for an operation.
fn statuses(spec: &Value, path: &str, method: &str) -> BTreeSet<u16> {
    spec["paths"][path][method]["responses"]
        .as_object()
        .expect("responses")
        .keys()
        .filter_map(|s| s.parse().ok())
        .collect()
}

#[test]
fn the_readme_table_has_each_refusal_code_with_its_status() {
    assert_eq!(documented(&read("README.md")), refusals());
}

#[test]
fn the_python_docs_link_to_the_table() {
    for path in [
        "crates/san-mateo-python/README.md",
        "crates/san-mateo-python/python/san_mateo/_errors.py",
    ] {
        assert!(read(path).contains(ANCHOR), "{path}: no link to {ANCHOR}");
    }
}

#[test]
fn the_openapi_document_has_each_status_of_a_refused_call() {
    let spec: Value =
        serde_norway::from_str(&read("crates/san-mateo/openapi.yaml")).expect("openapi.yaml");
    // The token of the connection is expired and its refresh failed.
    let refresh = Error::RefreshCooldown.status();
    let grant: BTreeSet<u16> = refusals().into_values().collect();
    let mut calls = vec![("/grant/tools/{key}/{name}", "post", grant.clone())];
    for method in ["get", "post", "put", "patch", "delete"] {
        let with_refresh = grant.iter().copied().chain([refresh]).collect();
        calls.push(("/grant/proxy/{key}/{path}", method, with_refresh));
        calls.push(("/proxy/{path}", method, BTreeSet::from([refresh])));
    }
    let missing: Vec<_> = calls
        .iter()
        .flat_map(|(path, method, want)| {
            let have = statuses(&spec, path, method);
            want.difference(&have)
                .map(|s| format!("{method} {path}: {s}"))
                .collect::<Vec<_>>()
        })
        .collect();
    assert!(missing.is_empty(), "not in openapi.yaml: {missing:#?}");
}
