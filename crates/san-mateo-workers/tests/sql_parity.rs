//! Fitness function for the rule "`DoStore` has the SQL of `SqliteStore`.
//! Change both" (CLAUDE.md, ADR 0029). ADR 0036 keeps the two copies and
//! uses this test to hold them equal.
//!
//! The conformance suite finds a change of behaviour in one copy. It does
//! not find a change that keeps the behaviour, for example a new `ORDER BY`
//! that lets SQLite read an index. This test compares the text: each string
//! literal of the code (not the tests) of `store.rs` and `rows.rs` in the
//! two crates, as a multiset.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

const SQLITE_STORE: &str = include_str!("../../san-mateo-sqlite/src/store.rs");
const SQLITE_ROWS: &str = include_str!("../../san-mateo-sqlite/src/rows.rs");
const DO_STORE: &str = include_str!("../src/store.rs");
const DO_ROWS: &str = include_str!("../src/rows.rs");

/// The literals that only `SqliteStore` has. They open and check its
/// `rusqlite` connections. They are not SQL of an operation. The `SELECT`
/// is `SqliteStore::is_migrated`, for `san-mateo plan`. A Durable Object
/// has no plan command.
const SQLITE_ONLY: &[&str] = &[
    "SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE type = 'table' \
     AND name = 'sm_schema_migrations')",
    "SqliteStore",
    "WAL",
    "connector",
    "foreign_keys",
    "journal_mode",
    "shared",
    "source",
    "the connection has no database file",
    "the connection is in a transaction",
    "the journal mode is {mode}, not wal",
    "wal",
];

/// The literals that only `DoStore` has. They are its name and the errors
/// of the `sql` shim.
const DO_ONLY: &[&str] = &[
    "DoStore",
    "the same shape as the reads",
    "the same shape as the writes of SqliteStore",
    "the write gave no value",
];

/// Removes the `#[cfg(test)] mod tests` block at the end of a file.
fn code_only(src: &str) -> &str {
    src.find("\n#[cfg(test)]\nmod tests")
        .map_or(src, |at| &src[..at])
}

/// Each string literal of `src`, with comments removed, the line
/// continuations of Rust joined and each run of white space made one space.
fn literals(src: &str) -> Vec<String> {
    let chars: Vec<char> = src.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '/' if chars.get(i + 1) == Some(&'/') => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            // A char literal such as '"' or '\''. A lifetime has no
            // closing quote at i + 2, so it stays as it is.
            '\'' if chars.get(i + 1) == Some(&'\\') => i += 4,
            '\'' if chars.get(i + 2) == Some(&'\'') => i += 3,
            '"' => {
                let mut text = String::new();
                i += 1;
                while i < chars.len() && chars[i] != '"' {
                    if chars[i] == '\\' && chars.get(i + 1) == Some(&'\n') {
                        // A line continuation: skip the white space after it.
                        i += 2;
                        while i < chars.len() && chars[i].is_whitespace() {
                            i += 1;
                        }
                        text.push(' ');
                        continue;
                    }
                    if chars[i] == '\\' {
                        text.push(chars[i]);
                        i += 1;
                    }
                    text.push(chars[i]);
                    i += 1;
                }
                out.push(text.split_whitespace().collect::<Vec<_>>().join(" "));
                i += 1;
            }
            _ => i += 1,
        }
    }
    out
}

/// The multiset of the literals of `files`, less the ones in `only`.
fn sql_of(files: &[&str], only: &[&str]) -> BTreeMap<String, usize> {
    let mut set = BTreeMap::new();
    for file in files {
        for lit in literals(code_only(file)) {
            if !only.contains(&lit.as_str()) {
                *set.entry(lit).or_insert(0) += 1;
            }
        }
    }
    set
}

/// The literals that one side has more times than the other side.
fn difference(a: &BTreeMap<String, usize>, b: &BTreeMap<String, usize>) -> Vec<String> {
    a.iter()
        .filter(|(lit, n)| b.get(*lit).copied().unwrap_or(0) < **n)
        .map(|(lit, _)| lit.clone())
        .collect()
}

#[test]
fn do_store_has_the_sql_of_sqlite_store() {
    let sqlite = sql_of(&[SQLITE_STORE, SQLITE_ROWS], SQLITE_ONLY);
    let durable = sql_of(&[DO_STORE, DO_ROWS], DO_ONLY);
    // A floor, so that a parse error that finds no literals does not pass.
    assert!(sqlite.len() >= 80, "{} literals", sqlite.len());
    let only_sqlite = difference(&sqlite, &durable);
    let only_do = difference(&durable, &sqlite);
    assert!(
        only_sqlite.is_empty() && only_do.is_empty(),
        "DoStore and SqliteStore must have the same SQL (CLAUDE.md, ADR 0036). \
         Make the same change in crates/san-mateo-sqlite/src and \
         crates/san-mateo-workers/src. If a literal is not SQL, add it to \
         SQLITE_ONLY or DO_ONLY.\nonly in SqliteStore: {only_sqlite:#?}\n\
         only in DoStore: {only_do:#?}"
    );
}

#[test]
fn every_allowed_difference_is_still_in_its_file() {
    // An entry for a literal that is gone would hide a new copy of it.
    let sqlite = literals(code_only(SQLITE_STORE));
    let durable: Vec<String> = [DO_STORE, DO_ROWS]
        .iter()
        .flat_map(|f| literals(code_only(f)))
        .collect();
    for lit in SQLITE_ONLY {
        assert!(sqlite.iter().any(|l| l == lit), "SQLITE_ONLY: {lit}");
    }
    for lit in DO_ONLY {
        assert!(durable.iter().any(|l| l == lit), "DO_ONLY: {lit}");
    }
}

#[test]
fn the_sql_check_sees_changes() {
    let src = "const A: &str = \"SELECT a \\\n     FROM t\"; // \"comment\"\n\
               fn f() { let c = '\"'; g(\"x  y\"); }\n\
               #[cfg(test)]\nmod tests { const B: &str = \"test only\"; }";
    assert_eq!(literals(code_only(src)), ["SELECT a FROM t", "x y"]);
    let one = sql_of(&["\"SELECT 1\" \"SELECT 1\""], &[]);
    let other = sql_of(&["\"SELECT 1\" \"SELECT 2\""], &[]);
    assert_eq!(difference(&one, &other), ["SELECT 1"]);
    assert_eq!(difference(&other, &one), ["SELECT 2"]);
}
