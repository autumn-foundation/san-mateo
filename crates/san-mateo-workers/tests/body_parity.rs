//! Fitness function for the rule "`DoStore` has the code of `SqliteStore`.
//! Change both" (CLAUDE.md, ADR 0036, review of 2026-12-21).
//!
//! `sql_parity` compares the SQL text. In the five commits that changed
//! both stores from 2026-12-16 to 2026-12-20, the SQL text was 13 % of the
//! added lines. The other 87 % was the Rust code around the SQL: the
//! parameters, the row reads, the transactions. This test compares that
//! code. Each function of `store.rs` and `rows.rs` that both crates have
//! must have the same body, after this normalisation: no comments, no
//! white space, no comma before a closing bracket, `rusqlite::` is
//! `sql::` and `SqliteStore` is `DoStore`.
//!
//! A function that only one store has, or that must be different, goes in
//! a list below with its reason. So a shared module (ADR 0036) can take
//! each other function as it is.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

const SQLITE_STORE: &str = include_str!("../../san-mateo-sqlite/src/store.rs");
const SQLITE_ROWS: &str = include_str!("../../san-mateo-sqlite/src/rows.rs");
const DO_STORE: &str = include_str!("../src/store.rs");
const DO_ROWS: &str = include_str!("../src/rows.rs");

/// The functions that only `SqliteStore` has. They open, set up and hold
/// its `rusqlite` connections. `is_migrated` is for `san-mateo plan`, and a
/// Durable Object has no plan command.
const SQLITE_ONLY_FNS: &[&str] = &[
    "is_migrated",
    "open",
    "open_in_memory",
    "prepare",
    "prepare_connected",
    "run",
    "setup",
    "wait_idle",
    "with_connector",
    "write_tx",
];

/// The functions that only `DoStore` has.
const DO_ONLY_FNS: &[&str] = &["new"];

/// The functions that both stores have with a different body, and the
/// reason.
const DIFFERENT_FNS: &[(&str, &str)] = &[
    (
        "fmt",
        "the Debug output of SqliteStore names its connection source",
    ),
    ("us", "a Durable Object takes integers only up to 2^53 - 1"),
    (
        "list_environment_grant_calls",
        "the first page starts at -JS_SAFE, not i64::MIN, on a Durable Object",
    ),
    ("migrate", "the sql shim takes params![], not []"),
    ("read", "SqliteStore gets a connection from its source"),
    ("write", "SqliteStore gets a connection from its source"),
];

/// Removes the `#[cfg(test)] mod tests` block at the end of a file.
fn code_only(src: &str) -> &str {
    src.find("\n#[cfg(test)]\nmod tests")
        .map_or(src, |at| &src[..at])
}

/// `src` with no comments and no white space outside of string literals.
/// Then `rusqlite::` is `sql::`, `SqliteStore` is `DoStore`, and a comma
/// before a closing bracket is gone (rustfmt adds it to a long list).
fn normalise(src: &str) -> String {
    let chars: Vec<char> = src.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '/' if chars.get(i + 1) == Some(&'/') => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            '/' if chars.get(i + 1) == Some(&'*') => {
                panic!("a block comment: add it to the parser of body_parity.rs")
            }
            '"' => {
                out.push('"');
                i += 1;
                while chars[i] != '"' {
                    if chars[i] == '\\' {
                        out.push(chars[i]);
                        i += 1;
                    }
                    out.push(chars[i]);
                    i += 1;
                }
                out.push('"');
                i += 1;
            }
            // A char literal such as '\'' or '{'. A lifetime has no closing
            // quote at i + 2, so it stays as it is.
            '\'' if chars.get(i + 1) == Some(&'\\') => {
                out.extend(&chars[i..i + 4]);
                i += 4;
            }
            '\'' if chars.get(i + 2) == Some(&'\'') => {
                out.extend(&chars[i..i + 3]);
                i += 3;
            }
            c if c.is_whitespace() => i += 1,
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    out.replace("rusqlite::", "sql::")
        .replace("SqliteStore", "DoStore")
        .replace(",)", ")")
        .replace(",]", "]")
        .replace(",}", "}")
}

/// The index after the `}` that closes the `{` at `open`. It skips string
/// and char literals.
fn close_of(s: &[char], open: usize) -> usize {
    let mut depth = 0;
    let mut i = open;
    loop {
        match s[i] {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return i + 1;
                }
            }
            '"' => {
                i += 1;
                while s[i] != '"' {
                    i += if s[i] == '\\' { 2 } else { 1 };
                }
            }
            '\'' if s.get(i + 1) == Some(&'\\') => i += 3,
            '\'' if s.get(i + 2) == Some(&'\'') => i += 2,
            _ => {}
        }
        i += 1;
    }
}

/// Each function with a body in the normalised `files`, by name. A name
/// that comes more than once gets `#2`, `#3` and so on.
fn functions(files: &[&str]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for file in files {
        let s: Vec<char> = normalise(code_only(file)).chars().collect();
        let mut i = 0;
        while i + 2 < s.len() {
            // White space is gone, so "fn" follows a token end such as
            // `}`, `;`, `]`, `{`, `)`, or the words `pub`, `const`,
            // `async` and `unsafe`.
            let after_word = ["pub", "const", "async", "unsafe", "pub(crate)"]
                .iter()
                .any(|w| {
                    let w: Vec<char> = w.chars().collect();
                    i >= w.len() && s[i - w.len()..i] == w[..]
                });
            let starts = i == 0 || matches!(s[i - 1], '}' | ';' | ']' | '{' | ')') || after_word;
            if starts
                && s[i] == 'f'
                && s[i + 1] == 'n'
                && (s[i + 2].is_alphabetic() || s[i + 2] == '_')
            {
                let name: String = s[i + 2..]
                    .iter()
                    .take_while(|c| c.is_alphanumeric() || **c == '_')
                    .collect();
                // A function with no body (in a trait) ends at `;` first.
                let brace = s[i..].iter().position(|c| *c == '{').map(|p| p + i);
                let semi = s[i..].iter().position(|c| *c == ';').map(|p| p + i);
                if let Some(open) = brace.filter(|b| semi.is_none_or(|x| *b < x)) {
                    let end = close_of(&s, open);
                    let n = seen.entry(name.clone()).or_insert(0);
                    *n += 1;
                    let key = if *n == 1 { name } else { format!("{name}#{n}") };
                    out.insert(key, s[i..end].iter().collect());
                    i = end;
                    continue;
                }
            }
            i += 1;
        }
    }
    out
}

/// The name of a key, less a `#2` suffix.
fn base(key: &str) -> &str {
    key.split('#').next().unwrap_or(key)
}

#[test]
fn do_store_has_the_code_of_sqlite_store() {
    let sqlite = functions(&[SQLITE_STORE, SQLITE_ROWS]);
    let durable = functions(&[DO_STORE, DO_ROWS]);
    // A floor, so that a parse error that finds no functions does not pass.
    assert!(durable.len() >= 90, "{} functions", durable.len());
    let only_sqlite: Vec<&String> = sqlite
        .keys()
        .filter(|k| !durable.contains_key(*k) && !SQLITE_ONLY_FNS.contains(&base(k)))
        .collect();
    let only_do: Vec<&String> = durable
        .keys()
        .filter(|k| !sqlite.contains_key(*k) && !DO_ONLY_FNS.contains(&base(k)))
        .collect();
    let different: Vec<&String> = sqlite
        .iter()
        .filter(|(k, body)| {
            durable.get(*k).is_some_and(|d| d != *body)
                && !DIFFERENT_FNS.iter().any(|(n, _)| *n == base(k))
        })
        .map(|(k, _)| k)
        .collect();
    assert!(
        only_sqlite.is_empty() && only_do.is_empty() && different.is_empty(),
        "DoStore and SqliteStore must have the same code (CLAUDE.md, ADR 0036). \
         Make the same change in crates/san-mateo-sqlite/src and \
         crates/san-mateo-workers/src. If a function must be different, add \
         it with its reason to SQLITE_ONLY_FNS, DO_ONLY_FNS or DIFFERENT_FNS.\n\
         only in SqliteStore: {only_sqlite:#?}\nonly in DoStore: {only_do:#?}\n\
         different body: {different:#?}"
    );
}

#[test]
fn every_allowed_difference_is_still_a_difference() {
    // An entry that is no longer true would hide a new difference.
    let sqlite = functions(&[SQLITE_STORE, SQLITE_ROWS]);
    let durable = functions(&[DO_STORE, DO_ROWS]);
    for name in SQLITE_ONLY_FNS {
        assert!(
            sqlite.keys().any(|k| base(k) == *name) && !durable.keys().any(|k| base(k) == *name),
            "SQLITE_ONLY_FNS: {name}"
        );
    }
    for name in DO_ONLY_FNS {
        assert!(
            durable.keys().any(|k| base(k) == *name) && !sqlite.keys().any(|k| base(k) == *name),
            "DO_ONLY_FNS: {name}"
        );
    }
    for (name, _) in DIFFERENT_FNS {
        assert!(
            sqlite
                .iter()
                .any(|(k, b)| base(k) == *name && durable.get(k).is_some_and(|d| d != b)),
            "DIFFERENT_FNS: {name}"
        );
    }
}

#[test]
fn the_body_check_sees_changes() {
    let src = "/// doc\npub fn a(x: i64) -> rusqlite::Result<()> {\n    // note\n    \
               let s = \"{ }\"; let c = '{'; Ok(())\n}\n\
               trait T { fn b(&self); }\n\
               impl T for SqliteStore { fn b(&self) { g(1) } }\n\
               #[cfg(test)]\nmod tests { fn c() {} }";
    let fns = functions(&[src]);
    assert_eq!(fns.len(), 2, "{fns:#?}");
    assert_eq!(
        fns["a"],
        "fna(x:i64)->sql::Result<()>{lets=\"{ }\";letc='{';Ok(())}"
    );
    assert_eq!(fns["b"], "fnb(&self){g(1)}");
    let other = functions(&["fn b(&self) { g(2) }"]);
    let wrapped = functions(&["fn b(&self) {\n    g(\n        1,\n    )\n}"]);
    assert_eq!(fns["b"], wrapped["b"]);
    assert_ne!(fns["b"], other["b"]);
}
