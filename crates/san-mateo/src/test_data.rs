//! Keys and secrets of the unit tests that must not change, read from
//! `tests/data` at run time.
//!
//! A golden value or a known-answer vector needs a fixed key. The key is
//! in a data file, not in the source: `CodeQL`
//! (`rust/hard-coded-cryptographic-value`) reports a key in the source,
//! also in a test.

#![allow(clippy::unwrap_used)]

/// Returns the text of `tests/data/{name}`, with no end of line.
pub fn text(name: &str) -> String {
    let path = format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(path).unwrap().trim_end().to_owned()
}

/// Returns the 32-byte key in hex in `tests/data/{name}`.
pub fn key(name: &str) -> [u8; 32] {
    hex::decode(text(name)).unwrap().try_into().unwrap()
}
