//! The JSON schema of the `[san_mateo]` table (issue #130). Run with the
//! feature `schemars`.

#![cfg(feature = "schemars")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;

use san_mateo::Settings;
use serde_json::{Value, json};

fn schema() -> Value {
    schemars::schema_for!(Settings).to_value()
}

/// Follows each `$ref`, the `anyOf` of an optional table, and the items of
/// a list, down to the schema of a table.
fn table<'a>(root: &'a Value, mut at: &'a Value) -> &'a Value {
    loop {
        if let Some(name) = at["$ref"].as_str() {
            at = root.pointer(name.trim_start_matches('#')).unwrap();
        } else if at["properties"].is_object() {
            return at;
        } else if at["items"].is_object() {
            at = &at["items"];
        } else {
            at = &at["anyOf"][0];
        }
    }
}

/// The schema of the table at `path`.
fn at<'a>(root: &'a Value, path: &[&str]) -> &'a Value {
    path.iter().fold(root, |parent, key| {
        table(root, &table(root, parent)["properties"][key])
    })
}

fn keys(table: &Value) -> BTreeSet<String> {
    table["properties"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect()
}

/// The keys that the parser takes, from its error for an unknown key.
fn parsed_keys(prefix: &str, suffix: &str) -> BTreeSet<String> {
    let text = format!("{prefix}zzz = 1{suffix}\n");
    let e = Settings::from_toml_str(&text).unwrap_err().to_string();
    let (_, expected) = e
        .split_once("unknown field `zzz`, expected ")
        .unwrap_or_else(|| panic!("{text}: {e}"));
    let line = expected.lines().next().unwrap();
    line.split('`')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

#[test]
fn the_schema_lists_each_key_of_each_table() {
    let root = schema();
    for (path, prefix, suffix) in [
        (&[][..], "", ""),
        (&["integration"], "[[integration]]\n", ""),
        (&["trusted_issuer"], "[[trusted_issuer]]\n", ""),
        (
            &["trusted_issuer", "integrations"],
            "[[trusted_issuer]]\nintegrations = [{ ",
            " }]",
        ),
        (
            &["trusted_issuer", "integrations", "rate"],
            "[[trusted_issuer]]\nintegrations = [{ rate = { ",
            " } }]",
        ),
        (&["trusted_workload"], "[[trusted_workload]]\n", ""),
        (&["txn_token"], "[txn_token]\n", ""),
        (
            &["txn_token", "integrations"],
            "[txn_token]\nintegrations = [{ ",
            " }]",
        ),
        (&["signal_issuer"], "[[signal_issuer]]\n", ""),
        (&["signal_transmitter"], "[signal_transmitter]\n", ""),
        (
            &["signal_transmitter", "stream"],
            "[[signal_transmitter.stream]]\n",
            "",
        ),
    ] {
        let table = at(&root, path);
        assert_eq!(keys(table), parsed_keys(prefix, suffix), "{path:?}");
        assert_eq!(table["additionalProperties"], json!(false), "{path:?}");
    }
    assert!(keys(at(&root, &["integration"])).contains("app_link"));
}

/// The parser takes one of the two names, never both.
#[test]
fn the_schema_of_a_remote_has_the_token_key_and_its_alias() {
    let root = schema();
    let remote = at(&root, &["remote"]);
    assert_eq!(
        keys(remote),
        ["bearer_env", "token_env", "url"].map(str::to_owned).into()
    );
    assert_eq!(
        remote["properties"]["bearer_env"]["deprecated"],
        json!(true)
    );
    assert_eq!(remote["required"], json!(["url"]));
    assert_eq!(
        remote["oneOf"],
        json!([{ "required": ["token_env"] }, { "required": ["bearer_env"] }])
    );
    let both =
        "[remote]\nurl = \"https://sm.example.com\"\ntoken_env = \"A\"\nbearer_env = \"B\"\n";
    let e = Settings::from_toml_str(both).unwrap_err().to_string();
    assert!(e.contains("duplicate field"), "{e}");
}

#[test]
fn the_schema_names_the_values_of_each_choice() {
    let text = schema().to_string();
    for value in ["aud_sub", "iss_sub", "opaque", "writes"] {
        assert!(text.contains(&format!("\"{value}\"")), "{value}");
    }
}
