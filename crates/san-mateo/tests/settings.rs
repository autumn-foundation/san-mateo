//! Integrations declared in TOML: parse, then apply to a store.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;

use common::*;
use san_mateo::service::APP_LINK;
use san_mateo::{Applied, Error, IntegrationPatch, Settings};

const FILE: &str = r#"
environment = "dev"

[[integration]]
key = "crm-main"
provider = "crm"
client_id = "cid"
client_secret_env = "CRM_SECRET"
scopes = ["read", "write"]

[[integration]]
key = "zen"
provider = "zen"
"#;

fn vars(name: &str) -> Option<String> {
    (name == "CRM_SECRET").then(|| "s3cr3t-value".to_owned())
}

#[tokio::test]
async fn apply_creates_then_updates() {
    let h = harness();
    let s = Settings::from_toml_str(FILE).unwrap();
    let done = h
        .san
        .apply_integrations(s.environment(), &s.integrations, vars)
        .await
        .unwrap();
    assert_eq!(
        done,
        vec![
            Applied::Created("crm-main".into()),
            Applied::Created("zen".into())
        ]
    );
    let crm = h.san.get_integration("dev", "crm-main").await.unwrap();
    assert_eq!(crm.client_id.as_deref(), Some("cid"));
    assert!(crm.has_client_secret);
    assert_eq!(crm.scopes, vec!["read", "write"]);
    assert!(
        !h.san
            .get_integration("dev", "zen")
            .await
            .unwrap()
            .has_client_secret
    );

    // A second run updates. A changed file changes the stored values.
    let changed = FILE
        .replace("client_id = \"cid\"\n", "")
        .replace("[\"read\", \"write\"]", "[\"read\"]");
    let s = Settings::from_toml_str(&changed).unwrap();
    let done = h
        .san
        .apply_integrations("dev", &s.integrations, vars)
        .await
        .unwrap();
    assert_eq!(done[0], Applied::Updated("crm-main".into()));
    let crm = h.san.get_integration("dev", "crm-main").await.unwrap();
    assert_eq!(crm.client_id, None);
    assert_eq!(crm.scopes, vec!["read"]);
    assert!(crm.has_client_secret);
}

#[tokio::test]
async fn apply_keeps_a_secret_that_the_file_does_not_name() {
    let h = harness();
    let s = Settings::from_toml_str(FILE).unwrap();
    h.san
        .apply_integrations("dev", &s.integrations, vars)
        .await
        .unwrap();
    h.san
        .update_integration(
            "dev",
            "zen",
            IntegrationPatch {
                client_secret: Some("from-the-api".into()),
                ..IntegrationPatch::default()
            },
        )
        .await
        .unwrap();
    h.san
        .apply_integrations("dev", &s.integrations, vars)
        .await
        .unwrap();
    assert!(
        h.san
            .get_integration("dev", "zen")
            .await
            .unwrap()
            .has_client_secret
    );
}

#[tokio::test]
async fn apply_names_an_unset_variable_and_never_its_value() {
    let h = harness();
    let s = Settings::from_toml_str(FILE).unwrap();
    let e = h
        .san
        .apply_integrations("dev", &s.integrations, |_| None)
        .await
        .unwrap_err();
    assert!(matches!(&e, Error::Invalid(m) if m.contains("CRM_SECRET")));
    let e = h
        .san
        .apply_integrations("dev", &s.integrations, |_| Some("  ".into()))
        .await
        .unwrap_err();
    assert!(matches!(&e, Error::Invalid(m) if m.contains("CRM_SECRET")));
    // Nothing was written.
    assert!(h.san.list_integrations("dev").await.unwrap().is_empty());
}

#[tokio::test]
async fn apply_refuses_another_provider_and_an_unknown_one() {
    let h = harness();
    let s = Settings::from_toml_str(FILE).unwrap();
    h.san
        .apply_integrations("dev", &s.integrations, vars)
        .await
        .unwrap();
    let moved =
        Settings::from_toml_str(&FILE.replace("provider = \"zen\"", "provider = \"crm\"")).unwrap();
    let e = h
        .san
        .apply_integrations("dev", &moved.integrations, vars)
        .await
        .unwrap_err();
    assert!(
        matches!(&e, Error::Invalid(m) if m.contains("provider zen")),
        "{e}"
    );

    let unknown =
        Settings::from_toml_str("[[integration]]\nkey = \"x\"\nprovider = \"nope\"\n").unwrap();
    let e = h
        .san
        .apply_integrations("dev", &unknown.integrations, vars)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::UnknownProvider(_)), "{e}");
    let e = h
        .san
        .apply_integrations("staging", &unknown.integrations, vars)
        .await
        .unwrap_err();
    assert!(!matches!(e, Error::UnknownIntegration(_)), "{e}");
}

#[tokio::test]
async fn a_missing_variable_late_in_the_file_changes_nothing() {
    let h = harness();
    let late = format!("{FILE}client_secret_env = \"ZEN_SECRET\"\n");
    let s = Settings::from_toml_str(&late).unwrap();
    let e = h
        .san
        .apply_integrations("dev", &s.integrations, vars)
        .await
        .unwrap_err();
    assert!(matches!(&e, Error::Invalid(m) if m.contains("ZEN_SECRET")));
    assert!(h.san.list_integrations("dev").await.unwrap().is_empty());
}

/// A GitHub App: its public link is `app_link` (issue #130).
const APP: &str = r#"
[[integration]]
key = "patches"
provider = "crm"
client_id = "42"
app_link = "https://github.com/apps/patches"
"#;

#[tokio::test]
async fn apply_puts_the_app_link_in_the_custom_config() {
    let h = harness();
    let apply = async |text: &str| {
        let s = Settings::from_toml_str(text).unwrap();
        h.san
            .apply_integrations("dev", &s.integrations, vars)
            .await
            .unwrap();
        h.san
            .get_integration("dev", "patches")
            .await
            .unwrap()
            .custom
    };
    let custom = apply(APP).await;
    assert_eq!(custom[APP_LINK], "https://github.com/apps/patches");

    // A new link replaces the stored one. The other custom keys stay.
    let both = BTreeMap::from([
        (
            APP_LINK.to_owned(),
            "https://github.com/apps/old".to_owned(),
        ),
        ("team".to_owned(), "core".to_owned()),
    ]);
    h.san
        .update_integration(
            "dev",
            "patches",
            IntegrationPatch {
                custom: Some(both),
                ..IntegrationPatch::default()
            },
        )
        .await
        .unwrap();
    let custom = apply(APP).await;
    assert_eq!(custom[APP_LINK], "https://github.com/apps/patches");
    assert_eq!(custom["team"], "core");

    // A file with no link keeps the stored one: the API can set it too.
    let silent = APP.replace("app_link = \"https://github.com/apps/patches\"\n", "");
    assert_eq!(apply(&silent).await, custom);
}
