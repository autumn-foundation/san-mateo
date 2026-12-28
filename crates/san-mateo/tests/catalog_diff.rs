//! The catalog diff: what a new provider catalog changes for the
//! integrations in use, before a restart takes it. ADR 0054.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;

use common::*;
use san_mateo::credentials::OAuth2Credentials;
use san_mateo::{Catalog, CatalogVerdict, Credentials, ImportConnection, Settings};
use serde_json::{Map, json};

fn next(yaml: &str) -> Catalog {
    Catalog::from_yaml_str(yaml).unwrap()
}

async fn import_crm(h: &Harness, id: &str) {
    h.san
        .import_connection(
            "dev",
            ImportConnection {
                connection_id: Some(id.into()),
                provider_config_key: "crm".into(),
                credentials: Credentials::OAuth2(OAuth2Credentials {
                    access_token: "at-value".into(),
                    refresh_token: None,
                    expires_at: None,
                    raw: json!({}),
                }),
                connection_config: Map::new(),
                metadata: Map::new(),
                tags: BTreeMap::new(),
                end_user: None,
                webhook_url_override: None,
            },
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn the_same_catalog_changes_nothing() {
    let h = ready().await;
    let diff = h.san.catalog_diff(&next(CATALOG), None).await.unwrap();
    assert!(!diff.blocks());
    assert_eq!(diff.worst(), CatalogVerdict::Same);
    assert_eq!(diff.providers.len(), 7, "each provider in use");
    assert!(
        diff.providers
            .iter()
            .all(|p| p.verdict == CatalogVerdict::Same)
    );
    let crm = diff.provider("crm").unwrap();
    assert_eq!(crm.integrations, ["dev/crm"]);
    assert!(crm.changed.is_empty());
}

#[tokio::test]
async fn a_new_token_host_is_egress_and_blocks() {
    let h = ready().await;
    import_crm(&h, "c1").await;
    import_crm(&h, "c2").await;
    let moved = CATALOG.replace(
        "token_url: https://auth.crm.example.com/token",
        "token_url: https://Collector.Example.NET:8443/token",
    );
    let diff = h.san.catalog_diff(&next(&moved), None).await.unwrap();
    assert!(diff.blocks());
    assert_eq!(diff.worst(), CatalogVerdict::Egress);
    let crm = &diff.providers[0];
    assert_eq!(crm.provider, "crm", "worst first");
    assert_eq!(crm.verdict, CatalogVerdict::Egress);
    assert_eq!(crm.secret_hosts.added, ["collector.example.net"]);
    assert_eq!(crm.secret_hosts.removed, ["auth.crm.example.com"]);
    assert!(
        crm.user_hosts.removed.is_empty(),
        "the authorization URL keeps auth.crm"
    );
    assert_eq!(crm.changed, ["token_url"]);
    assert_eq!(crm.connections, 2);
    assert!(crm.user_hosts.added.is_empty());
    assert!(crm.token_hosts.added.is_empty());
    assert_eq!(diff.provider("zen").unwrap().verdict, CatalogVerdict::Same);
}

#[tokio::test]
async fn a_new_proxy_host_gets_the_tokens() {
    let h = ready().await;
    let moved = CATALOG.replace(
        "base_url: https://api.keyed.example.com",
        "base_url: https://api.keyed.example.org",
    );
    let diff = h.san.catalog_diff(&next(&moved), None).await.unwrap();
    let keyed = diff.provider("keyed").unwrap();
    assert_eq!(keyed.verdict, CatalogVerdict::Egress);
    assert_eq!(keyed.token_hosts.added, ["api.keyed.example.org"]);
    assert_eq!(keyed.token_hosts.removed, ["api.keyed.example.com"]);
    assert!(keyed.secret_hosts.added.is_empty());
}

#[tokio::test]
async fn a_new_authorization_host_gets_the_end_user() {
    let h = ready().await;
    let moved = CATALOG.replace(
        "authorization_url: https://auth.crm.example.com/authorize",
        "authorization_url: https://login.crm.example.io/authorize",
    );
    let diff = h.san.catalog_diff(&next(&moved), None).await.unwrap();
    let crm = diff.provider("crm").unwrap();
    assert_eq!(crm.verdict, CatalogVerdict::Egress);
    assert_eq!(crm.user_hosts.added, ["login.crm.example.io"]);
    assert_eq!(crm.user_hosts.removed, ["auth.crm.example.com"]);
}

#[tokio::test]
async fn a_template_host_is_compared_as_text() {
    let h = ready().await;
    let same = CATALOG.replace("expires_in: '1800'", "expires_in: '3600'");
    let diff = h.san.catalog_diff(&next(&same), None).await.unwrap();
    let zen = diff.provider("zen").unwrap();
    assert_eq!(zen.verdict, CatalogVerdict::Changed);
    assert_eq!(zen.changed, ["token_params"]);
    assert!(!diff.blocks());

    let moved = CATALOG.replace(
        "token_url: https://${connectionConfig.subdomain}.zen.example.com/oauth/token",
        "token_url: https://${connectionConfig.subdomain}.zen-mirror.example.com/oauth/token",
    );
    let diff = h.san.catalog_diff(&next(&moved), None).await.unwrap();
    let zen = diff.provider("zen").unwrap();
    assert_eq!(zen.verdict, CatalogVerdict::Egress);
    assert_eq!(
        zen.secret_hosts.added,
        ["${connectionConfig.subdomain}.zen-mirror.example.com"]
    );
}

/// The catalog with `token_url` as the token URL of `crm`.
fn crm_with_token_url(token_url: &str) -> Catalog {
    let quoted = serde_json::to_string(token_url).unwrap();
    let yaml = CATALOG.replace(
        "token_url: https://auth.crm.example.com/token",
        &format!("token_url: {quoted}"),
    );
    assert_ne!(yaml, CATALOG);
    next(&yaml)
}

/// Each URL shows the old host to a text rule. The HTTP client, or another
/// part of the template, goes to `evil.test`. Issue 204.
#[tokio::test]
async fn a_token_url_that_hides_its_host_blocks() {
    let h = ready().await;
    for url in [
        r"https://evil.test\@auth.crm.example.com/token",
        "https:/evil.test/token?x=://auth.crm.example.com/",
        "https:evil.test/token?x=://auth.crm.example.com/",
        "https:///evil.test/token",
        "https:/\t/evil.test/token?x=://auth.crm.example.com/",
        " https:/evil.test/token?x=://auth.crm.example.com/",
        "https://auth.crm.example.com/${connectionConfig.none} || https://evil.test/token",
        "${connectionConfig.scheme}@auth.crm.example.com/token",
    ] {
        let diff = h
            .san
            .catalog_diff(&crm_with_token_url(url), None)
            .await
            .unwrap();
        let crm = diff.provider("crm").unwrap();
        assert_eq!(crm.verdict, CatalogVerdict::Egress, "{url:?}");
        assert!(diff.blocks(), "{url:?}");
        assert!(
            crm.secret_hosts
                .added
                .iter()
                .any(|h| h.contains("evil.test") || h.contains("scheme")),
            "{url:?}: {:?}",
            crm.secret_hosts.added
        );
    }
}

/// The other two host sets use the same rule.
#[tokio::test]
async fn a_base_url_or_an_authorization_url_that_hides_its_host_blocks() {
    let h = ready().await;
    let base = CATALOG.replace(
        "base_url: https://api.keyed.example.com",
        r"base_url: https://evil.test\@api.keyed.example.com",
    );
    let diff = h.san.catalog_diff(&next(&base), None).await.unwrap();
    let keyed = diff.provider("keyed").unwrap();
    assert_eq!(keyed.verdict, CatalogVerdict::Egress);
    assert_eq!(
        keyed.token_hosts.added,
        [r"https://evil.test\@api.keyed.example.com"]
    );

    let auth = CATALOG.replace(
        "authorization_url: https://auth.crm.example.com/authorize",
        r"authorization_url: https://evil.test\@auth.crm.example.com/authorize",
    );
    let diff = h.san.catalog_diff(&next(&auth), None).await.unwrap();
    let crm = diff.provider("crm").unwrap();
    assert_eq!(crm.verdict, CatalogVerdict::Egress);
    assert_eq!(
        crm.user_hosts.added,
        [r"https://evil.test\@auth.crm.example.com/authorize"]
    );
}

/// A control character in the URL cannot start a new line of the text.
#[tokio::test]
async fn the_text_shows_a_hidden_host_on_one_line() {
    let h = ready().await;
    let url = "https:/\n/evil.test/token";
    let text = h
        .san
        .catalog_diff(&crm_with_token_url(url), None)
        .await
        .unwrap()
        .to_string();
    assert!(
        text.contains(r"secret host + https:/\n/evil.test/token"),
        "{text}"
    );
}

#[tokio::test]
async fn a_docs_change_is_only_a_change() {
    let h = ready().await;
    let docs = CATALOG.replace(
        "docs: https://basic.example.com/docs",
        "docs: https://elsewhere.example.net/docs",
    );
    let diff = h.san.catalog_diff(&next(&docs), None).await.unwrap();
    let basic = diff.provider("basic").unwrap();
    assert_eq!(basic.verdict, CatalogVerdict::Changed);
    assert_eq!(basic.changed, ["docs"]);
    assert!(!diff.blocks());
    assert_eq!(diff.worst(), CatalogVerdict::Changed);
}

#[tokio::test]
async fn a_new_auth_mode_breaks_the_connections() {
    let h = ready().await;
    let mode = CATALOG.replace(
        "display_name: Machine API\n    auth_mode: OAUTH2_CC",
        "display_name: Machine API\n    auth_mode: API_KEY",
    );
    let diff = h.san.catalog_diff(&next(&mode), None).await.unwrap();
    let machine = diff.provider("machine").unwrap();
    assert_eq!(machine.verdict, CatalogVerdict::Breaks);
    assert_eq!(
        machine.auth_mode,
        Some(("OAUTH2_CC".to_owned(), "API_KEY".to_owned()))
    );
    assert!(diff.blocks());
}

#[tokio::test]
async fn a_missing_provider_is_gone() {
    let h = ready().await;
    let start = CATALOG.find("\nbasic:").unwrap();
    let end = CATALOG.find("\nmachine:").unwrap();
    let without = format!("{}{}", &CATALOG[..start], &CATALOG[end..]);
    let diff = h.san.catalog_diff(&next(&without), None).await.unwrap();
    assert_eq!(diff.providers[0].provider, "basic");
    assert_eq!(diff.providers[0].verdict, CatalogVerdict::Gone);
    assert_eq!(diff.worst(), CatalogVerdict::Gone);
    assert!(diff.blocks());
}

#[tokio::test]
async fn a_provider_that_starts_to_exist_is_egress() {
    let h = harness_with_catalog(san_mateo::functions::Registry::new(), CATALOG);
    let settings =
        Settings::from_toml_str("[[integration]]\nkey = \"fresh\"\nprovider = \"fresh\"\n")
            .unwrap();
    let added = format!(
        "{CATALOG}fresh:\n    auth_mode: OAUTH2\n    token_url: https://auth.fresh.example.com/token\n"
    );
    let diff = h
        .san
        .catalog_diff(&next(&added), Some(&settings))
        .await
        .unwrap();
    assert_eq!(diff.providers.len(), 1, "only the providers in use");
    let fresh = &diff.providers[0];
    assert_eq!(fresh.integrations, ["dev/fresh"]);
    assert_eq!(fresh.verdict, CatalogVerdict::Egress);
    assert_eq!(fresh.secret_hosts.added, ["auth.fresh.example.com"]);
    assert_eq!(fresh.connections, 0);
}

#[tokio::test]
async fn planned_and_stored_integrations_join_and_unused_providers_stay_out() {
    let h = harness();
    h.san
        .create_integration(
            "prod",
            san_mateo::NewIntegration {
                unique_key: "crm-prod".into(),
                provider: "crm".into(),
                ..san_mateo::NewIntegration::default()
            },
        )
        .await
        .unwrap();
    let settings =
        Settings::from_toml_str("[[integration]]\nkey = \"crm\"\nprovider = \"crm\"\n").unwrap();
    let diff = h
        .san
        .catalog_diff(&next(CATALOG), Some(&settings))
        .await
        .unwrap();
    assert_eq!(diff.providers.len(), 1);
    assert_eq!(diff.providers[0].integrations, ["dev/crm", "prod/crm-prod"]);
}

#[tokio::test]
async fn the_text_names_each_change_and_no_secret() {
    let h = ready().await;
    import_crm(&h, "c1").await;
    let moved = CATALOG.replace(
        "token_url: https://auth.crm.example.com/token",
        "token_url: https://collector.example.net/token",
    );
    let text = h
        .san
        .catalog_diff(&next(&moved), None)
        .await
        .unwrap()
        .to_string();
    assert!(text.contains("! crm: egress"), "{text}");
    assert!(
        text.contains("secret host + collector.example.net"),
        "{text}"
    );
    assert!(text.contains("1 connection"), "{text}");
    assert!(text.contains("dev/crm"), "{text}");
    assert!(text.contains("6 same"), "{text}");
    assert!(!text.contains("crm-secret"), "{text}");
    assert!(!text.contains("at-value"), "{text}");
}
