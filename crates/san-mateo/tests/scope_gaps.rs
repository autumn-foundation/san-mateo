//! The scope gaps of a stored integration: the connections that the
//! provider did not grant each scope of the integration. ADR 0031.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::credentials::OAuth2Credentials;
use san_mateo::secret::Secret;
use san_mateo::{Credentials, Error, ImportConnection, IntegrationPatch};
use serde_json::{Map, Value, json};
use tower::ServiceExt as _;

async fn import(h: &Harness, key: &str, id: &str, credentials: Credentials) {
    h.san
        .import_connection(
            "dev",
            ImportConnection {
                connection_id: Some(id.into()),
                provider_config_key: key.into(),
                credentials,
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

fn oauth2(raw: Value) -> Credentials {
    Credentials::OAuth2(OAuth2Credentials {
        access_token: "at".into(),
        refresh_token: None,
        expires_at: None,
        raw,
    })
}

/// The `crm` integration asks for `read` and `write`.
async fn crm_with_connections() -> Harness {
    let h = ready().await;
    import(&h, "crm", "full", oauth2(json!({ "scope": "read write" }))).await;
    import(&h, "crm", "comma", oauth2(json!({ "scope": "write,read" }))).await;
    import(&h, "crm", "short", oauth2(json!({ "scope": "read" }))).await;
    import(&h, "crm", "none", oauth2(json!({ "scope": "" }))).await;
    import(&h, "crm", "blind", oauth2(json!({}))).await;
    h
}

#[tokio::test]
async fn the_gaps_name_each_connection_that_lacks_a_scope() {
    let h = crm_with_connections().await;
    let g = h.san.integration_scope_gaps("dev", "crm").await.unwrap();
    assert_eq!(g.integration, "crm");
    let gaps = g.gaps;
    assert_eq!(gaps.connections, 5);
    assert_eq!(gaps.unknown, 1);
    let short: Vec<(&str, Vec<&str>)> = gaps
        .short
        .iter()
        .map(|s| {
            (
                s.connection_id.as_str(),
                s.missing.iter().map(String::as_str).collect(),
            )
        })
        .collect();
    assert!(short.contains(&("short", vec!["write"])), "{short:?}");
    assert!(
        short.contains(&("none", vec!["read", "write"])),
        "{short:?}"
    );
    assert_eq!(short.len(), 2, "{short:?}");
}

#[tokio::test]
async fn a_scope_change_on_the_integration_changes_the_gaps() {
    let h = crm_with_connections().await;
    h.san
        .update_integration(
            "dev",
            "crm",
            IntegrationPatch {
                scopes: Some(vec!["read".into(), "admin".into()]),
                ..IntegrationPatch::default()
            },
        )
        .await
        .unwrap();
    let g = h.san.integration_scope_gaps("dev", "crm").await.unwrap();
    assert_eq!(g.integration, "crm");
    let gaps = g.gaps;
    // Now each connection with a known scope lacks `admin`.
    assert_eq!(gaps.short.len(), 4);
    let none = gaps
        .short
        .iter()
        .find(|s| s.connection_id == "none")
        .unwrap();
    assert_eq!(none.missing, ["read", "admin"]);
}

#[tokio::test]
async fn an_integration_with_no_scopes_has_no_gaps() {
    let h = ready().await;
    import(&h, "zen", "z1", oauth2(json!({ "scope": "" }))).await;
    let gaps = h
        .san
        .integration_scope_gaps("dev", "zen")
        .await
        .unwrap()
        .gaps;
    assert_eq!(gaps.connections, 1);
    assert!(gaps.short.is_empty());
    assert_eq!(gaps.unknown, 0);
}

#[tokio::test]
async fn a_connection_without_oauth2_credentials_is_not_a_gap() {
    let h = ready().await;
    h.san
        .update_integration(
            "dev",
            "keyed",
            IntegrationPatch {
                scopes: Some(vec!["read".into()]),
                ..IntegrationPatch::default()
            },
        )
        .await
        .unwrap();
    import(
        &h,
        "keyed",
        "k1",
        Credentials::ApiKey {
            api_key: Secret::new("key"),
        },
    )
    .await;
    let gaps = h
        .san
        .integration_scope_gaps("dev", "keyed")
        .await
        .unwrap()
        .gaps;
    assert_eq!(gaps.connections, 1);
    assert!(gaps.short.is_empty());
    assert_eq!(gaps.unknown, 0);
}

#[tokio::test]
async fn an_unknown_integration_or_environment_is_an_error() {
    let h = ready().await;
    let err = h
        .san
        .integration_scope_gaps("dev", "nope")
        .await
        .unwrap_err();
    assert!(matches!(err, Error::UnknownIntegration(_)), "{err:?}");
    let err = h.san.integration_scope_gaps("qa", "crm").await.unwrap_err();
    assert!(matches!(err, Error::Invalid(_)), "{err:?}");
}

async fn get(h: &Harness, uri: &str, key: &str) -> (StatusCode, Value) {
    let app = san_mateo::api::router(h.san.clone());
    let req = Request::builder()
        .method("GET")
        .uri(uri)
        .header("authorization", format!("Bearer {key}"))
        .body(Body::empty())
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    let status = res.status();
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

#[tokio::test]
async fn the_route_gives_the_gaps_as_json() {
    let h = crm_with_connections().await;
    let (status, body) = get(&h, "/integrations/crm/scope-gaps", SECRET).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let data = &body["data"];
    assert_eq!(data["integration"], "crm");
    assert_eq!(data["scopes"], json!(["read", "write"]));
    assert_eq!(data["connections"], 5);
    assert_eq!(data["unknown"], 1);
    let short = data["short"].as_array().unwrap();
    assert_eq!(short.len(), 2);
    assert!(short.contains(&json!({
        "connection_id": "short",
        "missing_scopes": ["write"],
    })));
    // The reply holds no credential value.
    let text = body.to_string();
    assert!(!text.contains("\"at\""), "the reply holds a token");
}

#[tokio::test]
async fn the_route_needs_the_connections_list_scope() {
    let h = crm_with_connections().await;
    let narrow = h
        .san
        .create_api_key(
            "dev",
            "reader",
            Some(vec!["environment:integrations:read".into()]),
        )
        .await
        .unwrap();
    let (status, _) = get(&h, "/integrations/crm/scope-gaps", narrow.secret.expose()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let lister = h
        .san
        .create_api_key(
            "dev",
            "lister",
            Some(vec!["environment:connections:list".into()]),
        )
        .await
        .unwrap();
    let (status, body) = get(&h, "/integrations/crm/scope-gaps", lister.secret.expose()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn the_route_answers_404_for_an_unknown_integration() {
    let h = ready().await;
    let (status, _) = get(&h, "/integrations/nope/scope-gaps", SECRET).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
