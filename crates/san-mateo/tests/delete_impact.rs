//! The delete impact of an integration: what `DELETE /integrations/{key}`
//! ends, before the owner sends it. ADR 0051.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::credentials::OAuth2Credentials;
use san_mateo::policy::{IMPACT_BREAKS, IMPACT_ENDS, IMPACT_NONE, LOSS_DEAD, LOSS_NARROWED};
use san_mateo::store::GrantIntegration;
use san_mateo::{
    ActionContext, ActionFunction, ActionSpec, Credentials, EndUser, Error, GrantSpec,
    ImportConnection, NarrowSpec, Registry, Result, SyncContext, SyncFunction, SyncSpec,
};
use serde_json::{Map, Value, json};
use tower::ServiceExt as _;

const ADMIN: &str = "Bearer sk_test_dev_0123456789";
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

struct Contacts;

#[async_trait]
impl SyncFunction for Contacts {
    fn spec(&self) -> SyncSpec {
        SyncSpec {
            name: "contacts".into(),
            integration: "crm".into(),
            models: vec!["Contact".into()],
            frequency: Duration::from_secs(3_600),
            auto_start: false,
        }
    }
    async fn run(&self, _ctx: &SyncContext) -> Result<()> {
        Ok(())
    }
}

struct Note;

#[async_trait]
impl ActionFunction for Note {
    fn spec(&self) -> ActionSpec {
        ActionSpec {
            name: "add-note".into(),
            integration: "crm".into(),
        }
    }
    async fn run(&self, _ctx: &ActionContext, input: Value) -> Result<Value> {
        Ok(input)
    }
}

async fn import(h: &Harness, key: &str, id: &str, end_user: Option<&str>) {
    h.san
        .import_connection(
            "dev",
            ImportConnection {
                connection_id: Some(id.into()),
                provider_config_key: key.into(),
                credentials: Credentials::OAuth2(OAuth2Credentials {
                    access_token: "at".into(),
                    refresh_token: None,
                    expires_at: None,
                    raw: json!({}),
                }),
                connection_config: Map::new(),
                metadata: Map::new(),
                tags: BTreeMap::new(),
                end_user: end_user.map(|u| EndUser {
                    id: u.into(),
                    ..EndUser::default()
                }),
                webhook_url_override: None,
            },
        )
        .await
        .unwrap();
}

fn read(key: &str) -> GrantIntegration {
    GrantIntegration::new(key.into(), false)
}

async fn grant(h: &Harness, name: &str, user: &str, keys: &[&str]) -> (uuid::Uuid, String) {
    let g = h
        .san
        .create_grant(
            "dev",
            GrantSpec {
                display_name: name.into(),
                end_user_id: user.into(),
                integrations: keys.iter().map(|k| read(k)).collect(),
                expires_in_ms: DAY_MS,
                max_uses: None,
                require_purpose: false,
                approval: san_mateo::store::ApprovalMode::None,
                require_dpop: false,
                dpop_jkt: None,
            },
        )
        .await
        .unwrap();
    (g.grant.id, g.token.expose().to_owned())
}

async fn call(h: &Harness, method: &str, uri: &str, auth: &str) -> (StatusCode, Value) {
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header("authorization", auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// `crm` with three connections (two end users and one with none), the
/// `contacts` sync and the `add-note` action, and these grants:
/// `only-crm` (dead after the delete), `crm-and-zen` (narrowed),
/// `only-zen` (untouched), `revoked` (not live) and a child of `only-crm`
/// that keeps `crm` (dead too).
async fn busy() -> (Harness, BTreeMap<&'static str, uuid::Uuid>) {
    let h = ready_with(Registry::new().sync(Contacts).action(Note)).await;
    import(&h, "crm", "c1", Some("user-1")).await;
    import(&h, "crm", "c2", Some("user-2")).await;
    import(&h, "crm", "c3", None).await;
    import(&h, "zen", "z1", Some("user-1")).await;
    let mut ids = BTreeMap::new();
    let (only_crm, token) = grant(&h, "only-crm", "user-1", &["crm"]).await;
    ids.insert("only-crm", only_crm);
    ids.insert(
        "crm-and-zen",
        grant(&h, "crm-and-zen", "user-3", &["crm", "zen"]).await.0,
    );
    ids.insert(
        "only-zen",
        grant(&h, "only-zen", "user-1", &["zen"]).await.0,
    );
    let (revoked, _) = grant(&h, "revoked", "user-1", &["crm"]).await;
    h.san.revoke_grant("dev", revoked).await.unwrap();
    let child = h
        .san
        .narrow_grant(
            &token,
            NarrowSpec {
                display_name: "child".into(),
                ..NarrowSpec::default()
            },
        )
        .await
        .unwrap();
    ids.insert("child", child.grant.id);
    (h, ids)
}

#[tokio::test]
async fn the_impact_names_each_connection_function_and_live_grant() {
    let (h, ids) = busy().await;
    let i = h.san.integration_delete_impact("dev", "crm").await.unwrap();
    assert_eq!(i.integration, "crm");
    assert_eq!(i.provider, "crm");
    assert_eq!(i.verdict, IMPACT_BREAKS);
    assert_eq!(i.connections, 3);
    assert_eq!(i.end_users, 2);
    assert_eq!(i.syncs, ["contacts"]);
    assert_eq!(i.actions, ["add-note"]);
    assert_eq!(i.grants_total, 3);
    let mut got: Vec<(&str, u8, Vec<&str>, bool)> = i
        .grants
        .iter()
        .map(|g| {
            (
                g.grant.display_name.as_str(),
                g.loss,
                g.keeps.iter().map(String::as_str).collect(),
                g.connected,
            )
        })
        .collect();
    got.sort_unstable();
    assert_eq!(
        got,
        [
            ("child", LOSS_DEAD, vec![], true),
            ("crm-and-zen", LOSS_NARROWED, vec!["zen"], false),
            ("only-crm", LOSS_DEAD, vec![], true),
        ]
    );
    assert!(i.grants.iter().all(|g| g.grant.id != ids["only-zen"]));
}

#[tokio::test]
async fn an_unused_integration_has_no_impact() {
    let h = ready().await;
    let i = h
        .san
        .integration_delete_impact("dev", "keyed")
        .await
        .unwrap();
    assert_eq!(i.verdict, IMPACT_NONE);
    assert_eq!(i.connections, 0);
    assert!(i.grants.is_empty());
    assert!(i.syncs.is_empty() && i.actions.is_empty());
}

#[tokio::test]
async fn connections_with_no_live_grant_only_end() {
    let h = ready().await;
    import(&h, "zen", "z1", Some("user-1")).await;
    let (g, _) = grant(&h, "gone", "user-1", &["zen"]).await;
    h.san.revoke_grant("dev", g).await.unwrap();
    let i = h.san.integration_delete_impact("dev", "zen").await.unwrap();
    assert_eq!(i.verdict, IMPACT_ENDS);
    assert_eq!(i.connections, 1);
    assert_eq!(i.grants_total, 0);
}

#[tokio::test]
async fn the_delete_ends_what_the_impact_named() {
    let (h, _) = busy().await;
    let before = h.san.integration_delete_impact("dev", "crm").await.unwrap();
    let listed = h
        .san
        .list_connections("dev", &san_mateo::store::ConnectionFilter::default())
        .await
        .unwrap()
        .iter()
        .filter(|c| c.provider_config_key == "crm")
        .count();
    assert_eq!(listed, before.connections);
    h.san.delete_integration("dev", "crm").await.unwrap();
    let left = h
        .san
        .list_connections("dev", &san_mateo::store::ConnectionFilter::default())
        .await
        .unwrap();
    assert!(left.iter().all(|c| c.provider_config_key != "crm"));
    assert_eq!(left.len(), 1, "only the zen connection stays");
}

#[tokio::test]
async fn an_unknown_integration_is_an_error() {
    let h = ready().await;
    let err = h
        .san
        .integration_delete_impact("dev", "nope")
        .await
        .unwrap_err();
    assert!(matches!(err, Error::UnknownIntegration(_)), "{err:?}");
    let err = h
        .san
        .integration_delete_impact("nope", "crm")
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Invalid(_)), "{err:?}");
}

#[tokio::test]
async fn the_route_gives_the_impact_as_json() {
    let (h, ids) = busy().await;
    let (status, v) = call(&h, "GET", "/integrations/crm/delete-impact", ADMIN).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let d = &v["data"];
    assert_eq!(d["integration"], "crm");
    assert_eq!(d["verdict"], "breaks_grants");
    assert_eq!(d["connections"], 3);
    assert_eq!(d["end_users"], 2);
    assert_eq!(d["syncs"], json!(["contacts"]));
    assert_eq!(d["actions"], json!(["add-note"]));
    assert_eq!(d["grants_total"], 3);
    let only = d["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["id"] == ids["only-crm"].to_string())
        .unwrap();
    assert_eq!(only["display_name"], "only-crm");
    assert_eq!(only["end_user_id"], "user-1");
    assert_eq!(only["loss"], "dead");
    assert_eq!(only["keeps"], json!([]));
    assert_eq!(only["connected"], true);
    assert!(only["expires_at"].is_string());
    assert!(only.get("token").is_none() && only.get("token_hash").is_none());

    let (status, v) = call(&h, "GET", "/integrations/keyed/delete-impact", ADMIN).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["data"]["verdict"], "none");
    let (status, v) = call(&h, "GET", "/integrations/zen/delete-impact", ADMIN).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["data"]["verdict"], "breaks_grants");
    let (status, _) = call(&h, "GET", "/integrations/nope/delete-impact", ADMIN).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_route_needs_the_delete_scope() {
    let h = ready().await;
    let mut keys = Vec::new();
    for (name, scopes) in [
        (
            "reader",
            json!([
                "environment:integrations:read",
                "environment:connections:list"
            ]),
        ),
        ("deleter", json!(["environment:integrations:delete"])),
    ] {
        let res = san_mateo::api::router(h.san.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/environments/dev/api-keys")
                    .header("authorization", ADMIN)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"display_name": name, "scopes": scopes}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        keys.push(format!("Bearer {}", v["data"]["secret"].as_str().unwrap()));
    }
    let (status, _) = call(&h, "GET", "/integrations/crm/delete-impact", &keys[0]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, v) = call(&h, "GET", "/integrations/crm/delete-impact", &keys[1]).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    // The preview deletes nothing.
    h.san.get_integration("dev", "crm").await.unwrap();
}

#[tokio::test]
async fn the_mcp_tool_calls_the_route() {
    let (h, _) = busy().await;
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "integrations_delete_impact",
            "arguments": {"integration_id": "crm"},
        },
    });
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("authorization", ADMIN)
                .header("content-type", "application/json")
                .header("accept", "application/json, text/event-stream")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    let result = &v["result"];
    assert_ne!(result["isError"], true, "{v}");
    let text = result["content"][0]["text"].as_str().unwrap();
    let data: Value = serde_json::from_str(text).unwrap();
    assert_eq!(data["data"]["verdict"], "breaks_grants", "{data}");
    assert_eq!(data["data"]["connections"], 3);
}
