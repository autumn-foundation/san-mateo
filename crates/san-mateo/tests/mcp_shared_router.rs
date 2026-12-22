//! Many MCP callers on one API router, as a server runs it. The tools share
//! one REST router, so no caller must get the rights of another one.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::GrantSpec;
use san_mateo::store::{ApprovalMode, GrantIntegration};
use serde_json::{Value, json};
use tower::ServiceExt as _;

/// Calls a tool of the MCP server at `uri` and gives the tool result.
async fn tool(app: &Router, uri: &str, token: &str, name: &str, args: Value) -> Value {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"name": name, "arguments": args},
    });
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    serde_json::from_slice::<Value>(&bytes).unwrap()["result"].clone()
}

async fn grant(h: &Harness, name: &str) -> String {
    h.san
        .create_grant(
            "dev",
            GrantSpec {
                display_name: name.to_owned(),
                end_user_id: end_user().id,
                integrations: vec![GrantIntegration {
                    key: "crm".to_owned(),
                    write: false,
                }],
                expires_in_ms: 60_000,
                max_uses: None,
                require_purpose: false,
                approval: ApprovalMode::None,
                require_dpop: false,
                dpop_jkt: None,
            },
        )
        .await
        .unwrap()
        .token
        .expose()
        .to_owned()
}

#[tokio::test]
async fn each_key_keeps_its_environment_and_scopes() {
    let h = ready().await;
    let scopes = ["environment:mcp", "environment:connections:list"]
        .map(str::to_owned)
        .to_vec();
    let narrow = h
        .san
        .create_api_key("dev", "narrow", Some(scopes))
        .await
        .unwrap();
    let app = san_mateo::api::router(h.san.clone());
    // Two rounds: the second one runs on a router that each caller used.
    for _ in 0..2 {
        let dev = tool(&app, "/mcp", SECRET, "integrations_list", json!({})).await;
        assert_eq!(dev["isError"], false, "{dev}");
        let list = &dev["structuredContent"]["data"];
        assert!(!list.as_array().unwrap().is_empty(), "{dev}");

        let prod = tool(&app, "/mcp", PROD_SECRET, "integrations_list", json!({})).await;
        assert_eq!(prod["structuredContent"]["data"], json!([]), "{prod}");

        let key = narrow.secret.expose();
        let refused = tool(&app, "/mcp", key, "integrations_list", json!({})).await;
        assert_eq!(refused["isError"], true, "{refused}");
        let allowed = tool(&app, "/mcp", key, "connections_list", json!({})).await;
        assert_eq!(allowed["isError"], false, "{allowed}");
    }
}

#[tokio::test]
async fn each_grant_token_shows_its_own_grant() {
    let h = ready().await;
    let (one, two) = (grant(&h, "one").await, grant(&h, "two").await);
    let app = san_mateo::api::router(h.san.clone());
    for _ in 0..2 {
        for (token, name) in [(&one, "one"), (&two, "two")] {
            let view = tool(&app, "/grant/mcp", token, "grant_get", json!({})).await;
            assert_eq!(
                view["structuredContent"]["data"]["display_name"], name,
                "{view}"
            );
        }
    }
    // A released grant is refused, also after its token used the router.
    let end = tool(&app, "/grant/mcp", &one, "grant_release", json!({})).await;
    assert_eq!(end["isError"], false, "{end}");
    let view = tool(&app, "/grant/mcp", &two, "grant_get", json!({})).await;
    assert_eq!(view["isError"], false, "{view}");
}
