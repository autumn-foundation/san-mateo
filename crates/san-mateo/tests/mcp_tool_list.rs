//! The `tools/list` replies of `POST /mcp` and `POST /grant/mcp`: the exact
//! text, for each protocol era, and the tools that a key can see.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::GrantSpec;
use san_mateo::api::mcp::{TOOLS, tool_scope};
use san_mateo::store::{ApprovalMode, GrantIntegration};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const KEY: &str = "sk_test_dev_0123456789";
const MODERN: &str = "2026-07-28";

async fn grant_token(h: &Harness) -> String {
    h.san
        .create_grant(
            "dev",
            GrantSpec {
                display_name: "agent".into(),
                end_user_id: end_user().id,
                integrations: vec![GrantIntegration::new("crm", false)],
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

/// Sends `tools/list`. Gives the text of the reply.
async fn list(h: &Harness, path: &str, token: &str, id: &Value, modern: bool) -> String {
    let mut msg = json!({"jsonrpc": "2.0", "id": id, "method": "tools/list"});
    let mut req = Request::builder()
        .method("POST")
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json");
    if modern {
        msg["params"] = json!({"_meta": {
            "io.modelcontextprotocol/protocolVersion": MODERN,
            "io.modelcontextprotocol/clientCapabilities": {},
        }});
        req = req
            .header("mcp-protocol-version", MODERN)
            .header("mcp-method", "tools/list");
    }
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(req.body(Body::from(msg.to_string())).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-type"], "application/json");
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    String::from_utf8(body.to_vec()).unwrap()
}

/// The reply that the server must send for `tools`.
fn reply(id: &Value, modern: bool, server: &str, tools: &Value) -> String {
    let mut result = json!({ "tools": tools });
    if modern {
        result["resultType"] = json!("complete");
        result["ttlMs"] = json!(300_000);
        result["cacheScope"] = json!("private");
        result["_meta"] = json!({"io.modelcontextprotocol/serverInfo": {
            "name": server,
            "version": env!("CARGO_PKG_VERSION"),
        }});
    }
    json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string()
}

/// The tools of `POST /mcp` that a key with `scopes` can call.
fn management_tools(scopes: &san_mateo::scopes::ScopeSet) -> Value {
    TOOLS
        .iter()
        .filter(|t| scopes.require(tool_scope(t)).is_ok())
        .map(|t| json!({"name": t.name, "description": t.description, "inputSchema": (t.schema)()}))
        .collect()
}

#[tokio::test]
async fn the_management_tool_list_has_the_exact_text() {
    let h = harness();
    let all = management_tools(&san_mateo::scopes::ScopeSet::full());
    assert_eq!(all.as_array().unwrap().len(), TOOLS.len());
    for id in [json!(1), json!("a\"\n\u{e9}"), json!(-7)] {
        for modern in [false, true] {
            assert_eq!(
                list(&h, "/mcp", KEY, &id, modern).await,
                reply(&id, modern, "san-mateo", &all)
            );
        }
    }
}

#[tokio::test]
async fn a_key_sees_only_its_tools() {
    let h = harness();
    for (n, scopes) in [
        &["environment:mcp"][..],
        &["environment:mcp", "environment:proxy"],
        &[
            "environment:mcp",
            "environment:connections:list",
            "environment:integrations:list",
        ],
    ]
    .into_iter()
    .enumerate()
    {
        let made = h
            .san
            .create_api_key(
                "dev",
                &format!("key-{n}"),
                Some(scopes.iter().map(|s| (*s).to_owned()).collect()),
            )
            .await
            .unwrap();
        let tools = management_tools(&san_mateo::scopes::ScopeSet::parse(scopes).unwrap());
        assert_eq!(tools.as_array().unwrap().is_empty(), n == 0, "{scopes:?}");
        for modern in [false, true] {
            assert_eq!(
                list(&h, "/mcp", made.secret.expose(), &json!(2), modern).await,
                reply(&json!(2), modern, "san-mateo", &tools)
            );
        }
    }
}

#[tokio::test]
async fn the_grant_tool_list_has_the_exact_text() {
    let h = ready().await;
    let token = grant_token(&h).await;
    for modern in [false, true] {
        let text = list(&h, "/grant/mcp", &token, &json!("g-1"), modern).await;
        let tools = serde_json::from_str::<Value>(&text).unwrap()["result"]["tools"].take();
        let names: Vec<&str> = tools
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(names.first(), Some(&"grant_get"));
        assert_eq!(names.last(), Some(&"grant_approval"));
        assert_eq!(
            text,
            reply(&json!("g-1"), modern, "san-mateo-grant", &tools)
        );
    }
}
