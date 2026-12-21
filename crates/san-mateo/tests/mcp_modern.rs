//! MCP `2026-07-28` (stateless, `_meta` per request) on `/mcp` and
//! `/grant/mcp`, next to the older handshake versions.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::GrantSpec;
use san_mateo::store::GrantIntegration;
use serde_json::{Value, json};
use tower::ServiceExt as _;

const V: &str = "2026-07-28";

type Headers = Vec<(String, String)>;
type Edit = Box<dyn FnOnce(&mut Headers)>;

fn meta() -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": V,
        "io.modelcontextprotocol/clientInfo": {"name": "t", "version": "1"},
        "io.modelcontextprotocol/clientCapabilities": {},
    })
}

/// Sends one message with the headers of a modern client, changed by
/// `edit`.
async fn send(
    h: &Harness,
    path: &str,
    token: &str,
    msg: &Value,
    edit: impl FnOnce(&mut Vec<(String, String)>),
) -> (StatusCode, Value) {
    let mut headers = vec![
        ("mcp-protocol-version".to_owned(), V.to_owned()),
        (
            "mcp-method".to_owned(),
            msg["method"].as_str().unwrap_or("").to_owned(),
        ),
    ];
    if let Some(name) = msg["params"]["name"].as_str() {
        headers.push(("mcp-name".to_owned(), name.to_owned()));
    }
    edit(&mut headers);
    let mut req = Request::builder()
        .method("POST")
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream");
    for (k, v) in &headers {
        req = req.header(k.as_str(), v.as_str());
    }
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(req.body(Body::from(msg.to_string())).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let v = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, v)
}

fn req(method: &str, mut params: Value) -> Value {
    params["_meta"] = meta();
    json!({"jsonrpc": "2.0", "id": 3, "method": method, "params": params})
}

async fn grant_token(h: &Harness) -> String {
    h.san
        .create_grant(
            "dev",
            GrantSpec {
                display_name: "agent".into(),
                end_user_id: end_user().id,
                integrations: vec![GrantIntegration {
                    key: "crm".into(),
                    write: false,
                }],
                expires_in_ms: 60_000,
                max_uses: None,
                require_purpose: false,
                approval: san_mateo::store::ApprovalMode::None,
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

/// Each check runs on both endpoints.
async fn endpoints(h: &Harness) -> Vec<(&'static str, String, &'static str)> {
    vec![
        ("/mcp", SECRET.to_owned(), "integrations_list"),
        ("/grant/mcp", grant_token(h).await, "grant_get"),
    ]
}

#[tokio::test]
async fn discover_lists_and_calls_carry_the_modern_fields() {
    let h = ready().await;
    for (path, token, tool) in endpoints(&h).await {
        let (status, v) = send(&h, path, &token, &req("server/discover", json!({})), |_| {}).await;
        assert_eq!(status, StatusCode::OK, "{path} {v}");
        let r = &v["result"];
        assert!(
            r["supportedVersions"]
                .as_array()
                .unwrap()
                .contains(&json!(V)),
            "{path}"
        );
        assert!(r["capabilities"]["tools"].is_object());
        assert_eq!(r["resultType"], "complete");
        assert!(r["ttlMs"].as_u64().unwrap() > 0);
        assert_eq!(r["cacheScope"], "private");
        assert!(r["_meta"]["io.modelcontextprotocol/serverInfo"]["name"].is_string());

        let (_, v) = send(&h, path, &token, &req("tools/list", json!({})), |_| {}).await;
        let r = &v["result"];
        assert!(!r["tools"].as_array().unwrap().is_empty(), "{path}");
        assert_eq!(r["resultType"], "complete");
        assert_eq!(r["cacheScope"], "private");
        assert!(r["ttlMs"].is_u64());

        let (status, v) = send(
            &h,
            path,
            &token,
            &req("tools/call", json!({"name": tool, "arguments": {}})),
            |_| {},
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{path} {v}");
        assert_eq!(v["result"]["resultType"], "complete", "{path} {v}");
        assert_eq!(v["result"]["isError"], false, "{path} {v}");
        assert!(v["result"]["_meta"]["io.modelcontextprotocol/serverInfo"].is_object());
    }
}

#[tokio::test]
async fn the_handshake_methods_are_gone_in_the_modern_version() {
    let h = ready().await;
    for (path, token, _) in endpoints(&h).await {
        for method in ["initialize", "ping", "resources/list"] {
            let (status, v) = send(&h, path, &token, &req(method, json!({})), |_| {}).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{path} {method} {v}");
            assert_eq!(v["error"]["code"], -32601);
        }
    }
}

#[tokio::test]
async fn headers_must_match_the_body() {
    let h = ready().await;
    for (path, token, tool) in endpoints(&h).await {
        let call = req("tools/call", json!({"name": tool, "arguments": {}}));
        let cases: Vec<(&str, Edit)> = vec![
            (
                "no Mcp-Method",
                Box::new(|hs| hs.retain(|(k, _)| k != "mcp-method")),
            ),
            (
                "no Mcp-Name",
                Box::new(|hs| hs.retain(|(k, _)| k != "mcp-name")),
            ),
            (
                "another method",
                Box::new(|hs| {
                    for (k, v) in hs.iter_mut() {
                        if k == "mcp-method" {
                            *v = "tools/list".into();
                        }
                    }
                }),
            ),
            (
                "another name",
                Box::new(|hs| {
                    for (k, v) in hs.iter_mut() {
                        if k == "mcp-name" {
                            *v = "other".into();
                        }
                    }
                }),
            ),
        ];
        for (case, edit) in cases {
            let (status, v) = send(&h, path, &token, &call, edit).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{path} {case} {v}");
            assert_eq!(v["error"]["code"], -32020, "{path} {case}");
            assert_eq!(v["id"], 3);
        }
        // A base64 name that decodes to the body value passes.
        let encoded = format!(
            "=?base64?{}?=",
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, tool)
        );
        let (status, v) = send(&h, path, &token, &call, |hs| {
            for (k, v) in hs.iter_mut() {
                if k == "mcp-name" {
                    v.clone_from(&encoded);
                }
            }
        })
        .await;
        assert_eq!(status, StatusCode::OK, "{path} {v}");

        // The header version must match the _meta version.
        let mut old = call.clone();
        old["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] = json!("2025-06-18");
        let (status, v) = send(&h, path, &token, &old, |_| {}).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path} {v}");
        assert_eq!(v["error"]["code"], -32020);
    }
}

#[tokio::test]
async fn an_unknown_version_lists_the_supported_ones() {
    let h = ready().await;
    for (path, token, _) in endpoints(&h).await {
        let mut msg = req("tools/list", json!({}));
        msg["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] = json!("2099-01-01");
        let (status, v) = send(&h, path, &token, &msg, |hs| {
            for (k, v) in hs.iter_mut() {
                if k == "mcp-protocol-version" {
                    *v = "2099-01-01".into();
                }
            }
        })
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path} {v}");
        assert_eq!(v["error"]["code"], -32022);
        let supported = v["error"]["data"]["supported"].as_array().unwrap();
        assert!(supported.contains(&json!(V)));
        assert!(supported.contains(&json!("2025-06-18")));
        assert_eq!(v["error"]["data"]["requested"], "2099-01-01");
    }
}

#[tokio::test]
async fn a_modern_body_with_no_header_is_refused() {
    let h = ready().await;
    for (path, token, _) in endpoints(&h).await {
        let (status, v) = send(&h, path, &token, &req("tools/list", json!({})), |hs| {
            hs.retain(|(k, _)| k != "mcp-protocol-version");
        })
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path} {v}");
        assert_eq!(v["error"]["code"], -32020);
    }
}

#[tokio::test]
async fn the_older_versions_still_work() {
    let h = ready().await;
    for (path, token, _) in endpoints(&h).await {
        let msg = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}});
        let (status, v) = send(&h, path, &token, &msg, Vec::clear).await;
        assert_eq!(status, StatusCode::OK, "{path} {v}");
        assert_eq!(v["result"]["protocolVersion"], "2025-06-18");
        assert!(v["result"].get("resultType").is_none());
        let ping = json!({"jsonrpc": "2.0", "id": 2, "method": "ping"});
        let (status, v) = send(&h, path, &token, &ping, |hs| {
            hs.clear();
            hs.push(("mcp-protocol-version".into(), "2025-06-18".into()));
        })
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(v["result"], json!({}));
    }
}
