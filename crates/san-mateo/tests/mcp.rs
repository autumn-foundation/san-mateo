//! The management MCP server over HTTP (`AC17b`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::transport::HttpResponse;
use san_mateo::{ActionContext, ActionFunction, ActionSpec, Registry, Result};
use serde_json::{Value, json};
use tower::ServiceExt as _;

struct Echo;

#[async_trait]
impl ActionFunction for Echo {
    fn spec(&self) -> ActionSpec {
        ActionSpec {
            name: "echo".into(),
            integration: "crm".into(),
        }
    }
    async fn run(&self, _ctx: &ActionContext, input: Value) -> Result<Value> {
        Ok(json!({"echo": input}))
    }
}

const KEY: &str = "sk_test_dev_0123456789";

async fn post(
    h: &Harness,
    key: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (StatusCode, Vec<u8>) {
    let mut req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("authorization", format!("Bearer {key}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream");
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(req.body(Body::from(body.to_owned())).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    (status, body)
}

async fn rpc(h: &Harness, key: &str, method: &str, params: Value) -> Value {
    let body = json!({"jsonrpc": "2.0", "id": 7, "method": method, "params": params});
    let (status, bytes) = post(h, key, &[], &body.to_string()).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["jsonrpc"], "2.0");
    assert_eq!(v["id"], 7);
    v
}

async fn tool(h: &Harness, key: &str, name: &str, args: Value) -> Value {
    rpc(
        h,
        key,
        "tools/call",
        json!({"name": name, "arguments": args}),
    )
    .await["result"]
        .clone()
}

fn names(list: &Value) -> Vec<String> {
    list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn the_handshake_and_the_tool_list() {
    let h = ready().await;
    let v = rpc(&h, KEY, "initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})).await;
    assert_eq!(v["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(v["result"]["serverInfo"]["name"], "san-mateo");
    assert!(v["result"]["capabilities"]["tools"].is_object());
    // A notification gets 202 and no body.
    let (status, body) = post(
        &h,
        KEY,
        &[("mcp-protocol-version", "2025-06-18")],
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert!(body.is_empty());
    assert_eq!(rpc(&h, KEY, "ping", json!({})).await["result"], json!({}));
    let all = names(&rpc(&h, KEY, "tools/list", json!({})).await);
    assert_eq!(all.len(), san_mateo::api::mcp::TOOLS.len());
    assert!(all.contains(&"tools_call".to_owned()));
    for t in rpc(&h, KEY, "tools/list", json!({})).await["result"]["tools"]
        .as_array()
        .unwrap()
    {
        assert_eq!(t["inputSchema"]["type"], "object", "{t}");
    }
    let v = rpc(&h, KEY, "resources/list", json!({})).await;
    assert_eq!(v["error"]["code"], -32601);
}

#[tokio::test]
async fn protocol_errors() {
    let h = ready().await;
    let (status, body) = post(&h, KEY, &[], "{not json").await;
    assert_eq!(status, StatusCode::OK);
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["error"]["code"], -32700);
    assert_eq!(v["id"], Value::Null);
    let (_, body) = post(
        &h,
        KEY,
        &[],
        r#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#,
    )
    .await;
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["error"]["code"], -32600);
    let (status, _) = post(
        &h,
        KEY,
        &[("mcp-protocol-version", "1999-01-01")],
        r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = post(
        &h,
        KEY,
        &[("origin", "https://evil.example")],
        r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = post(
        &h,
        KEY,
        &[("origin", SERVER)],
        r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post(
        &h,
        "sk_wrong",
        &[],
        r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let v = rpc(&h, KEY, "tools/call", json!({"name": "nope"})).await;
    assert_eq!(v["error"]["code"], -32602);
    let v = rpc(
        &h,
        KEY,
        "tools/call",
        json!({"name": "integrations_get", "arguments": {}}),
    )
    .await;
    assert_eq!(v["error"]["code"], -32602);
    let v = rpc(
        &h,
        KEY,
        "tools/call",
        json!({"name": "integrations_get", "arguments": 5}),
    )
    .await;
    assert_eq!(v["error"]["code"], -32602);
    // A REST error is a tool error that the model can read.
    let r = tool(
        &h,
        KEY,
        "integrations_get",
        json!({"integration_id": "none"}),
    )
    .await;
    assert_eq!(r["isError"], true);
    assert_eq!(
        r["structuredContent"]["error"]["code"],
        "unknown_provider_config"
    );
}

#[tokio::test]
async fn tools_manage_the_environment() {
    let h = ready_with(Registry::new().action(Echo)).await;
    let r = tool(&h, KEY, "integrations_list", json!({})).await;
    assert_eq!(r["isError"], false);
    assert!(
        !r["structuredContent"]["data"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let r = tool(&h, KEY, "providers_get", json!({"provider": "crm"})).await;
    assert_eq!(r["isError"], false, "{r}");
    let r = tool(
        &h,
        KEY,
        "integrations_create",
        json!({"unique_key": "crm2", "provider": "crm", "credentials": {"type": "OAUTH2", "client_id": "c", "client_secret": "s"}}),
    )
    .await;
    assert_eq!(r["isError"], false, "{r}");
    assert!(!r["content"][0]["text"].as_str().unwrap().contains("\"s\""));
    let r = tool(
        &h,
        KEY,
        "integrations_update",
        json!({"integration_id": "crm2", "display_name": "Two"}),
    )
    .await;
    assert_eq!(r["structuredContent"]["data"]["display_name"], "Two");
    let r = tool(
        &h,
        KEY,
        "integrations_get",
        json!({"integration_id": "crm2"}),
    )
    .await;
    assert_eq!(r["structuredContent"]["data"]["display_name"], "Two");
    let r = tool(
        &h,
        KEY,
        "integrations_delete",
        json!({"integration_id": "crm2"}),
    )
    .await;
    assert_eq!(r["isError"], false);
    let r = tool(
        &h,
        KEY,
        "connect_session_create",
        json!({"end_user": {"id": "u1"}, "allowed_integrations": ["crm"]}),
    )
    .await;
    assert!(
        r["structuredContent"]["data"]["token"]
            .as_str()
            .unwrap()
            .starts_with("smcs_")
    );

    let conn = connect_crm(&h, "at-1", Some("rt-1"), Some(3_600)).await;
    let id = conn.connection_id.clone();
    let r = tool(
        &h,
        KEY,
        "connections_list",
        json!({"integration_id": "crm"}),
    )
    .await;
    assert_eq!(
        r["structuredContent"]["connections"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let r = tool(
        &h,
        KEY,
        "connections_get",
        json!({"integration_id": "crm", "connection_id": id}),
    )
    .await;
    assert_eq!(
        r["structuredContent"]["credentials"]["access_token"],
        "at-1"
    );
    assert!(!r["content"][0]["text"].as_str().unwrap().contains("rt-1"));

    let r = tool(&h, KEY, "tools_call", json!({"integration_id": "crm", "connection_id": id, "tool_name": "echo", "input": {"a": 1}})).await;
    assert_eq!(r["isError"], false, "{r}");
    assert!(
        r["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("\"a\":1"),
        "{r}"
    );
    let r = tool(
        &h,
        KEY,
        "actions_trigger",
        json!({"integration_id": "crm", "connection_id": id, "action_name": "echo", "input": 2}),
    )
    .await;
    assert_eq!(r["isError"], false, "{r}");
    let r = tool(&h, KEY, "functions_list", json!({"integration_id": "crm"})).await;
    assert_eq!(r["structuredContent"]["functions"][0]["name"], "echo");
    let r = tool(&h, KEY, "functions_list", json!({"integration_id": "zen"})).await;
    assert!(
        r["structuredContent"]["functions"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    h.http.reply(
        "POST",
        "https://api.crm.example.com/v3/notes",
        HttpResponse::new(201, r#"{"id":"n1"}"#).header("content-type", "application/json"),
    );
    let r = tool(
        &h,
        KEY,
        "proxy_request",
        json!({"integration_id": "crm", "connection_id": id, "method": "POST", "endpoint": "/v3/notes", "query": {"draft": "true"}, "headers": {"X-Trace": "t1"}, "data": {"text": "hi"}}),
    )
    .await;
    assert_eq!(r["isError"], false, "{r}");
    assert_eq!(r["structuredContent"]["id"], "n1");
    let sent = &h.http.requests_to("https://api.crm.example.com/v3/notes")[0];
    assert_eq!(sent.url, "https://api.crm.example.com/v3/notes?draft=true");
    assert_eq!(sent.header_value("x-trace"), Some("t1"));
    assert_eq!(sent.header_value("authorization"), Some("Bearer at-1"));
    assert_eq!(sent.body, br#"{"text":"hi"}"#);

    let r = tool(&h, KEY, "syncs_trigger", json!({"integration_id": "crm"})).await;
    assert!(r.get("isError").is_some());
    let r = tool(
        &h,
        KEY,
        "syncs_set_state",
        json!({"integration_id": "crm", "state": "paused"}),
    )
    .await;
    assert!(r.get("isError").is_some());
}

#[tokio::test]
async fn a_scoped_key_sees_and_calls_only_its_tools() {
    let h = ready().await;
    // No mcp scope: no MCP.
    let no_mcp = h
        .san
        .create_api_key(
            "dev",
            "no-mcp",
            Some(vec!["environment:integrations:list".into()]),
        )
        .await
        .unwrap();
    let (status, _) = post(
        &h,
        no_mcp.secret.expose(),
        &[],
        r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let reader = h
        .san
        .create_api_key(
            "dev",
            "reader",
            Some(vec![
                "environment:mcp".into(),
                "environment:integrations:list".into(),
                "environment:integrations:read".into(),
            ]),
        )
        .await
        .unwrap();
    let key = reader.secret.expose();
    let mut seen = names(&rpc(&h, key, "tools/list", json!({})).await);
    seen.sort();
    assert_eq!(
        seen,
        vec![
            "functions_list",
            "integrations_get",
            "integrations_list",
            "providers_get"
        ]
    );
    let r = tool(&h, key, "integrations_list", json!({})).await;
    assert_eq!(r["isError"], false);
    // A tool that is not listed fails as the REST route fails.
    let r = tool(
        &h,
        key,
        "integrations_delete",
        json!({"integration_id": "crm"}),
    )
    .await;
    assert_eq!(r["isError"], true);
    assert_eq!(r["structuredContent"]["error"]["code"], "forbidden");
    assert!(h.san.get_integration("dev", "crm").await.is_ok());
    let r = tool(&h, key, "connections_list", json!({})).await;
    assert_eq!(r["isError"], true);
}
