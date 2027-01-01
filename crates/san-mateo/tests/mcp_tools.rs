//! The tools of a remote MCP server (ADR 0067): an owner lists and calls
//! them for a connection, and a grant names the ones that an agent can call.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::Store as _;
use san_mateo::functions::{ActionContext, ActionFunction, ActionSpec, Registry};
use san_mateo::transport::{HttpRequest, HttpResponse, TransportError};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const CATALOG: &str = r"
notes:
    display_name: Notes
    auth_mode: MCP_OAUTH2
    proxy:
        base_url: https://mcp.notes.example.com/mcp
crm:
    display_name: CRM
    auth_mode: API_KEY
    proxy:
        base_url: https://api.crm.example.com
";
const NOTES: &str = "https://mcp.notes.example.com/mcp";
const OWNER: &str = "Bearer sk_test_dev_0123456789";
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// An action of the app.
struct Act(&'static str, &'static str);

#[async_trait]
impl ActionFunction for Act {
    fn spec(&self) -> ActionSpec {
        ActionSpec {
            name: self.1.into(),
            integration: self.0.into(),
        }
    }

    async fn run(&self, _ctx: &ActionContext, input: Value) -> san_mateo::Result<Value> {
        Ok(json!({ "action": input }))
    }
}

async fn call(
    h: &Harness,
    auth: &str,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", auth)
        .header("content-type", "application/json")
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(req)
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

async fn ready_mcp(registry: Registry) -> Harness {
    let h = harness_with_catalog(registry, CATALOG);
    for (key, credentials) in [
        ("notes", json!({"type": "MCP_OAUTH2", "access_token": "at"})),
        ("crm", json!({"type": "API_KEY", "apiKey": "k"})),
    ] {
        let body = json!({"unique_key": key, "provider": key});
        let (status, r) = call(&h, OWNER, "POST", "/integrations", Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{r}");
        let body = json!({
            "provider_config_key": key, "connection_id": format!("{key}-1"),
            "credentials": credentials, "end_user": {"id": "user-1"},
        });
        let (status, r) = call(&h, OWNER, "POST", "/connections", Some(body)).await;
        assert!(status.is_success(), "{r}");
    }
    h
}

async fn grant(h: &Harness, integration: Value) -> (String, String) {
    let body = json!({
        "display_name": "agent", "end_user_id": "user-1", "expires_in_ms": DAY_MS,
        "integrations": [integration],
    });
    let (status, r) = call(h, OWNER, "POST", "/grants", Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    (
        r["data"]["id"].as_str().unwrap().to_owned(),
        format!("Bearer {}", r["data"]["token"].as_str().unwrap()),
    )
}

fn post(h: &Harness, response: HttpResponse) {
    h.http.reply("POST", NOTES, response);
}

fn result(id: u64, result: &Value) -> HttpResponse {
    HttpResponse::json(200, &json!({"jsonrpc": "2.0", "id": id, "result": result}))
}

/// The replies to the handshake. The next `POST` reply answers the request
/// with the id 2.
fn handshake(h: &Harness) {
    post(
        h,
        result(
            1,
            &json!({"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}}),
        )
        .header("mcp-session-id", "s-1"),
    );
    post(h, HttpResponse::new(202, ""));
}

fn listed(names: &[&str]) -> Value {
    let tools: Vec<Value> = names
        .iter()
        .map(|n| json!({"name": n, "description": format!("Does {n}"), "inputSchema": {"type": "object"}}))
        .collect();
    json!({ "tools": tools })
}

fn sent(h: &Harness) -> Vec<(HttpRequest, Value)> {
    h.http
        .requests_to(NOTES)
        .into_iter()
        .filter(|r| r.method == "POST")
        .map(|r| {
            let body = serde_json::from_slice(&r.body).unwrap();
            (r, body)
        })
        .collect()
}

fn methods_sent(h: &Harness) -> Vec<String> {
    sent(h)
        .iter()
        .map(|(_, b)| b["method"].as_str().unwrap().to_owned())
        .collect()
}

fn names(r: &Value) -> Vec<&str> {
    r["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect()
}

const CALL: &str = "/connections/notes-1/tools/search/calls";
const LIST: &str = "/connections/notes-1/tools";

#[tokio::test]
async fn an_owner_calls_a_tool_after_the_handshake() {
    let h = ready_mcp(Registry::new()).await;
    handshake(&h);
    let output = json!({"content": [{"type": "text", "text": "3 notes"}], "isError": false});
    post(&h, result(2, &output));
    let (status, r) = call(&h, OWNER, "POST", CALL, Some(json!({"input": {"q": "x"}}))).await;
    assert_eq!((status, r), (StatusCode::OK, output));

    let sent = sent(&h);
    assert_eq!(
        methods_sent(&h),
        ["initialize", "notifications/initialized", "tools/call"]
    );
    assert!(sent[1].1.get("id").is_none(), "a notification has no id");
    let (request, body) = &sent[2];
    assert_eq!(
        body["params"],
        json!({"name": "search", "arguments": {"q": "x"}})
    );
    for (name, value) in [
        ("authorization", "Bearer at"),
        ("mcp-session-id", "s-1"),
        ("mcp-protocol-version", "2025-06-18"),
        ("accept", "application/json, text/event-stream"),
    ] {
        assert_eq!(request.header_value(name), Some(value), "{name}");
    }
    // San Mateo ends the session that it opened.
    h.san.flush().await;
    let last = h.http.requests_to(NOTES).pop().unwrap();
    assert_eq!(last.method, "DELETE");
    assert_eq!(last.header_value("mcp-session-id"), Some("s-1"));
}

/// A server can answer with an event stream, with other messages before
/// the reply.
#[tokio::test]
async fn a_reply_in_an_event_stream_is_read() {
    let h = ready_mcp(Registry::new()).await;
    handshake(&h);
    let stream = concat!(
        ": hello\r\n\r\n",
        "event: message\r\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\r\n\r\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":2,\ndata: \"result\":{\"content\":[]}}\n\n",
    );
    post(
        &h,
        HttpResponse::new(200, stream).header("content-type", "text/event-stream; charset=utf-8"),
    );
    let (status, r) = call(&h, OWNER, "POST", CALL, Some(json!({}))).await;
    assert_eq!((status, r), (StatusCode::OK, json!({"content": []})));
    // No input is an empty object, as MCP needs.
    assert_eq!(sent(&h)[2].1["params"]["arguments"], json!({}));
}

/// A server of MCP 2026-07-28 has no handshake.
#[tokio::test]
async fn a_server_with_no_handshake_gets_a_stateless_call() {
    let h = ready_mcp(Registry::new()).await;
    let refused = json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32022, "message": "Unsupported protocol version"}});
    post(&h, HttpResponse::json(400, &refused));
    let output = json!({"resultType": "complete", "content": []});
    post(&h, result(2, &output));
    let uri = "/connections/notes-1/tools/%E4%B8%96%E7%95%8C/calls";
    let (status, r) = call(&h, OWNER, "POST", uri, Some(json!({}))).await;
    assert_eq!((status, r), (StatusCode::OK, output));
    assert_eq!(methods_sent(&h), ["initialize", "tools/call"]);
    let (request, body) = &sent(&h)[1];
    assert_eq!(
        body["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"],
        "2026-07-28"
    );
    assert!(body["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"].is_object());
    for (name, value) in [
        ("mcp-protocol-version", "2026-07-28"),
        ("mcp-method", "tools/call"),
        ("mcp-name", "=?base64?5LiW55WM?="),
    ] {
        assert_eq!(request.header_value(name), Some(value), "{name}");
    }
}

/// A tool can change something, so San Mateo sends the call one time only.
/// The reply tells the status of the server, and no text of the token.
#[tokio::test]
async fn a_failed_call_is_an_error_and_is_not_sent_again() {
    let error = |code: i64| json!({"jsonrpc": "2.0", "id": 2, "error": {"code": code, "message": "no\nsuch tool"}});
    let cases = [
        (HttpResponse::json(200, &error(-32602)), 200, "no such tool"),
        (HttpResponse::json(400, &error(-32020)), 400, "no such tool"),
        (HttpResponse::new(503, "down"), 503, "HTTP 503"),
        (HttpResponse::new(403, ""), 403, "HTTP 403"),
        (HttpResponse::new(200, "<html>"), 200, "no JSON-RPC reply"),
        (result(7, &json!({})), 200, "no JSON-RPC reply"),
        (
            result(2, &json!({"resultType": "input_required"})),
            200,
            "more input",
        ),
    ];
    for (reply, upstream, text) in cases {
        let h = ready_mcp(Registry::new()).await;
        handshake(&h);
        post(&h, reply);
        let (status, r) = call(&h, OWNER, "POST", CALL, Some(json!({}))).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{r}");
        assert_eq!(r["error"]["code"], "mcp_request_failed");
        assert_eq!(r["error"]["upstream_status"], upstream);
        let message = r["error"]["message"].as_str().unwrap();
        assert!(message.contains(text), "{message}");
        assert_eq!(methods_sent(&h).len(), 3);
    }
    let h = ready_mcp(Registry::new()).await;
    handshake(&h);
    h.http.fail("POST", NOTES, TransportError::Timeout);
    let (_, r) = call(&h, OWNER, "POST", CALL, Some(json!({}))).await;
    assert_eq!(r["error"]["code"], "upstream_error");
    assert_eq!(methods_sent(&h).len(), 3);
}

/// A sign-in problem or a fault of the server is not a sign of a server
/// with no handshake, and an unknown version is not a session.
#[tokio::test]
async fn a_failed_handshake_sends_no_call() {
    let version = json!({"protocolVersion": "1999-01-01"});
    for reply in [
        HttpResponse::new(401, ""),
        HttpResponse::new(403, ""),
        HttpResponse::new(429, ""),
        HttpResponse::new(500, ""),
        result(1, &version),
    ] {
        let h = ready_mcp(Registry::new()).await;
        post(&h, reply);
        let (_, r) = call(&h, OWNER, "POST", CALL, Some(json!({}))).await;
        assert_eq!(r["error"]["code"], "mcp_request_failed", "{r}");
        assert_eq!(methods_sent(&h), ["initialize"]);
    }
}

#[tokio::test]
async fn a_tool_input_must_be_an_object() {
    let h = ready_mcp(Registry::new()).await;
    let (status, r) = call(&h, OWNER, "POST", CALL, Some(json!({"input": [1]}))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{r}");
    assert!(sent(&h).is_empty());
}

#[tokio::test]
async fn an_owner_lists_the_tools_of_each_page() {
    let h = ready_mcp(
        Registry::new()
            .action(Act("notes", "digest"))
            .action(Act("notes", "search")),
    )
    .await;
    handshake(&h);
    let mut page = listed(&["search", "delete"]);
    page["nextCursor"] = json!("p2");
    post(&h, result(2, &page));
    post(&h, result(3, &listed(&["add"])));
    let (status, r) = call(&h, OWNER, "GET", LIST, None).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    // The action of the app hides the tool with the same name, as in a call.
    assert_eq!(names(&r), ["digest", "search", "delete", "add"]);
    assert_eq!(r["data"][1]["source"], "action");
    assert_eq!(
        r["data"][2],
        json!({
            "name": "delete", "source": "mcp", "title": null, "description": "Does delete",
            "input_schema": {"type": "object"}, "output_schema": null, "annotations": null,
        })
    );
    assert_eq!(sent(&h)[3].1["params"]["cursor"], "p2");
}

/// A server that gives the same cursor again does not hold San Mateo.
#[tokio::test]
async fn an_endless_list_stops() {
    let h = ready_mcp(Registry::new()).await;
    handshake(&h);
    for id in 2..60 {
        let mut page = listed(&["search"]);
        page["nextCursor"] = json!("again");
        post(&h, result(id, &page));
    }
    let (_, r) = call(&h, OWNER, "GET", LIST, None).await;
    assert_eq!(r["error"]["code"], "mcp_request_failed", "{r}");
    assert!(methods_sent(&h).len() <= 22);
}

#[tokio::test]
async fn another_integration_has_only_its_actions() {
    let h = ready_mcp(Registry::new().action(Act("crm", "echo"))).await;
    let (status, r) = call(&h, OWNER, "GET", "/connections/crm-1/tools", None).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_eq!(names(&r), ["echo"]);
    let uri = "/connections/crm-1/tools/nope/calls";
    let (_, r) = call(&h, OWNER, "POST", uri, Some(json!({}))).await;
    assert_eq!(r["error"]["code"], "unknown_function");
    let (_, r) = call(&h, OWNER, "GET", "/connections/nope/tools", None).await;
    assert_eq!(r["error"]["code"], "unknown_connection");
    assert!(h.http.requests().is_empty());
}

/// The point of the feature: an agent gets one tool of a server, and no
/// other way to the rest of it.
#[tokio::test]
async fn a_grant_that_names_tools_opens_only_those() {
    let h = ready_mcp(Registry::new()).await;
    let (id, token) = grant(
        &h,
        json!({"key": "notes", "write": true, "tools": ["search"]}),
    )
    .await;
    handshake(&h);
    post(&h, result(2, &json!({"content": []})));
    let (status, r) = call(
        &h,
        &token,
        "POST",
        "/grant/tools/notes/search",
        Some(json!({})),
    )
    .await;
    assert_eq!((status, r), (StatusCode::OK, json!({"content": []})));
    let before = methods_sent(&h).len();

    let (status, r) = call(
        &h,
        &token,
        "POST",
        "/grant/tools/notes/delete",
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(r["error"]["code"], "grant_tool");
    // A raw MCP message would name any tool in its body.
    let raw =
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "delete"}});
    let (status, r) = call(&h, &token, "POST", "/grant/proxy/notes/", Some(raw)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(r["error"]["code"], "grant_tool");
    let check = json!({"integration": "notes", "method": "POST"});
    let (_, r) = call(&h, &token, "POST", "/grant/check", Some(check)).await;
    assert_eq!(r["data"]["refusal"], "grant_tool", "{r}");
    assert_eq!(methods_sent(&h).len(), before);

    let (_, calls) = call(&h, OWNER, "GET", &format!("/grants/{id}/calls"), None).await;
    let mut verdicts: Vec<&str> = calls["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["verdict"].as_str().unwrap())
        .collect();
    // The clock of the tests stands still, so the order is not fixed.
    verdicts.sort_unstable();
    assert_eq!(verdicts, ["allow", "tool", "tool"]);
}

/// A grant with no tool list keeps the raw messages, and a grant for
/// another kind of provider keeps its proxy calls beside its tools.
#[tokio::test]
async fn the_raw_proxy_stays_open_where_it_was() {
    let h = ready_mcp(Registry::new().action(Act("crm", "echo"))).await;
    let (_, token) = grant(&h, json!({"key": "notes", "write": true})).await;
    post(&h, HttpResponse::new(200, "{}"));
    let (status, _) = call(&h, &token, "POST", "/grant/proxy/notes/", Some(json!({}))).await;
    assert_eq!(status, StatusCode::OK);
    let (_, token) = grant(&h, json!({"key": "crm", "write": true, "tools": ["echo"]})).await;
    let url = "https://api.crm.example.com/notes";
    h.http.reply("POST", url, HttpResponse::new(201, "{}"));
    let (status, _) = call(
        &h,
        &token,
        "POST",
        "/grant/proxy/crm/notes",
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
}

/// The rehearsal of a narrower grant gives the verdict of the proxy.
#[tokio::test]
async fn a_rehearsal_refuses_the_raw_messages_too() {
    let h = ready_mcp(Registry::new()).await;
    let (id, _) = grant(
        &h,
        json!({"key": "notes", "write": true, "tools": ["search"]}),
    )
    .await;
    // A row from before the grant rule.
    let mut row = san_mateo::store::GrantCallRow {
        id: uuid::Uuid::from_u128(77),
        environment: "dev".into(),
        grant_id: id.parse().unwrap(),
        integration: "notes".into(),
        connection_id: Some("notes-1".into()),
        method: "POST".into(),
        path: "/".into(),
        status: Some(200),
        verdict: 0,
        at: now(&h),
        goal: None,
        intent: None,
    };
    h.store.insert_grant_call(row.clone()).await.unwrap();
    row.id = uuid::Uuid::from_u128(78);
    row.method = "GET".into();
    h.store.insert_grant_call(row).await.unwrap();
    let uri = format!("/grants/{id}/rehearse");
    let (status, r) = call(&h, OWNER, "POST", &uri, Some(json!({}))).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_eq!(r["data"]["allowed"], 1, "{r}");
    assert_eq!(r["data"]["refused_calls"][0]["method"], "POST", "{r}");
    assert_eq!(r["data"]["refused_calls"][0]["reason"], "tool", "{r}");
}

/// The holder sees the tools that it can call, and no other tool name.
#[tokio::test]
async fn a_holder_lists_only_the_tools_that_it_can_call() {
    let h = ready_mcp(Registry::new()).await;
    let (id, token) = grant(
        &h,
        json!({"key": "notes", "write": true, "tools": ["search", "gone"]}),
    )
    .await;
    handshake(&h);
    post(&h, result(2, &listed(&["search", "delete"])));
    let (status, r) = call(&h, &token, "GET", "/grant/tools/notes", None).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_eq!(names(&r), ["search"]);
    assert_eq!(r["data"][0]["input_schema"], json!({"type": "object"}));
    // The list goes to the server, so it is a call of the grant.
    let (_, calls) = call(&h, OWNER, "GET", &format!("/grants/{id}/calls"), None).await;
    let c = &calls["data"][0];
    assert_eq!(
        (&c["method"], &c["path"], &c["status"]),
        (&json!("GET"), &json!("/"), &json!(200))
    );
    let (_, r) = call(&h, OWNER, "GET", &format!("/grants/{id}"), None).await;
    assert_eq!(r["data"]["uses"], 1, "{r}");

    // A read grant calls no tool, so it sees none.
    let (_, read) = grant(
        &h,
        json!({"key": "notes", "write": false, "tools": ["search"]}),
    )
    .await;
    handshake(&h);
    post(&h, result(2, &listed(&["search"])));
    let (_, r) = call(&h, &read, "GET", "/grant/tools/notes", None).await;
    assert!(names(&r).is_empty(), "{r}");

    let (status, r) = call(&h, &token, "GET", "/grant/tools/crm", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(r["error"]["code"], "unknown_provider_config");
}

/// The agent uses the grant MCP server only.
#[tokio::test]
async fn the_grant_mcp_server_lists_and_calls_the_tools() {
    let h = ready_mcp(Registry::new()).await;
    let (_, token) = grant(
        &h,
        json!({"key": "notes", "write": true, "tools": ["search"]}),
    )
    .await;
    let rpc = |name: &str, args: Value| {
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": name, "arguments": args}})
    };
    handshake(&h);
    post(&h, result(2, &listed(&["search", "delete"])));
    let ask = json!({"integration": "notes", "goal": "g", "intent": "i"});
    let body = rpc("tool_list", ask);
    let (_, r) = call(&h, &token, "POST", "/grant/mcp", Some(body)).await;
    let text = r["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("search") && !text.contains("delete"), "{r}");
    handshake(&h);
    post(&h, result(2, &json!({"content": [], "isError": false})));
    let ask =
        json!({"integration": "notes", "tool": "search", "input": {}, "goal": "g", "intent": "i"});
    let (_, r) = call(
        &h,
        &token,
        "POST",
        "/grant/mcp",
        Some(rpc("tool_call", ask)),
    )
    .await;
    assert_ne!(r["result"]["isError"], true, "{r}");
}

/// The tools of a grant wait for a person, as its other writes do.
#[tokio::test]
async fn a_held_tool_call_waits_for_a_person() {
    let h = ready_mcp(Registry::new()).await;
    let body = json!({
        "display_name": "agent", "end_user_id": "user-1", "expires_in_ms": DAY_MS,
        "approval": "writes",
        "integrations": [{"key": "notes", "write": true, "tools": ["search"]}],
    });
    let (_, r) = call(&h, OWNER, "POST", "/grants", Some(body)).await;
    let token = format!("Bearer {}", r["data"]["token"].as_str().unwrap());
    let tool = "/grant/tools/notes/search";
    let (_, r) = call(&h, &token, "POST", tool, Some(json!({}))).await;
    assert_eq!(r["error"]["code"], "approval_pending", "{r}");
    assert!(sent(&h).is_empty());
    let id = r["error"]["approval"]["id"].as_str().unwrap();
    let uri = format!("/grant-approvals/{id}/approve");
    let (status, r) = call(&h, OWNER, "POST", &uri, None).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    handshake(&h);
    post(&h, result(2, &json!({"content": []})));
    let (status, r) = call(&h, &token, "POST", tool, Some(json!({}))).await;
    assert_eq!(status, StatusCode::OK, "{r}");
}
