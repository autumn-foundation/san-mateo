//! A `GET` that runs a call by its name cannot take a grant past the method
//! that the grant checked.
//!
//! The Telegram Bot API names the call in the path and runs each call also
//! as a `GET`: "We support GET and POST HTTP methods" (Bot API, "Making
//! requests"). So a read grant must not send `GET /sendMessage?text=hi`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::transport::HttpResponse;
use san_mateo::{
    ConnectOptions, ConnectSessionInput, EndUser, NewIntegration, ProxyRequest, Registry, Result,
    Secret, SyncContext, SyncFunction, SyncRehearsalOptions, SyncSpec,
};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const OWNER: &str = "Bearer sk_test_dev_0123456789";
const SEND: &str = "/sendMessage?chat_id=1&text=hi";
/// Sends each later message of the bot to another server.
const HOOK_MOVE: &str = "/setWebhook?url=https://other.example.com/";

/// Paths that run a call that is not a read, or that can be one for the
/// server.
const WRITES: [&str; 10] = [
    SEND,
    HOOK_MOVE,
    // The names are not case-sensitive.
    "/SENDMESSAGE?chat_id=1&text=hi",
    "//sendMessage?chat_id=1&text=hi",
    "/%73endMessage?chat_id=1&text=hi",
    "/getMe/../logOut",
    "/getMe/%2e%2e/logOut",
    // The offset deletes the updates before it.
    "/getUpdates?offset=9",
    // The reply is a token that works outside San Mateo.
    "/getManagedBotToken?user_id=1",
    "/",
];

/// Calls the bot with a `GET` in a sync.
struct Sends {
    sent: Arc<Mutex<Vec<bool>>>,
}

#[async_trait]
impl SyncFunction for Sends {
    fn spec(&self) -> SyncSpec {
        SyncSpec {
            name: "sends".into(),
            integration: "bot".into(),
            models: vec!["Chat".into()],
            frequency: Duration::from_secs(3_600),
            auto_start: false,
        }
    }
    async fn run(&self, ctx: &SyncContext) -> Result<()> {
        for endpoint in ["/getChat?chat_id=1", SEND] {
            let went = ctx.proxy(ProxyRequest::get(endpoint)).await;
            self.sent.lock().unwrap().push(went.is_ok());
        }
        Ok(())
    }
}

async fn call(
    h: &Harness,
    method: &str,
    uri: &str,
    bearer: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let body = body.map_or_else(Body::empty, |b| Body::from(b.to_string()));
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", bearer)
        .header("content-type", "application/json")
        .body(body)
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

/// A Telegram connection of `user-1`, and the root of its calls.
struct Bot {
    h: Harness,
    conn: san_mateo::Connection,
    root: String,
}

async fn bot(registry: Registry) -> Bot {
    let h = harness_with_catalog(registry, san_mateo::provider::BUILTIN_YAML);
    h.san
        .create_integration(
            "dev",
            NewIntegration {
                unique_key: "bot".to_owned(),
                provider: "telegram".to_owned(),
                ..NewIntegration::default()
            },
        )
        .await
        .unwrap();
    let input = ConnectSessionInput {
        end_user: Some(EndUser {
            id: "user-1".to_owned(),
            ..EndUser::default()
        }),
        ..ConnectSessionInput::default()
    };
    let s = h.san.create_connect_session("dev", input).await.unwrap();
    let token = uuid::Uuid::new_v4().simple().to_string();
    let root = format!("https://api.telegram.org/bot{token}");
    for name in ["getMe", "getChat", "GetChat", "sendMessage", "setWebhook"] {
        for method in ["GET", "POST"] {
            let url = format!("{root}/{name}");
            h.http.reply(method, &url, HttpResponse::new(200, "{}"));
        }
    }
    let conn = h
        .san
        .connect_api_key(
            s.token.expose(),
            "bot",
            Secret::new(token),
            ConnectOptions::default(),
        )
        .await
        .unwrap();
    Bot { h, conn, root }
}

impl Bot {
    /// The calls that reached Telegram after the check of the token. The
    /// text has no token.
    fn sent(&self) -> Vec<String> {
        self.h
            .http
            .requests()
            .iter()
            .filter(|r| r.url.starts_with("https://api.telegram.org/"))
            .skip(1)
            .map(|r| {
                let call = r.url.strip_prefix(&self.root).unwrap_or("another root");
                format!("{} {call}", r.method)
            })
            .collect()
    }

    async fn grant(&self, integration: Value, approval: &str) -> String {
        let (status, r) = call(
            &self.h,
            "POST",
            "/grants",
            OWNER,
            Some(json!({
                "display_name": "agent",
                "end_user_id": "user-1",
                "integrations": [integration],
                "expires_in_ms": 86_400_000,
                "approval": approval,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "the grant is not made");
        format!("Bearer {}", r["data"]["token"].as_str().unwrap())
    }
}

#[tokio::test]
async fn a_read_grant_cannot_run_a_call_that_writes() {
    let b = bot(Registry::new()).await;
    let agent = b.grant(json!({"key": "bot", "write": false}), "none").await;
    // The control: the grant refuses the call as a POST.
    let uri = format!("/grant/proxy/bot{SEND}");
    let (status, r) = call(&b.h, "POST", &uri, &agent, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{r}");

    let mut codes = Vec::new();
    for path in WRITES {
        let uri = format!("/grant/proxy/bot{path}");
        for method in ["GET", "HEAD"] {
            let (status, r) = call(&b.h, method, &uri, &agent, None).await;
            codes.push((path, status, r["error"]["code"].clone()));
        }
    }
    assert_eq!(b.sent(), Vec::<String>::new());
    assert!(
        codes.iter().all(|(_, s, _)| *s == StatusCode::FORBIDDEN),
        "{codes:?}"
    );
}

#[tokio::test]
async fn a_get_that_writes_does_not_pass_the_approval_step() {
    let b = bot(Registry::new()).await;
    let agent = b
        .grant(json!({"key": "bot", "write": true}), "writes")
        .await;
    let uri = format!("/grant/proxy/bot{SEND}");
    let (_, r) = call(&b.h, "GET", &uri, &agent, None).await;
    assert_eq!(b.sent(), Vec::<String>::new());
    assert_eq!(r["error"]["code"], "grant_method");
    // The same call as a POST asks the person.
    call(&b.h, "POST", &uri, &agent, None).await;
    let (_, asked) = call(&b.h, "GET", "/grant-approvals", OWNER, None).await;
    assert_eq!(asked["data"].as_array().unwrap().len(), 1, "{asked}");
    assert_eq!(b.sent(), Vec::<String>::new());
}

#[tokio::test]
async fn the_mcp_tool_and_the_preflight_refuse_it_too() {
    let b = bot(Registry::new()).await;
    let agent = b.grant(json!({"key": "bot", "write": false}), "none").await;
    let (_, r) = call(
        &b.h,
        "POST",
        "/grant/mcp",
        &agent,
        Some(json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "proxy", "arguments": {
                "integration": "bot", "method": "GET", "endpoint": "/sendMessage",
                "query": {"chat_id": "1", "text": "hi"},
            }},
        })),
    )
    .await;
    assert_eq!(b.sent(), Vec::<String>::new());
    assert_eq!(r["result"]["isError"], true, "{r}");
    let check = json!({"integration": "bot", "method": "GET", "path": SEND});
    let (_, r) = call(&b.h, "POST", "/grant/check", &agent, Some(check)).await;
    assert_eq!(r["data"]["allowed"], false, "{r}");
}

#[tokio::test]
async fn a_rehearsal_does_not_send_it() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let b = bot(Registry::new().sync(Sends { sent: seen.clone() })).await;
    b.h.san
        .rehearse_sync(
            "dev",
            &b.conn.key(),
            "sends",
            SyncRehearsalOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(*seen.lock().unwrap(), [true, false]);
    assert_eq!(b.sent(), ["GET /getChat?chat_id=1"]);
}

#[tokio::test]
async fn a_read_call_and_a_post_with_write_access_still_go_out() {
    let b = bot(Registry::new()).await;
    let reads = b.grant(json!({"key": "bot", "write": false}), "none").await;
    for path in ["/getMe", "/getChat?chat_id=1", "/GetChat?chat_id=1"] {
        let uri = format!("/grant/proxy/bot{path}");
        let (status, r) = call(&b.h, "GET", &uri, &reads, None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {r}");
    }
    let writes = b.grant(json!({"key": "bot", "write": true}), "none").await;
    let uri = format!("/grant/proxy/bot{SEND}");
    let (status, r) = call(&b.h, "POST", &uri, &writes, None).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_eq!(b.sent().len(), 4);
}
