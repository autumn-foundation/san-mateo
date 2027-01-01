//! A `GET` with an AWS `Action` cannot take a grant call past the method
//! that the grant checked.
//!
//! The Query API of AWS names the call in the `Action` parameter, and AWS
//! takes a `GET` for each action: "IAM and AWS STS support GET and POST
//! requests for all actions" (IAM User Guide, "Calling the IAM API using
//! HTTP query requests"). So a read grant must not send
//! `GET /?Action=DeleteUser`.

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
    SyncContext, SyncFunction, SyncRehearsalOptions, SyncSpec,
};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const OWNER: &str = "Bearer sk_test_dev_0123456789";
const STS: &str = "https://sts.us-east-1.amazonaws.com/";
const IAM: &str = "https://iam.amazonaws.com/";
const DELETE: &str = "?Action=DeleteUser&UserName=bob&Version=2010-05-08";

/// Queries that name an action that is not a read, or that can be one for
/// the server.
const WRITES: [&str; 8] = [
    DELETE,
    "?Version=2010-05-08&%41ction=CreateAccessKey",
    "?action=DeleteUser",
    "?Action=ListUsers&Action=DeleteUser",
    "?Ac%74ion=DeleteUser",
    "?Action=",
    "?Action=GetawayUser",
    // These give new credentials with all rights of the connection.
    "?Action=GetSessionToken",
];

/// Calls IAM with a `GET` in a sync.
struct Deletes {
    sent: Arc<Mutex<Vec<bool>>>,
}

#[async_trait]
impl SyncFunction for Deletes {
    fn spec(&self) -> SyncSpec {
        SyncSpec {
            name: "deletes".into(),
            integration: "iam".into(),
            models: vec!["User".into()],
            frequency: Duration::from_secs(3_600),
            auto_start: false,
        }
    }
    async fn run(&self, ctx: &SyncContext) -> Result<()> {
        for query in ["?Action=ListUsers", DELETE] {
            let went = ctx.proxy(ProxyRequest::get(format!("/{query}"))).await;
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

/// An IAM connection of `user-1`.
async fn iam(registry: Registry) -> (Harness, san_mateo::Connection) {
    let h = harness_with_catalog(registry, san_mateo::provider::BUILTIN_YAML);
    h.san
        .create_integration(
            "dev",
            NewIntegration {
                unique_key: "iam".to_owned(),
                provider: "aws-iam-sigv4".to_owned(),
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
    h.http.reply("POST", STS, HttpResponse::new(200, "<ok/>"));
    let keys = json!({
        "access_key_id": "AKIAUSER",
        "secret_access_key": uuid::Uuid::new_v4().to_string(),
    });
    let conn = h
        .san
        .connect_aws_sigv4(
            s.token.expose(),
            "iam",
            keys.as_object().cloned().unwrap(),
            ConnectOptions::default(),
        )
        .await
        .unwrap();
    for _ in 0..WRITES.len() + 2 {
        for method in ["GET", "POST"] {
            h.http.reply(method, IAM, HttpResponse::new(200, "<ok/>"));
        }
    }
    (h, conn)
}

async fn grant(h: &Harness, integration: Value, approval: &str) -> String {
    let (status, r) = call(
        h,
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
    assert_eq!(status, StatusCode::OK, "{r}");
    format!("Bearer {}", r["data"]["token"].as_str().unwrap())
}

/// The queries of the calls that reached IAM.
fn sent(h: &Harness) -> Vec<String> {
    h.http
        .requests()
        .iter()
        .filter(|r| r.url.starts_with(IAM))
        .map(|r| format!("{} {}", r.method, &r.url[IAM.len()..]))
        .collect()
}

#[tokio::test]
async fn a_read_grant_cannot_run_an_action_that_writes() {
    let (h, _) = iam(Registry::new()).await;
    let agent = grant(&h, json!({"key": "iam", "write": false}), "none").await;
    // The control: the grant refuses the action as a POST.
    let (status, r) = call(
        &h,
        "POST",
        &format!("/grant/proxy/iam/{DELETE}"),
        &agent,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{r}");

    let mut codes = Vec::new();
    for query in WRITES {
        let uri = format!("/grant/proxy/iam/{query}");
        let (_, r) = call(&h, "GET", &uri, &agent, None).await;
        codes.push(r["error"]["code"].clone());
    }
    assert_eq!(sent(&h), Vec::<String>::new());
    assert!(codes.iter().all(|c| c == "grant_method"), "{codes:?}");
}

#[tokio::test]
async fn a_get_that_writes_does_not_pass_the_approval_step() {
    let (h, _) = iam(Registry::new()).await;
    let agent = grant(&h, json!({"key": "iam", "write": true}), "writes").await;
    let uri = format!("/grant/proxy/iam/{DELETE}");
    let (_, r) = call(&h, "GET", &uri, &agent, None).await;
    assert_eq!(sent(&h), Vec::<String>::new());
    assert_eq!(r["error"]["code"], "grant_method");
    // The same action as a POST asks the person.
    call(&h, "POST", &uri, &agent, None).await;
    let (_, asked) = call(&h, "GET", "/grant-approvals", OWNER, None).await;
    assert_eq!(asked["data"].as_array().unwrap().len(), 1, "{asked}");
    assert_eq!(sent(&h), Vec::<String>::new());
}

#[tokio::test]
async fn the_mcp_tool_and_the_preflight_refuse_it_too() {
    let (h, _) = iam(Registry::new()).await;
    let agent = grant(&h, json!({"key": "iam", "write": false}), "none").await;
    let (_, r) = call(
        &h,
        "POST",
        "/grant/mcp",
        &agent,
        Some(json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "proxy", "arguments": {
                "integration": "iam", "method": "GET", "endpoint": "/",
                "query": {"Action": "DeleteUser", "UserName": "bob"},
            }},
        })),
    )
    .await;
    assert_eq!(sent(&h), Vec::<String>::new());
    assert_eq!(r["result"]["isError"], true, "{r}");
    let check = json!({"integration": "iam", "method": "GET", "path": format!("/{DELETE}")});
    let (_, r) = call(&h, "POST", "/grant/check", &agent, Some(check)).await;
    assert_eq!(r["data"]["allowed"], false, "{r}");
}

#[tokio::test]
async fn a_rehearsal_does_not_send_it() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (h, conn) = iam(Registry::new().sync(Deletes { sent: seen.clone() })).await;
    h.san
        .rehearse_sync(
            "dev",
            &conn.key(),
            "deletes",
            SyncRehearsalOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(*seen.lock().unwrap(), [true, false]);
    assert_eq!(sent(&h), ["GET ?Action=ListUsers"]);
}

#[tokio::test]
async fn a_read_action_and_a_post_with_write_access_still_go_out() {
    let (h, _) = iam(Registry::new()).await;
    let reads = grant(&h, json!({"key": "iam", "write": false}), "none").await;
    for query in ["?Action=ListUsers&MaxItems=5", "?Action=GetUser", ""] {
        let uri = format!("/grant/proxy/iam/{query}");
        let (status, r) = call(&h, "GET", &uri, &reads, None).await;
        assert_eq!(status, StatusCode::OK, "{query}: {r}");
    }
    let writes = grant(&h, json!({"key": "iam", "write": true}), "none").await;
    let uri = format!("/grant/proxy/iam/{DELETE}");
    let (status, r) = call(&h, "POST", &uri, &writes, None).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_eq!(sent(&h).len(), 4);
}

#[tokio::test]
async fn another_provider_can_have_a_parameter_with_this_name() {
    let h = ready().await;
    connect_crm(&h, "at-1", None, None).await;
    let url = "https://api.crm.example.com/v3/log";
    h.http.reply("GET", url, HttpResponse::new(200, "{}"));
    let agent = grant(&h, json!({"key": "crm", "write": false}), "none").await;
    let uri = "/grant/proxy/crm/v3/log?action=deleted";
    let (status, r) = call(&h, "GET", uri, &agent, None).await;
    assert_eq!(status, StatusCode::OK, "{r}");
}
