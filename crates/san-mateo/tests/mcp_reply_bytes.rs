//! The exact bytes of the tool replies of `POST /mcp` and
//! `POST /grant/mcp`: the fields, their order, the JSON escapes and the
//! numbers.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::GrantSpec;
use san_mateo::store::{ApprovalMode, GrantIntegration};
use san_mateo::transport::HttpResponse;
use serde_json::{Value, json};
use tower::ServiceExt as _;

const NOTES: &str = "https://api.crm.example.com/v3/notes";
const MODERN: &str = "2026-07-28";

/// A provider reply with keys out of order, spaces, escapes, an empty
/// object and numbers at their limits.
const PROVIDER: &str = r#"{ "z": [1, -2, 1.5, 1e21, 18446744073709551615, null, true],
  "a": {"k\"1": "é\n\u0007/", "b": {}, "c": []} }"#;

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

/// Calls a tool. Gives the text of the reply.
async fn call(
    h: &Harness,
    path: &str,
    token: &str,
    id: &Value,
    modern: bool,
    (tool, arguments): (&str, Value),
) -> String {
    let mut params = json!({"name": tool, "arguments": arguments});
    let mut req = Request::builder()
        .method("POST")
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json");
    if modern {
        params["_meta"] = json!({
            "io.modelcontextprotocol/protocolVersion": MODERN,
            "io.modelcontextprotocol/clientCapabilities": {},
        });
        req = req
            .header("mcp-protocol-version", MODERN)
            .header("mcp-method", "tools/call")
            .header("mcp-name", tool);
    }
    let msg = json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": params});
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

/// A harness with a `crm` connection and the provider reply. Gives the id
/// of the connection too.
async fn provider(status: u16, body: &str) -> (Harness, String) {
    let h = ready().await;
    let id = connect_crm(&h, "at-1", None, None).await.connection_id;
    h.http.reply("GET", NOTES, HttpResponse::new(status, body));
    (h, id)
}

fn grant_proxy() -> (&'static str, Value) {
    (
        "proxy",
        json!({"integration": "crm", "endpoint": "/v3/notes"}),
    )
}

#[tokio::test]
async fn the_grant_proxy_tool_has_exact_bytes() {
    let (h, _) = provider(200, PROVIDER).await;
    let token = grant_token(&h).await;
    let text = r#"{\"body\":{\"a\":{\"b\":{},\"c\":[],\"k\\\"1\":\"é\\n\\u0007/\"},\"z\":[1,-2,1.5,1e+21,18446744073709551615,null,true]},\"status\":200}"#;
    let object = r#"{"body":{"a":{"b":{},"c":[],"k\"1":"é\n\u0007/"},"z":[1,-2,1.5,1e+21,18446744073709551615,null,true]},"status":200}"#;
    assert_eq!(
        call(&h, "/grant/mcp", &token, &json!(7), false, grant_proxy()).await,
        format!(
            r#"{{"id":7,"jsonrpc":"2.0","result":{{"content":[{{"text":"{text}","type":"text"}}],"isError":false,"structuredContent":{object}}}}}"#
        )
    );
    let version = env!("CARGO_PKG_VERSION");
    assert_eq!(
        call(
            &h,
            "/grant/mcp",
            &token,
            &json!("a\"b"),
            true,
            grant_proxy()
        )
        .await,
        format!(
            r#"{{"id":"a\"b","jsonrpc":"2.0","result":{{"_meta":{{"io.modelcontextprotocol/serverInfo":{{"name":"san-mateo-grant","version":"{version}"}}}},"content":[{{"text":"{text}","type":"text"}}],"isError":false,"resultType":"complete","structuredContent":{object}}}}}"#
        )
    );
}

#[tokio::test]
async fn a_provider_error_with_a_text_body_has_exact_bytes() {
    let (h, _) = provider(404, "no \"such\" note").await;
    let token = grant_token(&h).await;
    assert_eq!(
        call(&h, "/grant/mcp", &token, &json!(7), false, grant_proxy()).await,
        r#"{"id":7,"jsonrpc":"2.0","result":{"content":[{"text":"{\"body\":\"no \\\"such\\\" note\",\"status\":404}","type":"text"}],"isError":true,"structuredContent":{"body":"no \"such\" note","status":404}}}"#
    );
}

#[tokio::test]
async fn the_management_proxy_tool_has_exact_bytes() {
    // A tool result has structured content only for an object. The text of
    // a string body has no quotes.
    for (body, text, structured) in [
        (
            r#"{"b": 1, "a": "x"}"#,
            r#"{\"a\":\"x\",\"b\":1}"#,
            r#","structuredContent":{"a":"x","b":1}"#,
        ),
        (r#"[1, "x"]"#, r#"[1,\"x\"]"#, ""),
        (r#""a \"q\"""#, r#"a \"q\""#, ""),
        ("plain text", "plain text", ""),
    ] {
        let (h, id) = provider(200, body).await;
        let args = json!({"integration_id": "crm", "connection_id": id, "endpoint": "/v3/notes"});
        assert_eq!(
            call(
                &h,
                "/mcp",
                SECRET,
                &json!(7),
                false,
                ("proxy_request", args)
            )
            .await,
            format!(
                r#"{{"id":7,"jsonrpc":"2.0","result":{{"content":[{{"text":"{text}","type":"text"}}],"isError":false{structured}}}}}"#
            )
        );
    }
}
