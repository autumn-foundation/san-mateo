//! The exact bytes of the connection replies of
//! `GET /connections/{connection_id}` and `POST /connections`: the fields,
//! their order, the JSON escapes and the hidden refresh tokens.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::store::Store as _;
use san_mateo::{NewIntegration, Registry};
use serde_json::{Value, json};
use tower::ServiceExt as _;

/// Providers that the shared test catalog does not have.
const MORE: &str = r"
notes:
    auth_mode: MCP_OAUTH2
    proxy:
        base_url: https://mcp.notes.example.com/mcp
social:
    auth_mode: ATPROTO_OAUTH2
aws:
    auth_mode: AWS_SIGV4
    proxy:
        base_url: https://sts.amazonaws.com
";

/// The body of a call that must succeed.
async fn call(h: &Harness, method: &str, uri: &str, body: &Value) -> String {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {SECRET}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(req)
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "{method} {uri}");
    assert_eq!(res.headers()["content-type"], "application/json");
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    String::from_utf8(body.to_vec()).unwrap()
}

/// A harness with an integration of `provider`.
async fn harness_for(provider: &str) -> Harness {
    let h = harness_with_catalog(Registry::new(), &format!("{CATALOG}{MORE}"));
    let new = NewIntegration {
        unique_key: provider.to_owned(),
        provider: provider.to_owned(),
        client_id: Some("client".to_owned()),
        client_secret: Some(random_secret().into()),
        ..NewIntegration::default()
    };
    h.san.create_integration("dev", new).await.unwrap();
    h
}

/// Imports the credentials `given`, then checks the bytes of the import
/// reply, of the read with refresh tokens (`full`) and of the plain read
/// (`hidden`). The messages show no value.
async fn check(provider: &str, given: &Value, full: &Value, hidden: &Value) {
    let h = harness_for(provider).await;
    let import = json!({
        "connection_id": "c-1",
        "provider_config_key": provider,
        "credentials": given,
        "connection_config": {
            "z": 1,
            "refreshToken": "cfg",
            "a": {"Refresh-Token": ["x"], "keep": [{"refresh_token": 1, "b": null}]},
        },
        "metadata": {"z": [1, 2.5, null, true], "refresh_token": "kept", "a": "</script>\u{7f}"},
        "tags": {"t\"1": "é\n"},
        "end_user": {"id": "user \\1", "display_name": "Ada\t\u{1}", "tags": {"k": "v"}},
        "webhook_url_override": "https://hooks.example.com/other",
    });
    let imported = call(&h, "POST", "/connections", &import).await;
    let row = h.store.get_connection("dev", provider, "c-1").await;
    let id = row.unwrap().unwrap().id.to_string();
    let reply = |credentials: &Value, config: Value, fetched: Value| {
        json!({
            "id": id,
            "connection_id": "c-1",
            "provider_config_key": provider,
            "provider": provider,
            "connection_config": config,
            "metadata": import["metadata"],
            "created_at": "2023-11-14T22:13:20Z",
            "updated_at": "2023-11-14T22:13:20Z",
            "last_fetched_at": fetched,
            "credentials": credentials,
            "end_user": {
                "id": "user \\1",
                "email": null,
                "display_name": "Ada\t\u{1}",
                "tags": {"k": "v"},
                "organization": null,
            },
            "tags": {"t\"1": "é\n"},
            "errors": [],
            "webhook_url_override": "https://hooks.example.com/other",
        })
        .to_string()
    };
    let config = &import["connection_config"];
    let want = reply(full, config.clone(), Value::Null);
    assert!(imported == want, "import reply of {provider}");

    h.clock.advance(chrono::Duration::milliseconds(1_500));
    let fetched = json!("2023-11-14T22:13:21.500Z");
    let uri = format!("/connections/c-1?provider_config_key={provider}");
    let got = call(&h, "GET", &format!("{uri}&refresh_token=true"), &json!({})).await;
    let want = reply(full, config.clone(), fetched.clone());
    assert!(got == want, "full reply of {provider}");

    let got = call(&h, "GET", &uri, &json!({})).await;
    let config = json!({"z": 1, "a": {"keep": [{"b": null}]}});
    let want = reply(hidden, config, fetched);
    assert!(got == want, "plain reply of {provider}");
}

#[tokio::test]
async fn an_oauth2_connection_has_exact_bytes() {
    let full = json!({
        "type": "OAUTH2",
        "access_token": "at \"1\"",
        "refresh_token": "rt",
        "expires_at": "2033-05-18T03:33:20Z",
        "raw": {"scope": "a b", "refresh_token": "rt", "n": {"refreshToken": "rt", "k": 1.5}},
    });
    let hidden = json!({
        "type": "OAUTH2",
        "access_token": "at \"1\"",
        "expires_at": "2033-05-18T03:33:20Z",
        "raw": {"scope": "a b", "n": {"k": 1.5}},
    });
    check("crm", &full, &full, &hidden).await;
}

#[tokio::test]
async fn an_oauth2_connection_with_no_raw_reply_has_exact_bytes() {
    let given = json!({"type": "OAUTH2", "access_token": "at"});
    let want = json!({"type": "OAUTH2", "access_token": "at", "raw": null});
    check("crm", &given, &want, &want).await;
}

#[tokio::test]
async fn a_client_credentials_connection_has_exact_bytes() {
    let full = json!({
        "type": "OAUTH2_CC",
        "token": "t",
        "client_id": "id",
        "client_secret": "s",
        "expires_at": "2033-05-18T03:33:20Z",
        "raw": ["x", {"refresh_token": "rt"}],
    });
    let mut hidden = full.clone();
    hidden["raw"] = json!(["x", {}]);
    check("machine", &full, &full, &hidden).await;
}

#[tokio::test]
async fn a_two_step_connection_has_exact_bytes() {
    let full = json!({
        "type": "TWO_STEP",
        "token": "t",
        "expires_at": "2033-05-18T03:33:20Z",
        "raw": {"refresh_token": "rt", "token": "t"},
        "username": "u",
        "refreshToken": "field",
        "nested": {"b": 1, "refresh-token": 2},
    });
    let hidden = json!({
        "type": "TWO_STEP",
        "token": "t",
        "expires_at": "2033-05-18T03:33:20Z",
        "raw": {"token": "t"},
        "username": "u",
        "nested": {"b": 1},
    });
    check("twostep", &full, &full, &hidden).await;
}

/// The plain reply has no secret of the dynamic client.
#[tokio::test]
async fn an_mcp_connection_has_exact_bytes() {
    let full = json!({
        "type": "MCP_OAUTH2",
        "access_token": "at",
        "refresh_token": "rt",
        "expires_at": "2033-05-18T03:33:20Z",
        "raw": {"refresh_token": "rt", "scope": "a", "client_secret": "raw"},
        "client": {
            "registration": "dynamic",
            "issuer": "https://auth.notes.example.com",
            "resource": "https://mcp.notes.example.com/mcp",
            "client_id": "dyn-1",
            "client_secret": "cs",
            "auth_method": "client_secret_post",
        },
    });
    let mut hidden = full.clone();
    hidden["raw"] = json!({"scope": "a", "client_secret": "raw"});
    hidden.as_object_mut().unwrap().remove("refresh_token");
    let client = hidden["client"].as_object_mut().unwrap();
    client.remove("client_secret");
    check("notes", &full, &full, &hidden).await;
}

/// The plain reply has no private key of the `DPoP` proofs.
#[tokio::test]
async fn an_atproto_connection_has_exact_bytes() {
    let full = json!({
        "type": "ATPROTO_OAUTH2",
        "access_token": "at",
        "refresh_token": "rt",
        "expires_at": "2033-05-18T03:33:20Z",
        "raw": {"refresh_token": "rt", "scope": "atproto"},
        "did": "did:web:alice.example.com",
        "pds_url": "https://pds.example.com",
        "issuer": "https://entry.example.com",
        "client_id": "https://sm.example.com/c",
        "dpop_key": "key",
    });
    let mut hidden = full.clone();
    hidden["raw"] = json!({"scope": "atproto"});
    let fields = hidden.as_object_mut().unwrap();
    fields.remove("refresh_token");
    fields.remove("dpop_key");
    check("social", &full, &full, &hidden).await;
}

#[tokio::test]
async fn an_aws_connection_has_exact_bytes() {
    let keys = json!({
        "type": "AWS_SIGV4",
        "access_key_id": "id",
        "secret_access_key": "s",
        "session_token": "st",
        "expires_at": "2033-05-18T03:33:20Z",
    });
    check("aws", &keys, &keys, &keys).await;
}

#[tokio::test]
async fn connections_with_no_token_reply_have_exact_bytes() {
    let key = json!({"type": "API_KEY", "apiKey": "k"});
    check("keyed", &key, &key, &key).await;
    let basic = json!({"type": "BASIC", "username": "u", "password": "p"});
    check("basic", &basic, &basic, &basic).await;
    let none = json!({"type": "NONE"});
    check("open", &none, &none, &none).await;
}

#[tokio::test]
async fn a_connection_with_no_optional_field_has_exact_bytes() {
    let h = harness_for("open").await;
    let import = json!({"connection_id": "c-1", "provider_config_key": "open", "credentials": {"type": "NONE"}});
    let got = call(&h, "POST", "/connections", &import).await;
    let row = h.store.get_connection("dev", "open", "c-1").await;
    let id = row.unwrap().unwrap().id;
    let want = format!(
        "{{\"connection_config\":{{}},\"connection_id\":\"c-1\",\
         \"created_at\":\"2023-11-14T22:13:20Z\",\"credentials\":{{\"type\":\"NONE\"}},\
         \"end_user\":null,\"errors\":[],\"id\":\"{id}\",\"last_fetched_at\":null,\
         \"metadata\":{{}},\"provider\":\"open\",\"provider_config_key\":\"open\",\
         \"tags\":{{}},\"updated_at\":\"2023-11-14T22:13:20Z\",\"webhook_url_override\":null}}"
    );
    assert_eq!(got, want);
}
