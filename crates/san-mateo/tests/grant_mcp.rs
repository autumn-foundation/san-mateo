//! The grant view (`GET /grant`) and the grant MCP server
//! (`POST /grant/mcp`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::credentials::OAuth2Credentials;
use san_mateo::store::GrantIntegration;
use san_mateo::transport::HttpResponse;
use san_mateo::{
    Credentials, EndUser, GrantSpec, ImportConnection, NewIntegration, Secret, Store as _,
};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const NOTES: &str = "https://api.crm.example.com/v3/notes";
const DAY_MS: u64 = 24 * 60 * 60 * 1000;
const MODERN: &str = "2026-07-28";

async fn send(
    h: &Harness,
    method: &str,
    uri: &str,
    token: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let app = san_mateo::api::router(h.san.clone());
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"));
    // A modern message mirrors its version, method and name in headers.
    if let Some(b) = &body
        && b["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] == MODERN
    {
        req = req
            .header("mcp-protocol-version", MODERN)
            .header("mcp-method", b["method"].as_str().unwrap());
        if let Some(name) = b["params"]["name"].as_str() {
            req = req.header("mcp-name", name);
        }
    }
    let req = match body {
        Some(b) => req
            .header("content-type", "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let res = app.oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, value)
}

async fn grant_in(h: &Harness, env: &str, integrations: &[(&str, bool)]) -> String {
    h.san
        .create_grant(
            env,
            GrantSpec {
                display_name: "agent".into(),
                end_user_id: end_user().id,
                integrations: integrations
                    .iter()
                    .map(|(k, w)| GrantIntegration::new(*k, *w))
                    .collect(),
                expires_in_ms: DAY_MS,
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

async fn rpc(h: &Harness, token: &str, method: &str, params: Value) -> Value {
    let (status, body) = send(
        h,
        "POST",
        "/grant/mcp",
        token,
        Some(json!({"jsonrpc": "2.0", "id": 7, "method": method, "params": params})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["id"], 7);
    body
}

fn modern_meta(url: bool) -> Value {
    let elicitation = if url { json!({"url": {}}) } else { json!({}) };
    json!({
        "io.modelcontextprotocol/protocolVersion": MODERN,
        "io.modelcontextprotocol/clientCapabilities": {"elicitation": elicitation},
    })
}

fn proxy_args() -> Value {
    json!({"integration": "crm", "method": "GET", "endpoint": "/v3/notes", "query": {"limit": "5"}})
}

#[tokio::test]
async fn the_grant_view_shows_access_connections_and_connect_links() {
    let h = ready().await;
    let token = grant_in(&h, "dev", &[("crm", false), ("zen", true)]).await;
    connect_crm(&h, "at-1", None, None).await;

    let (status, body) = send(&h, "GET", "/grant", &token, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let d = &body["data"];
    assert!(d.get("token").is_none());
    assert_eq!(d["end_user_id"], "user-1");
    let list = d["integrations"].as_array().unwrap();
    assert_eq!(list[0]["key"], "crm");
    assert_eq!(list[0]["write"], false);
    assert_eq!(list[0]["connected"], true);
    assert!(list[0].get("connect_url").is_none_or(Value::is_null));
    assert_eq!(list[1]["key"], "zen");
    assert_eq!(list[1]["connected"], false);
    let url = list[1]["connect_url"].as_str().unwrap();
    assert!(url.starts_with(&format!("{GRANT_CONNECT}?")), "{url}");
    assert!(url.contains("integration=zen"));
    assert!(url.contains(&format!("grant_id={}", d["id"].as_str().unwrap())));
    // The link holds no token and no end user data.
    assert!(!url.contains("smg_") && !url.contains("user-1"));

    // A revoked grant shows no connect link.
    let id = d["id"].as_str().unwrap().parse().unwrap();
    h.san.revoke_grant("dev", id).await.unwrap();
    let (_, body) = send(&h, "GET", "/grant", &token, None).await;
    assert!(body["data"]["revoked_at"].is_string());
    assert!(body["data"]["integrations"][1]["connect_url"].is_null());

    // Only a grant token opens the view.
    let (status, body) = send(&h, "GET", "/grant", SECRET, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    let (status, _) = send(&h, "GET", "/grant", "smg_wrong", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// Each integration looks only at the connections of its own key, of the
/// end user of the grant, that still work.
#[tokio::test]
async fn the_grant_view_takes_each_integration_on_its_own() {
    let h = ready().await;
    let connect = async |key: &str, user: Option<&str>, works: bool| {
        let conn = h
            .san
            .import_connection(
                "dev",
                ImportConnection {
                    connection_id: None,
                    provider_config_key: key.to_owned(),
                    credentials: if matches!(key, "crm" | "zen") {
                        Credentials::OAuth2(OAuth2Credentials {
                            access_token: Secret::new(random_secret()),
                            refresh_token: None,
                            expires_at: None,
                            raw: json!({}),
                        })
                    } else {
                        Credentials::ApiKey {
                            api_key: Secret::new(random_secret()),
                        }
                    },
                    connection_config: serde_json::Map::new(),
                    metadata: serde_json::Map::new(),
                    tags: std::collections::BTreeMap::new(),
                    end_user: user.map(|id| EndUser {
                        id: id.to_owned(),
                        ..EndUser::default()
                    }),
                    webhook_url_override: None,
                },
            )
            .await
            .unwrap();
        if !works {
            let mut row = h
                .store
                .get_connections("dev", &[conn.id])
                .await
                .unwrap()
                .remove(0);
            row.refresh_exhausted = true;
            h.store.update_connection(&row).await.unwrap().unwrap();
        }
    };
    let me = Some("user-1");
    // `crm`: one connection is exhausted, one works.
    connect("crm", me, false).await;
    connect("crm", me, true).await;
    // `zen`: the only one is exhausted.
    connect("zen", me, false).await;
    // `keyed`: of another end user, and of no end user.
    connect("keyed", Some("user-2"), true).await;
    connect("keyed", None, true).await;

    let view = async |keys: &[&str]| -> Vec<(String, bool, bool)> {
        let list: Vec<(&str, bool)> = keys.iter().map(|k| (*k, false)).collect();
        let token = grant_in(&h, "dev", &list).await;
        let (_, body) = send(&h, "GET", "/grant", &token, None).await;
        body["data"]["integrations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| {
                (
                    i["key"].as_str().unwrap().to_owned(),
                    i["connected"].as_bool().unwrap(),
                    i["connect_url"].is_string(),
                )
            })
            .collect()
    };
    let row = |key: &str, connected: bool| (key.to_owned(), connected, !connected);
    let mut got = view(&["zen", "crm", "keyed", "basic"]).await;
    got.sort();
    let want = [
        row("basic", false),
        row("crm", true),
        row("keyed", false),
        row("zen", false),
    ];
    assert_eq!(got, want);
    // The connection of `crm` is not in this grant.
    assert_eq!(
        view(&["keyed", "zen"]).await,
        [row("keyed", false), row("zen", false)]
    );
    // A grant with one integration.
    assert_eq!(view(&["crm"]).await, [row("crm", true)]);
    assert_eq!(view(&["zen"]).await, [row("zen", false)]);
    assert_eq!(view(&["keyed"]).await, [row("keyed", false)]);
}

/// A message checks the token before its method, and a grant that ended
/// still answers the messages that call no provider.
#[tokio::test]
async fn each_grant_mcp_message_checks_the_token() {
    let h = ready().await;
    let token = grant_in(&h, "dev", &[("crm", false), ("zen", false)]).await;
    let message = |method: &str| Some(json!({"jsonrpc": "2.0", "id": 1, "method": method}));
    for method in ["initialize", "ping", "tools/list", "no/such"] {
        for wrong in ["smg_wrong", SECRET] {
            let (status, body) = send(&h, "POST", "/grant/mcp", wrong, message(method)).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{method}: {body}");
        }
    }
    let (_, body) = send(&h, "GET", "/grant", &token, None).await;
    let id = body["data"]["id"].as_str().unwrap().parse().unwrap();
    h.san.revoke_grant("dev", id).await.unwrap();
    for method in ["ping", "tools/list"] {
        let r = rpc(&h, &token, method, json!({})).await;
        assert!(r["result"].is_object(), "{method}: {r}");
    }
    let call = json!({"name": "proxy", "arguments": proxy_args()});
    let r = rpc(&h, &token, "tools/call", call).await;
    assert_eq!(r["result"]["isError"], true, "{r}");
    assert!(h.http.requests_to(NOTES).is_empty());
}

#[tokio::test]
async fn an_environment_with_no_connect_page_gives_no_link() {
    let h = ready().await;
    h.san
        .create_integration(
            "prod",
            NewIntegration {
                unique_key: "crm".into(),
                provider: "crm".into(),
                ..NewIntegration::default()
            },
        )
        .await
        .unwrap();
    let token = grant_in(&h, "prod", &[("crm", false)]).await;
    let (_, body) = send(&h, "GET", "/grant", &token, None).await;
    assert_eq!(body["data"]["integrations"][0]["connected"], false);
    assert!(body["data"]["integrations"][0]["connect_url"].is_null());

    let r = rpc(
        &h,
        &token,
        "tools/call",
        json!({"name": "proxy", "arguments": proxy_args(), "_meta": modern_meta(true)}),
    )
    .await;
    assert_eq!(r["result"]["isError"], true, "{r}");
    assert_eq!(r["result"]["resultType"], "complete");
}

#[tokio::test]
async fn the_grant_mcp_server_lists_its_tools_and_needs_a_grant_token() {
    let h = ready().await;
    let token = grant_in(&h, "dev", &[("crm", false)]).await;
    let r = rpc(
        &h,
        &token,
        "initialize",
        json!({"protocolVersion": "2025-06-18"}),
    )
    .await;
    assert_eq!(r["result"]["protocolVersion"], "2025-06-18");
    let r = rpc(
        &h,
        &token,
        "server/discover",
        json!({"_meta": modern_meta(false)}),
    )
    .await;
    assert!(
        r["result"]["supportedVersions"]
            .as_array()
            .unwrap()
            .contains(&json!(MODERN)),
        "{r}"
    );
    let r = rpc(&h, &token, "tools/list", json!({})).await;
    let names: Vec<&str> = r["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "grant_get",
            "proxy",
            "tool_call",
            "grant_check",
            "grant_narrow",
            "grant_release",
            "grant_tree",
            "grant_runway",
            "grant_approval"
        ]
    );

    let (status, _) = send(
        &h,
        "POST",
        "/grant/mcp",
        SECRET,
        Some(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_proxy_tool_calls_through_the_grant_and_keeps_its_limits() {
    let h = ready().await;
    let token = grant_in(&h, "dev", &[("crm", false)]).await;
    connect_crm(&h, "at-1", None, None).await;
    h.http.reply(
        "GET",
        &format!("{NOTES}?limit=5"),
        HttpResponse::json(200, &json!([{"id": 1}])),
    );
    let r = rpc(
        &h,
        &token,
        "tools/call",
        json!({"name": "proxy", "arguments": proxy_args()}),
    )
    .await;
    let res = &r["result"];
    assert_eq!(res["isError"], false, "{r}");
    assert_eq!(res["structuredContent"]["status"], 200);
    assert_eq!(res["structuredContent"]["body"], json!([{"id": 1}]));

    // A read grant does not write.
    let r = rpc(
        &h,
        &token,
        "tools/call",
        json!({"name": "proxy", "arguments": {"integration": "crm", "method": "POST", "endpoint": "/v3/notes", "body": {"text": "x"}}}),
    )
    .await;
    assert_eq!(r["result"]["isError"], true);
    assert!(
        r["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("grant_read_only")
    );
    assert!(h.http.requests_to(NOTES).iter().all(|q| q.method == "GET"));

    // The tool cannot pick the host.
    let r = rpc(
        &h,
        &token,
        "tools/call",
        json!({"name": "proxy", "arguments": {"integration": "crm", "method": "GET", "endpoint": "//evil.example.com/x"}}),
    )
    .await;
    assert!(
        r.get("error").is_some() || r["result"]["isError"] == true,
        "{r}"
    );

    // The narrow tool gives a child token.
    let r = rpc(
        &h,
        &token,
        "tools/call",
        json!({"name": "grant_narrow", "arguments": {"max_uses": 1}}),
    )
    .await;
    assert_eq!(r["result"]["isError"], false, "{r}");
    assert!(
        r["result"]["structuredContent"]["data"]["token"]
            .as_str()
            .unwrap()
            .starts_with("smg_")
    );
}

#[tokio::test]
async fn a_missing_connection_asks_the_user_to_connect_by_url() {
    let h = ready().await;
    let token = grant_in(&h, "dev", &[("crm", false)]).await;

    // A client that declares URL elicitation gets an input request.
    let r = rpc(
        &h,
        &token,
        "tools/call",
        json!({"name": "proxy", "arguments": proxy_args(), "_meta": modern_meta(true)}),
    )
    .await;
    let res = &r["result"];
    assert_eq!(res["resultType"], "input_required", "{r}");
    let ask = &res["inputRequests"]["connect_crm"];
    assert_eq!(ask["method"], "elicitation/create");
    assert_eq!(ask["params"]["mode"], "url");
    assert!(
        ask["params"]["url"]
            .as_str()
            .unwrap()
            .starts_with(GRANT_CONNECT)
    );
    // MCP 2026-07-28 has no elicitationId.
    assert!(ask["params"].get("elicitationId").is_none());
    assert!(res.get("requestState").is_none());

    // A client with no URL elicitation gets a tool error with the link.
    for meta in [Some(modern_meta(false)), None] {
        let mut params = json!({"name": "proxy", "arguments": proxy_args()});
        if let Some(m) = meta {
            params["_meta"] = m;
        }
        let r = rpc(&h, &token, "tools/call", params).await;
        assert_eq!(r["result"]["isError"], true, "{r}");
        assert!(
            r["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains(GRANT_CONNECT)
        );
    }

    // The user connects. The retry with the answer calls the provider.
    connect_crm(&h, "at-1", None, None).await;
    h.http.reply(
        "GET",
        &format!("{NOTES}?limit=5"),
        HttpResponse::json(200, &json!([])),
    );
    let r = rpc(
        &h,
        &token,
        "tools/call",
        json!({
            "name": "proxy",
            "arguments": proxy_args(),
            "inputResponses": {"connect_crm": {"action": "accept"}},
            "_meta": modern_meta(true),
        }),
    )
    .await;
    assert_eq!(r["result"]["isError"], false, "{r}");
    assert_eq!(r["result"]["structuredContent"]["status"], 200);
}

#[tokio::test]
async fn an_integration_outside_the_grant_never_asks_to_connect() {
    let h = ready().await;
    let token = grant_in(&h, "dev", &[("crm", false)]).await;
    let r = rpc(
        &h,
        &token,
        "tools/call",
        json!({"name": "proxy", "arguments": {"integration": "zen", "method": "GET", "endpoint": "/x"}, "_meta": modern_meta(true)}),
    )
    .await;
    assert_eq!(r["result"]["isError"], true, "{r}");
    assert_eq!(r["result"]["resultType"], "complete");
    assert!(!r.to_string().contains(GRANT_CONNECT));
}

#[tokio::test]
async fn the_check_tool_asks_before_the_agent_acts() {
    let h = ready().await;
    let token = grant_in(&h, "dev", &[("crm", false)]).await;
    connect_crm(&h, "at-1", None, None).await;
    let sent_before = h.http.requests().len();
    let r = rpc(
        &h,
        &token,
        "tools/call",
        json!({"name": "grant_check", "arguments": {"integration": "crm", "method": "POST"}}),
    )
    .await;
    assert_eq!(r["result"]["isError"], false, "{r}");
    let text = r["result"]["content"][0]["text"].as_str().unwrap();
    let reply: Value = serde_json::from_str(text).unwrap();
    assert_eq!(reply["data"]["allowed"], false);
    assert_eq!(reply["data"]["refusal"], "grant_read_only");
    assert_eq!(reply["data"]["connected"], true);

    let r = rpc(
        &h,
        &token,
        "tools/call",
        json!({"name": "grant_check", "arguments": {"integration": "crm", "endpoint": "/x"}}),
    )
    .await;
    assert_eq!(r["result"]["isError"], true, "an unknown argument: {r}");
    assert_eq!(h.http.requests().len(), sent_before, "nothing went out");
}

#[tokio::test]
async fn the_release_tool_ends_a_sub_agent_grant_and_then_its_own() {
    let h = ready().await;
    let token = grant_in(&h, "dev", &[("crm", false)]).await;
    let r = rpc(
        &h,
        &token,
        "tools/call",
        json!({"name": "grant_narrow", "arguments": {"display_name": "sub"}}),
    )
    .await;
    let child: Value =
        serde_json::from_str(r["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let child_id = child["data"]["id"].as_str().unwrap().to_owned();
    let child_token = child["data"]["token"].as_str().unwrap().to_owned();

    let r = rpc(
        &h,
        &token,
        "tools/call",
        json!({"name": "grant_release", "arguments": {"grant_id": child_id}}),
    )
    .await;
    assert_eq!(r["result"]["isError"], false, "{r}");
    let reply: Value =
        serde_json::from_str(r["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(reply["data"]["id"], child_id.as_str());
    assert_eq!(reply["data"]["ended"], 1);

    // The sub-agent cannot end the grant above it.
    let parent_id = child["data"]["parent_id"].as_str().unwrap().to_owned();
    let r = rpc(
        &h,
        &child_token,
        "tools/call",
        json!({"name": "grant_release", "arguments": {"grant_id": parent_id}}),
    )
    .await;
    assert_eq!(r["result"]["isError"], true, "{r}");

    // A model can fill an id that is not set with `null`. That is not a
    // release of the caller (issue #118).
    let r = rpc(
        &h,
        &token,
        "tools/call",
        json!({"name": "grant_release", "arguments": {"grant_id": null}}),
    )
    .await;
    assert_eq!(r["result"]["isError"], true, "{r}");

    // With no arguments, the tool ends the grant of the caller. `ended` is
    // 1, so the `null` above ended nothing.
    let r = rpc(&h, &token, "tools/call", json!({"name": "grant_release"})).await;
    assert_eq!(r["result"]["isError"], false, "{r}");
    let reply: Value =
        serde_json::from_str(r["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(reply["data"]["ended"], 1);
    assert!(reply["data"]["revoked_at"].is_string());
}

#[tokio::test]
async fn the_tree_tool_shows_the_sub_agents_of_the_caller_only() {
    let h = ready().await;
    let token = grant_in(&h, "dev", &[("crm", false)]).await;
    let r = rpc(
        &h,
        &token,
        "tools/call",
        json!({"name": "grant_narrow", "arguments": {"display_name": "sub", "max_uses": 3}}),
    )
    .await;
    let child: Value =
        serde_json::from_str(r["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let child_id = child["data"]["id"].as_str().unwrap().to_owned();
    let parent_id = child["data"]["parent_id"].as_str().unwrap().to_owned();
    let child_token = child["data"]["token"].as_str().unwrap().to_owned();

    let r = rpc(&h, &token, "tools/call", json!({"name": "grant_tree"})).await;
    assert_eq!(r["result"]["isError"], false, "{r}");
    let reply: Value =
        serde_json::from_str(r["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(reply["data"]["root_id"], parent_id.as_str());
    assert_eq!(reply["data"]["grants"], 2);
    assert_eq!(reply["data"]["nodes"][1]["id"], child_id.as_str());
    assert_eq!(reply["data"]["nodes"][1]["calls_left"], 3);

    let r = rpc(
        &h,
        &token,
        "tools/call",
        json!({"name": "grant_tree", "arguments": {"grant_id": child_id}}),
    )
    .await;
    assert_eq!(r["result"]["isError"], false, "{r}");
    let reply: Value =
        serde_json::from_str(r["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(reply["data"]["grants"], 1);

    // The sub-agent cannot read the grant above it.
    let r = rpc(
        &h,
        &child_token,
        "tools/call",
        json!({"name": "grant_tree", "arguments": {"grant_id": parent_id}}),
    )
    .await;
    assert_eq!(r["result"]["isError"], true, "{r}");

    // A grant_id that is not an id does not go into the query.
    let r = rpc(
        &h,
        &token,
        "tools/call",
        json!({"name": "grant_tree", "arguments": {"grant_id": "x&y=1"}}),
    )
    .await;
    assert!(
        r.get("error").is_some() || r["result"]["isError"] == true,
        "{r}"
    );
}

#[tokio::test]
async fn the_runway_tool_tells_a_sub_agent_when_its_grant_stops() {
    let h = ready().await;
    let token = grant_in(&h, "dev", &[("crm", false)]).await;
    let r = rpc(
        &h,
        &token,
        "tools/call",
        json!({"name": "grant_narrow", "arguments": {"display_name": "sub", "max_uses": 3}}),
    )
    .await;
    let child: Value =
        serde_json::from_str(r["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let child_id = child["data"]["id"].as_str().unwrap().to_owned();
    let parent_id = child["data"]["parent_id"].as_str().unwrap().to_owned();
    let child_token = child["data"]["token"].as_str().unwrap().to_owned();

    let r = rpc(
        &h,
        &child_token,
        "tools/call",
        json!({"name": "grant_runway", "arguments": {"window_ms": 600_000}}),
    )
    .await;
    assert_eq!(r["result"]["isError"], false, "{r}");
    let reply: Value =
        serde_json::from_str(r["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(reply["data"]["grant_id"], child_id.as_str());
    assert_eq!(reply["data"]["window_ms"], 600_000);
    assert_eq!(reply["data"]["ends_by"], "expiry");
    assert_eq!(reply["data"]["chain"][1]["calls_left"], 3);
    assert!(!reply.to_string().contains(&parent_id), "no id above");

    // The caller reaches the grant below it, not the grant above it.
    let r = rpc(
        &h,
        &token,
        "tools/call",
        json!({"name": "grant_runway", "arguments": {"grant_id": child_id}}),
    )
    .await;
    assert_eq!(r["result"]["isError"], false, "{r}");
    let r = rpc(
        &h,
        &child_token,
        "tools/call",
        json!({"name": "grant_runway", "arguments": {"grant_id": parent_id}}),
    )
    .await;
    assert_eq!(r["result"]["isError"], true, "{r}");

    for bad in [
        json!({"grant_id": "x&y=1"}),
        json!({"window_ms": "1&grant_id=2"}),
        json!({"window_ms": -1}),
        json!({"depth": 1}),
    ] {
        let r = rpc(
            &h,
            &token,
            "tools/call",
            json!({"name": "grant_runway", "arguments": bad}),
        )
        .await;
        assert!(
            r.get("error").is_some() || r["result"]["isError"] == true,
            "{r}"
        );
    }
}
