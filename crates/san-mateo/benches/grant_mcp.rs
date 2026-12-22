//! The grant MCP workload, for a profiler.
//!
//! An agent calls the provider API with the `proxy` tool of the grant MCP
//! server (`POST /grant/mcp`, ADR 0016), as an MCP client does on each step
//! of its work. The grant is a child of a root grant, so the chain has two
//! grants. The environment has 50 end users, each with one connection.
//! Each call goes through the outer REST router, the grant token check, the
//! JSON-RPC parse, the inner REST request of the tool to
//! `/grant/proxy/...`, and the JSON-RPC reply. The transport is a fake that
//! gives a 4 KiB JSON reply with no I/O.
//!
//! The binary runs `SAN_MATEO_BENCH_CALLS` calls (default 200). Run it under
//! a profiler that counts instructions, not under a clock:
//!
//! ```sh
//! cargo xtask bench grant_mcp
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::sync::Arc;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::Request;
use san_mateo::credentials::OAuth2Credentials;
use san_mateo::service::NarrowSpec;
use san_mateo::store::{ApprovalMode, GrantIntegration};
use san_mateo::transport::{HttpRequest, HttpResponse, TransportError};
use san_mateo::{
    Catalog, Credentials, EndUser, EnvironmentConfig, GrantSpec, HttpTransport, ImportConnection,
    KeyRing, MemoryStore, NewIntegration, SanMateo, Secret,
};
use serde_json::{Map, Value, json};
use tower::ServiceExt;

const SECRET: &str = "sk_bench_dev_0123456789";
const CATALOG: &str = r"
crm:
    display_name: Bench CRM
    auth_mode: OAUTH2
    authorization_url: https://auth.crm.example.com/authorize
    token_url: https://auth.crm.example.com/token
    proxy:
        base_url: https://api.crm.example.com
        headers:
            x-crm-version: '2024-01'
    docs: https://crm.example.com/docs
";

/// The fake provider. It gives the same reply to each call, with no record.
struct Upstream(HttpResponse);

#[async_trait]
impl HttpTransport for Upstream {
    async fn send(&self, _request: HttpRequest) -> Result<HttpResponse, TransportError> {
        Ok(self.0.clone())
    }
}

/// A page of 20 contacts, about 4 KiB of JSON.
fn contacts_page() -> HttpResponse {
    let results: Vec<Value> = (0..20)
        .map(|i| {
            json!({
                "id": format!("contact-{i:04}"),
                "email": format!("person{i}@example.com"),
                "first_name": "Ada",
                "last_name": "Lovelace",
                "company": "Analytical Engines Ltd",
                "updated_at": "2026-12-01T10:00:00Z",
            })
        })
        .collect();
    HttpResponse::json(200, &json!({"results": results, "next": "cursor-2"}))
        .header("x-request-id", "req-1")
        .header("cache-control", "no-store")
}

/// The end users of the environment. Each has one connection.
const END_USERS: usize = 50;

/// The most calls of each grant: more than any run makes.
const MAX_USES: u64 = 1_000_000;

/// Makes the service and the grant of the agent. Gives the grant token.
async fn service() -> (SanMateo, String) {
    let san = SanMateo::builder()
        .server_url("https://sm.example.com")
        .environment(EnvironmentConfig::new("dev", SECRET))
        .catalog(Catalog::from_yaml_str(CATALOG).unwrap())
        .store(Arc::new(MemoryStore::new()))
        .key_ring(KeyRing::new("k1", [42; 32]).unwrap())
        .transport(Arc::new(Upstream(contacts_page())))
        .build()
        .unwrap();
    san.create_integration(
        "dev",
        NewIntegration {
            unique_key: "crm".to_owned(),
            provider: "crm".to_owned(),
            client_id: Some("crm-client".to_owned()),
            client_secret: Some(Secret::new("crm-secret")),
            scopes: vec!["contacts.read".to_owned()],
            ..NewIntegration::default()
        },
    )
    .await
    .unwrap();
    let far = chrono::Utc::now() + chrono::Duration::days(3_650);
    for u in 0..END_USERS {
        san.import_connection(
            "dev",
            ImportConnection {
                connection_id: Some(format!("conn-{u:03}")),
                provider_config_key: "crm".to_owned(),
                credentials: Credentials::OAuth2(OAuth2Credentials {
                    access_token: Secret::new(format!("at-bench-{u}")),
                    refresh_token: Some(Secret::new(format!("rt-bench-{u}"))),
                    expires_at: Some(far),
                    raw: json!({"token_type": "bearer"}),
                }),
                connection_config: Map::new(),
                metadata: Map::new(),
                tags: std::collections::BTreeMap::new(),
                end_user: Some(EndUser {
                    id: format!("user-{u:03}"),
                    ..EndUser::default()
                }),
                webhook_url_override: None,
            },
        )
        .await
        .unwrap();
    }
    let root = san
        .create_grant(
            "dev",
            GrantSpec {
                display_name: "Support agent".to_owned(),
                end_user_id: "user-007".to_owned(),
                integrations: vec![GrantIntegration {
                    key: "crm".to_owned(),
                    write: true,
                }],
                expires_in_ms: 3_600_000,
                max_uses: Some(MAX_USES),
                require_purpose: true,
                approval: ApprovalMode::None,
                require_dpop: false,
                dpop_jkt: None,
            },
        )
        .await
        .unwrap();
    let child = san
        .narrow_grant(
            root.token.expose(),
            NarrowSpec {
                display_name: "Contact lookup".to_owned(),
                integrations: Some(vec![GrantIntegration {
                    key: "crm".to_owned(),
                    write: false,
                }]),
                max_uses: Some(MAX_USES),
                require_purpose: true,
                ..NarrowSpec::default()
            },
        )
        .await
        .unwrap();
    (san, child.token.expose().to_owned())
}

/// The JSON-RPC message of one step: find the contact of a customer.
fn message(id: usize) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {
            "name": "proxy",
            "arguments": {
                "integration": "crm",
                "endpoint": "/v3/contacts",
                "query": {"limit": "20", "archived": "false"},
                "goal": "Answer the ticket of the customer",
                "intent": "Find the contact of the customer",
            },
        },
    })
    .to_string()
}

async fn call(app: axum::Router, token: &str, id: usize) -> usize {
    let req = Request::builder()
        .method("POST")
        .uri("/grant/mcp")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2025-06-18")
        .body(Body::from(message(id)))
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), 200, "the MCP call must succeed");
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    // A tool error is a 200 reply too. The email shows that the reply of
    // the provider came back.
    assert!(
        body.windows(19).any(|w| w == b"person0@example.com"),
        "the tool must give the provider reply"
    );
    body.len()
}

fn main() {
    let calls: usize = std::env::var("SAN_MATEO_BENCH_CALLS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (san, token) = service().await;
        let app = san_mateo::api::router(san);
        let mut bytes = 0;
        for id in 0..calls {
            bytes += call(app.clone(), &token, id).await;
        }
        println!("grant_mcp: {calls} calls, {bytes} body bytes");
    });
}
