//! The MCP session start workload, for a profiler.
//!
//! An MCP client starts each session with the same three messages:
//! `initialize`, `notifications/initialized` and `tools/list`. It sends them
//! before the first tool call, and an app often makes a new client for each
//! conversation or task. Each call of the workload is one session start on
//! each of the two MCP servers: the agent on `POST /grant/mcp` with a grant
//! token, and the operator on `POST /mcp` with a secret key that has each
//! scope. The messages go through the REST router. The store is a
//! `MemoryStore`. No message calls a provider.
//!
//! The binary runs `SAN_MATEO_BENCH_CALLS` calls (default 200). Run it under
//! a profiler that counts instructions, not under a clock:
//!
//! ```sh
//! cargo xtask bench mcp_session
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::sync::Arc;

use async_trait::async_trait;
use axum::body::{Body, Bytes};
use axum::http::Request;
use san_mateo::store::{ApprovalMode, GrantIntegration};
use san_mateo::transport::{HttpRequest, HttpResponse, TransportError};
use san_mateo::{
    Catalog, EnvironmentConfig, GrantSpec, HttpTransport, KeyRing, MemoryStore, NewIntegration,
    SanMateo, Secret,
};
use serde_json::{Value, json};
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
    docs: https://crm.example.com/docs
";

/// A session start sends nothing to a provider.
struct NoUpstream;

#[async_trait]
impl HttpTransport for NoUpstream {
    async fn send(&self, _request: HttpRequest) -> Result<HttpResponse, TransportError> {
        panic!("a session start must not call a provider")
    }
}

/// Makes the service and the grant of the agent. Gives the grant token.
async fn service() -> (SanMateo, String) {
    let san = SanMateo::builder()
        .server_url("https://sm.example.com")
        .environment(EnvironmentConfig::new("dev", SECRET))
        .catalog(Catalog::from_yaml_str(CATALOG).unwrap())
        .store(Arc::new(MemoryStore::new()))
        .key_ring(KeyRing::new("k1", rand::random()).unwrap())
        .transport(Arc::new(NoUpstream))
        .build()
        .unwrap();
    san.create_integration(
        "dev",
        NewIntegration {
            unique_key: "crm".to_owned(),
            provider: "crm".to_owned(),
            client_id: Some("crm-client".to_owned()),
            client_secret: Some(Secret::new("crm-secret")),
            ..NewIntegration::default()
        },
    )
    .await
    .unwrap();
    let grant = san
        .create_grant(
            "dev",
            GrantSpec {
                display_name: "Support agent".to_owned(),
                end_user_id: "user-007".to_owned(),
                integrations: vec![GrantIntegration::new("crm".to_owned(), true)],
                expires_in_ms: 3_600_000,
                max_uses: None,
                require_purpose: true,
                approval: ApprovalMode::None,
                require_dpop: false,
                dpop_jkt: None,
            },
        )
        .await
        .unwrap();
    (san, grant.token.expose().to_owned())
}

async fn send(app: axum::Router, path: &str, token: &str, message: &Value, status: u16) -> Bytes {
    let req = Request::builder()
        .method("POST")
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2025-06-18")
        .body(Body::from(message.to_string()))
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), status, "{path} must accept the message");
    axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap()
}

/// One session start. Gives the bytes of the tool list.
async fn start(app: &axum::Router, path: &str, token: &str, last_tool: &[u8]) -> usize {
    let hello = json!({
        "jsonrpc": "2.0",
        "id": 0,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "bench-client", "version": "1.0.0"},
        },
    });
    let ready = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
    let list = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}});
    send(app.clone(), path, token, &hello, 200).await;
    send(app.clone(), path, token, &ready, 202).await;
    let tools = send(app.clone(), path, token, &list, 200).await;
    assert!(
        tools.windows(last_tool.len()).any(|w| w == last_tool),
        "the list must have each tool"
    );
    tools.len()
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
        for _ in 0..calls {
            bytes += start(&app, "/grant/mcp", &token, b"\"grant_approval\"").await;
            bytes += start(&app, "/mcp", SECRET, b"\"webhook_explain\"").await;
        }
        println!("mcp_session: {calls} calls, {bytes} bytes of tool lists");
    });
}
