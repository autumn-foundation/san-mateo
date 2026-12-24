//! The inbound webhook workload, for a profiler.
//!
//! A provider sends `POST /webhook/{env}/{key}` calls to the REST router, as
//! GitHub does for a `push` event. Each call goes through the integration
//! read, the HMAC check with the webhook secret of the integration, the
//! routing rule (`/installation/id` to the `installation_id` of a
//! connection), the event type and one signed `forward` event to the product
//! backend. The body is a `push` event of about 5 KiB with 3 commits. The
//! transport is a fake that answers 200 with no I/O.
//!
//! The binary runs `SAN_MATEO_BENCH_CALLS` calls (default 200). Each call
//! waits for its forward event. Run it under a profiler that counts
//! instructions, not under a clock:
//!
//! ```sh
//! cargo xtask bench webhook_receive
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::sync::LazyLock;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use axum::body::Body;
use axum::http::Request;
use san_mateo::credentials::OAuth2Credentials;
use san_mateo::transport::{HttpRequest, HttpResponse, TransportError};
use san_mateo::{
    Catalog, Credentials, EnvironmentConfig, HttpTransport, ImportConnection, KeyRing, MemoryStore,
    NewIntegration, SanMateo, Secret, WebhookSettings,
};
use serde_json::{Map, Value, json};
use tower::ServiceExt;

const SECRET: &str = "sk_bench_dev_0123456789";
static HUB_SECRET: LazyLock<String> = LazyLock::new(random_secret);
const BACKEND: &str = "https://backend.example.com/hooks/san-mateo";
const INSTALLATION: u64 = 4_242_001;

/// The fake product backend. It takes each forward event and counts its
/// bytes.
struct Backend(AtomicUsize);

#[async_trait]
impl HttpTransport for Backend {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        self.0.fetch_add(request.body.len(), Ordering::Relaxed);
        Ok(HttpResponse::json(200, &json!({"ok": true})))
    }
}

fn user(login: &str, id: u64) -> Value {
    json!({
        "login": login,
        "id": id,
        "node_id": format!("MDQ6VXNlcj{id}"),
        "avatar_url": format!("https://avatars.githubusercontent.com/u/{id}?v=4"),
        "gravatar_id": "",
        "url": format!("https://api.github.com/users/{login}"),
        "html_url": format!("https://github.com/{login}"),
        "followers_url": format!("https://api.github.com/users/{login}/followers"),
        "repos_url": format!("https://api.github.com/users/{login}/repos"),
        "events_url": format!("https://api.github.com/users/{login}/events{{/privacy}}"),
        "type": "User",
        "site_admin": false,
    })
}

fn commit(n: u32) -> Value {
    let id = format!("{n:x}e1f0c3b5a7d9e2f4a6c8b0d1e3f5a7c9b2d4e6f8");
    json!({
        "id": id,
        "tree_id": format!("{n:x}0a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d3"),
        "distinct": true,
        "message": format!("Fix the token refresh window (#{n})\n\nThe refresh gate now reads the lease \"until\" time.\nSee the ADR for the reason."),
        "timestamp": "2026-12-19T14:03:21+01:00",
        "url": format!("https://github.com/acme/billing-service/commit/{id}"),
        "author": {"name": "Ada Lovelace", "email": "ada@acme.example.com", "username": "ada"},
        "committer": {"name": "GitHub", "email": "noreply@github.com", "username": "web-flow"},
        "added": [format!("docs/adr/00{n}-refresh.md")],
        "removed": [],
        "modified": ["src/refresh.rs", "src/lease.rs", "tests/refresh.rs", "CHANGELOG.md"],
    })
}

/// A GitHub `push` event with 3 commits, about 5 KiB of compact JSON.
fn push_event() -> Vec<u8> {
    let commits: Vec<Value> = (1..=3).map(commit).collect();
    let body = json!({
        "ref": "refs/heads/main",
        "before": "9c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d",
        "after": commits[2]["id"],
        "repository": {
            "id": 712_345_678,
            "node_id": "R_kgDOKnE2Tg",
            "name": "billing-service",
            "full_name": "acme/billing-service",
            "private": true,
            "owner": user("acme", 9_001),
            "html_url": "https://github.com/acme/billing-service",
            "description": "Invoices, payments and the refresh of partner tokens",
            "fork": false,
            "url": "https://api.github.com/repos/acme/billing-service",
            "created_at": 1_698_000_000,
            "updated_at": "2026-12-19T13:00:00Z",
            "pushed_at": 1_766_149_401,
            "git_url": "git://github.com/acme/billing-service.git",
            "ssh_url": "git@github.com:acme/billing-service.git",
            "clone_url": "https://github.com/acme/billing-service.git",
            "homepage": null,
            "size": 18_204,
            "stargazers_count": 12,
            "watchers_count": 12,
            "language": "Rust",
            "has_issues": true,
            "has_projects": false,
            "has_wiki": false,
            "forks_count": 0,
            "archived": false,
            "disabled": false,
            "open_issues_count": 7,
            "license": null,
            "topics": ["billing", "payments", "rust"],
            "visibility": "private",
            "default_branch": "main",
            "master_branch": "main",
            "organization": "acme",
        },
        "pusher": {"name": "ada", "email": "ada@acme.example.com"},
        "organization": {
            "login": "acme",
            "id": 9_001,
            "node_id": "O_kgDOAAAjKQ",
            "url": "https://api.github.com/orgs/acme",
            "repos_url": "https://api.github.com/orgs/acme/repos",
            "description": "Acme Corporation",
        },
        "sender": user("ada", 1_234_567),
        "installation": {"id": INSTALLATION, "node_id": "MDIzOkludGVncmF0aW9uSW5zdGFsbGF0aW9uNDI0MjAwMQ=="},
        "created": false,
        "deleted": false,
        "forced": false,
        "base_ref": null,
        "compare": "https://github.com/acme/billing-service/compare/9c1d2e3f4a5b...3e1f0c3b5a7d",
        "head_commit": commits[2],
        "commits": commits,
    });
    serde_json::to_vec(&body).unwrap()
}

async fn service(backend: Arc<Backend>) -> SanMateo {
    let mut dev = EnvironmentConfig::new("dev", SECRET);
    dev.webhooks = WebhookSettings {
        primary_url: Some(BACKEND.to_owned()),
        signing_secret: Some(Secret::new("whsec_bench_0123456789")),
        retries: 0,
        ..WebhookSettings::default()
    };
    let san = SanMateo::builder()
        .server_url("https://sm.example.com")
        .environment(dev)
        .catalog(Catalog::builtin().unwrap())
        .store(Arc::new(MemoryStore::new()))
        .key_ring(KeyRing::new("k1", *TEST_KEY).unwrap())
        .transport(backend)
        .build()
        .unwrap();
    san.create_integration(
        "dev",
        NewIntegration {
            unique_key: "github".to_owned(),
            provider: "github".to_owned(),
            client_id: Some("gh-client".to_owned()),
            client_secret: Some(Secret::new("gh-secret")),
            webhook_secret: Some(Secret::new(HUB_SECRET.as_str())),
            ..NewIntegration::default()
        },
    )
    .await
    .unwrap();
    let far = chrono::Utc::now() + chrono::Duration::days(3_650);
    // Other installations, so the routing rule has rows to pass over.
    for i in 0..20_u64 {
        let mut config = Map::new();
        config.insert("installation_id".to_owned(), json!(INSTALLATION - 10 + i));
        san.import_connection(
            "dev",
            ImportConnection {
                connection_id: Some(format!("conn-{i}")),
                provider_config_key: "github".to_owned(),
                credentials: Credentials::OAuth2(OAuth2Credentials {
                    access_token: Secret::new("at-bench"),
                    refresh_token: Some(Secret::new("rt-bench")),
                    expires_at: Some(far),
                    raw: json!({"token_type": "bearer"}),
                }),
                connection_config: config,
                metadata: Map::new(),
                tags: std::collections::BTreeMap::new(),
                end_user: None,
                webhook_url_override: None,
            },
        )
        .await
        .unwrap();
    }
    san
}

async fn call(app: axum::Router, body: &[u8], signature: &str) {
    let req = Request::builder()
        .method("POST")
        .uri("/webhook/dev/github")
        .header("content-type", "application/json")
        .header("user-agent", "GitHub-Hookshot/a1b2c3d")
        .header("x-github-event", "push")
        .header("x-github-delivery", "72d3162e-cc78-11e3-81ab-4c9367dc0958")
        .header("x-github-hook-id", "292430182")
        .header("x-hub-signature-256", signature)
        .body(Body::from(body.to_vec()))
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), 200, "the webhook must be accepted");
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
        let backend = Arc::new(Backend(AtomicUsize::new(0)));
        let san = service(backend.clone()).await;
        // The setup sends one auth event for each connection. Send them
        // before the measured calls.
        san.flush().await;
        backend.0.store(0, Ordering::Relaxed);
        let app = san_mateo::api::router(san.clone());
        let body = push_event();
        let signature = format!(
            "sha256={}",
            san_mateo::webhook::sign(HUB_SECRET.as_str(), &body)
        );
        for _ in 0..calls {
            call(app.clone(), &body, &signature).await;
            san.flush().await;
        }
        let sent = backend.0.load(Ordering::Relaxed);
        assert!(
            calls == 0 || sent > body.len() * calls,
            "each call forwards the body"
        );
        println!(
            "webhook_receive: {calls} calls, {} body bytes in, {sent} bytes forwarded",
            body.len()
        );
    });
}

/// Returns a new random secret text. `CodeQL`
/// (`rust/hard-coded-cryptographic-value`) reports a secret in the source.
fn random_secret() -> String {
    rand::random::<u128>().to_string()
}

/// The key ring key of the tests in this file, random for each process.
/// `CodeQL` (`rust/hard-coded-cryptographic-value`) reports a key in the
/// source, also in a test.
static TEST_KEY: LazyLock<[u8; 32]> = LazyLock::new(rand::random);
