//! The connection read workload, for a profiler.
//!
//! An app reads one connection with `GET /connections/{connection_id}` to get
//! a valid token before it calls the provider itself. The Nango SDKs do this
//! for `getConnection` and `getToken`. Each call goes through the REST router:
//! the API key check, the store read, the opening of the credentials, the
//! refresh rule (the token is valid, so there is no refresh) and the JSON
//! reply with no refresh tokens. The store is a `MemoryStore` with one
//! `OAUTH2` connection: a token reply of 7 fields, 2 connection config
//! values, 4 metadata values, 2 tags and an end user in an organization.
//!
//! The binary runs `SAN_MATEO_BENCH_CALLS` calls (default 200). Run it under
//! a profiler that counts instructions, not under a clock:
//!
//! ```sh
//! cargo xtask bench connection_read
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::sync::Arc;

use axum::body::Body;
use axum::http::Request;
use san_mateo::credentials::OAuth2Credentials;
use san_mateo::{
    Catalog, Credentials, EndUser, EnvironmentConfig, ImportConnection, KeyRing, MemoryStore,
    NewIntegration, Organization, SanMateo, Secret,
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
    docs: https://crm.example.com/docs
";

fn map(v: &Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

/// Credentials as the OAuth callback saves them. The tokens have the length
/// of an opaque token of a large provider.
fn credentials() -> Credentials {
    let access = "a".repeat(180);
    let refresh = "r".repeat(100);
    Credentials::OAuth2(OAuth2Credentials {
        access_token: Secret::new(access.clone()),
        refresh_token: Some(Secret::new(refresh.clone())),
        expires_at: Some(chrono::Utc::now() + chrono::Duration::days(3_650)),
        raw: json!({
            "access_token": access,
            "refresh_token": refresh,
            "token_type": "Bearer",
            "expires_in": 3600,
            "scope": "contacts.read contacts.write companies.read offline_access",
            "instance_url": "https://eu1.crm.example.com",
            "id": "https://auth.crm.example.com/id/00D000/005000",
        }),
    })
}

fn connection() -> ImportConnection {
    ImportConnection {
        connection_id: Some("conn-1".to_owned()),
        provider_config_key: "crm".to_owned(),
        credentials: credentials(),
        connection_config: map(&json!({
            "instance_url": "https://eu1.crm.example.com",
            "account_id": "00D000",
        })),
        metadata: map(&json!({
            "plan": "pro",
            "region": "eu-west-1",
            "seats": 25,
            "sync_contacts": true,
        })),
        tags: [
            ("team".to_owned(), "sales".to_owned()),
            ("source".to_owned(), "onboarding".to_owned()),
        ]
        .into(),
        end_user: Some(EndUser {
            id: "user-00001".to_owned(),
            email: Some("person1@example.com".to_owned()),
            display_name: Some("Ada Lovelace".to_owned()),
            organization: Some(Organization {
                id: "org-0001".to_owned(),
                display_name: Some("Analytical Engines Ltd".to_owned()),
            }),
            ..EndUser::default()
        }),
        webhook_url_override: None,
    }
}

async fn service() -> SanMateo {
    let san = SanMateo::builder()
        .server_url("https://sm.example.com")
        .environment(EnvironmentConfig::new("dev", SECRET))
        .catalog(Catalog::from_yaml_str(CATALOG).unwrap())
        .store(Arc::new(MemoryStore::new()))
        .key_ring(KeyRing::new("k1", rand::random()).unwrap())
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
    san.import_connection("dev", connection()).await.unwrap();
    san
}

async fn call(app: axum::Router) -> usize {
    let req = Request::builder()
        .method("GET")
        .uri("/connections/conn-1?provider_config_key=crm")
        .header("authorization", format!("Bearer {SECRET}"))
        .body(Body::empty())
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), 200, "the connection read must succeed");
    axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap()
        .len()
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
        let app = san_mateo::api::router(service().await);
        let mut bytes = 0;
        for _ in 0..calls {
            bytes += call(app.clone()).await;
        }
        println!("connection_read: {calls} calls, {bytes} body bytes");
    });
}
