//! The OCSF export of the grant call log over HTTP (ADR 0022).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::MemoryTransport;
use san_mateo::functions::Registry;
use san_mateo::store::Store;
use san_mateo::transport::{HttpRequest, HttpResponse, HttpTransport, TransportError};
use serde_json::{Value, json};
use tokio::sync::Notify;
use tower::ServiceExt as _;

const AUTH: &str = "Bearer sk_test_dev_0123456789";
const NOTES: &str = "https://api.crm.example.com/v3/notes";

async fn call(
    h: &Harness,
    method: &str,
    uri: &str,
    auth: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let app = san_mateo::api::router(h.san.clone());
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", auth);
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
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// A harness with a crm connection of `user-1` and a read grant for it.
/// Returns the grant token.
async fn with_grant(h: &Harness) -> String {
    connect_crm(h, "at-1", None, None).await;
    h.http
        .reply("GET", NOTES, HttpResponse::json(200, &json!([])));
    let (status, body) = call(
        h,
        "POST",
        "/grants",
        AUTH,
        Some(json!({
            "display_name": "support-agent",
            "end_user_id": "user-1",
            "integrations": [{"key": "crm", "write": false}],
            "expires_in_ms": 86_400_000,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["data"]["token"].as_str().unwrap().to_owned()
}

async fn proxy(h: &Harness, method: &str, token: &str) -> StatusCode {
    call(
        h,
        method,
        "/grant/proxy/crm/v3/notes?secret_query=1",
        &format!("Bearer {token}"),
        None,
    )
    .await
    .0
}

#[tokio::test]
async fn the_export_pages_each_call_once_in_order() {
    let h = ready().await;
    let token = with_grant(&h).await;
    assert_eq!(proxy(&h, "GET", &token).await, StatusCode::OK);
    h.clock.advance(chrono::Duration::seconds(1));
    // A read grant refuses a write.
    assert_eq!(proxy(&h, "POST", &token).await, StatusCode::FORBIDDEN);
    h.clock.advance(chrono::Duration::seconds(1));
    assert_eq!(proxy(&h, "GET", &token).await, StatusCode::OK);

    let (status, page) = call(&h, "GET", "/audit/ocsf?limit=2", AUTH, None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let events = page["data"].as_array().unwrap();
    assert_eq!(events.len(), 2);
    let ok = &events[0];
    assert_eq!(ok["class_uid"], 6003);
    assert_eq!(ok["type_uid"], 600_302);
    assert_eq!(ok["status"], "Success");
    assert_eq!(ok["actor"]["user"]["uid"], "user-1");
    assert_eq!(ok["actor"]["app_name"], "support-agent");
    assert_eq!(ok["api"]["service"]["name"], "crm");
    assert_eq!(ok["http_request"]["url"]["path"], "/v3/notes");
    assert_eq!(ok["http_response"]["code"], 200);
    let refused = &events[1];
    assert_eq!(refused["activity_name"], "Create");
    assert_eq!(refused["status"], "Failure");
    assert_eq!(refused["severity"], "Medium");
    assert_eq!(refused["status_detail"], "read_only");
    // No query string, no token in any event.
    let text = page.to_string();
    assert!(!text.contains("secret_query"));
    assert!(!text.contains("smg_"));
    assert!(!text.contains("at-1"));

    let cursor = page["next_cursor"].as_str().unwrap().to_owned();
    let (_, next) = call(
        &h,
        "GET",
        &format!("/audit/ocsf?cursor={cursor}"),
        AUTH,
        None,
    )
    .await;
    let rest = next["data"].as_array().unwrap();
    assert_eq!(rest.len(), 1);
    assert_eq!(rest[0]["status"], "Success");
    assert_ne!(rest[0]["metadata"]["uid"], ok["metadata"]["uid"]);
    assert!(next["next_cursor"].is_null());
    // Another environment has no such call: an error, not an empty page.
    let (status, body) = call(
        &h,
        "GET",
        &format!("/audit/ocsf?cursor={cursor}"),
        "Bearer sk_test_prod_0123456789",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    // A later call shows up after the last cursor.
    let (_, all) = call(&h, "GET", "/audit/ocsf", AUTH, None).await;
    assert_eq!(all["data"].as_array().unwrap().len(), 3);
    assert!(all["next_cursor"].is_null());
}

#[tokio::test]
async fn the_export_needs_its_scope_and_good_parameters() {
    let h = ready().await;
    let (status, key) = call(
        &h,
        "POST",
        "/environments/dev/api-keys",
        AUTH,
        Some(json!({"display_name": "siem", "scopes": ["environment:audit:read"]})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{key}");
    let siem = format!("Bearer {}", key["data"]["secret"].as_str().unwrap());
    let (status, page) = call(&h, "GET", "/audit/ocsf", &siem, None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["data"], json!([]));
    // The audit scope reads nothing else.
    let (status, _) = call(&h, "GET", "/grants", &siem, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    for bad in ["limit=0", "limit=1001", "limit=x", "cursor=!!", "cursor=eA"] {
        let (status, body) = call(&h, "GET", &format!("/audit/ocsf?{bad}"), AUTH, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }
    // Another environment sees none of the calls of dev.
    let token = with_grant(&h).await;
    assert_eq!(proxy(&h, "GET", &token).await, StatusCode::OK);
    let (_, prod) = call(
        &h,
        "GET",
        "/audit/ocsf",
        "Bearer sk_test_prod_0123456789",
        None,
    )
    .await;
    assert_eq!(prod["data"], json!([]));
}

/// A provider that holds each call to a `/v3/slow` path until `release`.
struct SlowProvider {
    http: MemoryTransport,
    started: Arc<Notify>,
    release: Arc<Notify>,
}

#[async_trait::async_trait]
impl HttpTransport for SlowProvider {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        if request.url.contains("/v3/slow") {
            self.started.notify_one();
            self.release.notified().await;
        }
        self.http.send(request).await
    }
}

/// Reads the export as the README says: follow `next_cursor` until it is
/// null, and keep the last cursor. Adds the path of each event to `seen`.
async fn collect(h: &Harness, cursor: &mut Option<String>, seen: &mut Vec<String>) {
    loop {
        let uri = cursor.as_ref().map_or_else(
            || "/audit/ocsf?limit=1".to_owned(),
            |c| format!("/audit/ocsf?limit=1&cursor={c}"),
        );
        let (status, page) = call(h, "GET", &uri, AUTH, None).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        for e in page["data"].as_array().unwrap() {
            seen.push(
                e["http_request"]["url"]["path"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            );
        }
        match page["next_cursor"].as_str() {
            Some(next) => *cursor = Some(next.to_owned()),
            None => return,
        }
    }
}

/// A call that waits for the provider while the cursor of a collector
/// passes its start time still reaches the collector (issue 164).
#[tokio::test]
async fn a_call_in_flight_reaches_a_collector_that_passed_its_start() {
    let (started, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let h = harness_on(
        Registry::new(),
        |http| {
            Arc::new(SlowProvider {
                http,
                started: started.clone(),
                release: release.clone(),
            }) as Arc<dyn HttpTransport>
        },
        |memory| memory as Arc<dyn Store>,
    );
    add_integrations(&h).await;
    let token = format!("Bearer {}", with_grant(&h).await);
    let get = async |path: &str| {
        let uri = format!("/grant/proxy/crm/v3/{path}");
        call(&h, "GET", &uri, &token, None).await.0
    };

    let (mut cursor, mut seen) = (None, Vec::new());
    let others = async {
        started.notified().await;
        for path in ["a", "b"] {
            h.clock.advance(chrono::Duration::seconds(1));
            get(path).await;
        }
        collect(&h, &mut cursor, &mut seen).await;
        assert!(cursor.is_some(), "a page ended after the start of the call");
        assert!(!seen.contains(&"/v3/slow".to_owned()), "{seen:?}");
        release.notify_one();
    };
    tokio::join!(get("slow"), others);

    collect(&h, &mut cursor, &mut seen).await;
    assert_eq!(
        seen.iter().filter(|p| *p == "/v3/slow").count(),
        1,
        "{seen:?}"
    );
}
