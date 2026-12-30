//! The end of a grant stops the call that is in progress: no send goes
//! upstream after the grant expires or the owner revokes it.
//!
//! Threat: an agent holds a write grant that ends soon. It sends one `POST`
//! through `/grant/proxy` with `Retries: 9`, and the provider replies 429
//! with a `Retry-After`. The proxy obeys a wait of up to 60 seconds before
//! each retry. Without this check, the write goes out minutes after the
//! grant expired, or after the owner revoked it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::clock::ManualClock;
use san_mateo::functions::Registry;
use san_mateo::runtime::{Runtime, Task};
use san_mateo::store::MemoryStore;
use san_mateo::transport::{
    HttpRequest, HttpResponse, HttpTransport, MemoryTransport, TransportError,
};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const AUTH: (&str, &str) = ("authorization", "Bearer sk_test_dev_0123456789");
const NOTES: &str = "https://api.crm.example.com/v3/notes";
const TOKEN: &str = "https://auth.crm.example.com/token";

/// A thing that happens one time, while the proxy waits.
type Event = Arc<Mutex<Option<Task>>>;

async fn run_event(event: &Event) {
    let task = event.lock().unwrap().take();
    if let Some(task) = task {
        task.await;
    }
}

/// A runtime whose sleep moves the clock and ends at once. The event runs
/// during the sleep.
struct ClockRuntime {
    clock: Arc<ManualClock>,
    event: Event,
}

impl Runtime for ClockRuntime {
    fn spawn(&self, task: Task) {
        drop(tokio::spawn(task));
    }

    fn sleep(&self, duration: Duration) -> Task {
        let (clock, event) = (self.clock.clone(), self.event.clone());
        Box::pin(async move {
            clock.advance(chrono::Duration::from_std(duration).unwrap());
            run_event(&event).await;
        })
    }
}

/// A transport that runs the event while a token refresh is in progress.
struct EventTransport {
    http: MemoryTransport,
    event: Event,
}

#[async_trait::async_trait]
impl HttpTransport for EventTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let refresh = request.url == TOKEN;
        let reply = self.http.send(request).await;
        if refresh {
            run_event(&self.event).await;
        }
        reply
    }
}

/// A harness with a CRM integration, and the event that a test can set.
async fn waiting_harness() -> (Harness, Event) {
    let http = MemoryTransport::new();
    http.reply("POST", HOOK, HttpResponse::new(200, ""));
    let clock = Arc::new(ManualClock::new(start()));
    let store = Arc::new(MemoryStore::new());
    let event = Event::default();
    let transport = EventTransport {
        http: http.clone(),
        event: event.clone(),
    };
    let san = builder(
        store.clone(),
        Arc::new(transport),
        clock.clone(),
        Registry::new(),
    )
    .runtime(Arc::new(ClockRuntime {
        clock: clock.clone(),
        event: event.clone(),
    }))
    .build()
    .unwrap();
    let h = Harness {
        san,
        http,
        clock,
        store,
        keys: keys(),
    };
    add_integrations(&h).await;
    (h, event)
}

async fn call(
    app: axum::Router,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        req = req.header(*k, *v);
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
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn app(h: &Harness) -> axum::Router {
    san_mateo::api::router(h.san.clone())
}

/// Creates a write grant over HTTP and returns `(id, bearer)`.
async fn new_grant(h: &Harness, life_ms: u64, max_uses: u64) -> (String, String) {
    let body = json!({
        "display_name": "agent-1",
        "end_user_id": "user-1",
        "integrations": [{"key": "crm", "write": true}],
        "expires_in_ms": life_ms,
        "max_uses": max_uses,
    });
    let (status, r) = call(app(h), "POST", "/grants", &[AUTH], Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{}", r["error"]["code"]);
    (
        r["data"]["id"].as_str().unwrap().to_owned(),
        format!("Bearer {}", r["data"]["token"].as_str().unwrap()),
    )
}

/// The agent writes one note and asks for `retries`.
async fn write_note(h: &Harness, bearer: &str, retries: &str) -> (StatusCode, Value) {
    let headers = [("authorization", bearer), ("retries", retries)];
    call(app(h), "POST", "/grant/proxy/crm/v3/notes", &headers, None).await
}

/// The owner revokes the grant `id` when the event runs.
fn owner_revokes(h: &Harness, event: &Event, id: &str) {
    let (app, uri) = (app(h), format!("/grants/{id}"));
    *event.lock().unwrap() = Some(Box::pin(async move {
        let (status, _) = call(app, "DELETE", &uri, &[AUTH], None).await;
        assert_eq!(status, StatusCode::OK);
    }));
}

/// The clock moves by `ms` when the event runs.
fn time_passes(h: &Harness, event: &Event, ms: i64) {
    let clock = h.clock.clone();
    *event.lock().unwrap() = Some(Box::pin(async move {
        clock.advance(chrono::Duration::milliseconds(ms));
    }));
}

fn rate_limited(h: &Harness) {
    let reply = HttpResponse::new(429, "slow down").header("retry-after", "5");
    h.http.reply("POST", NOTES, reply);
}

fn writes(h: &Harness) -> usize {
    h.http.requests_to(NOTES).len()
}

async fn uses(h: &Harness, id: &str) -> u64 {
    let (_, r) = call(app(h), "GET", &format!("/grants/{id}"), &[AUTH], None).await;
    r["data"]["uses"].as_u64().unwrap()
}

/// The verdict of the newest call log entry of the grant.
async fn logged(h: &Harness, id: &str) -> Value {
    let uri = format!("/grants/{id}/calls");
    let (_, r) = call(app(h), "GET", &uri, &[AUTH], None).await;
    r["data"][0].clone()
}

#[tokio::test]
async fn an_expired_grant_sends_no_more_retries() {
    let (h, _) = waiting_harness().await;
    connect_crm(&h, "at-1", None, None).await;
    rate_limited(&h);
    // The sends are at 0 s, 5 s, 10 s and so on. The grant ends at 8 s.
    let (id, agent) = new_grant(&h, 8_000, 100).await;

    let (status, _) = write_note(&h, &agent, "9").await;

    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        writes(&h),
        2,
        "a grant with a life of 8 s wrote after its end"
    );
    assert_eq!(uses(&h, &id).await, 2, "a retry that is not sent is free");
}

#[tokio::test]
async fn a_revoked_grant_sends_no_retry_that_waits() {
    let (h, event) = waiting_harness().await;
    connect_crm(&h, "at-1", None, None).await;
    rate_limited(&h);
    let (id, agent) = new_grant(&h, 600_000, 100).await;
    owner_revokes(&h, &event, &id);

    let (status, _) = write_note(&h, &agent, "9").await;

    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(writes(&h), 1, "the agent wrote after the owner revoked");
}

#[tokio::test]
async fn a_revoked_parent_stops_the_retry_of_its_child() {
    let (h, event) = waiting_harness().await;
    connect_crm(&h, "at-1", None, None).await;
    rate_limited(&h);
    let (parent_id, parent) = new_grant(&h, 600_000, 100).await;
    let (status, r) = call(
        app(&h),
        "POST",
        "/grants/narrow",
        &[("authorization", &parent)],
        Some(json!({"display_name": "child"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", r["error"]["code"]);
    let child = format!("Bearer {}", r["data"]["token"].as_str().unwrap());
    owner_revokes(&h, &event, &parent_id);

    let (status, _) = write_note(&h, &child, "9").await;

    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(writes(&h), 1, "the child wrote after the parent ended");
}

#[tokio::test]
async fn a_grant_that_ends_during_a_token_refresh_does_not_send_again() {
    let (h, event) = waiting_harness().await;
    connect_crm(&h, "at-1", Some("rt-1"), None).await;
    h.http.reply("POST", NOTES, HttpResponse::new(401, ""));
    h.http.reply("POST", NOTES, HttpResponse::new(201, ""));
    let (id, agent) = new_grant(&h, 600_000, 100).await;
    owner_revokes(&h, &event, &id);

    let (status, _) = write_note(&h, &agent, "0").await;

    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the reply of the provider"
    );
    assert_eq!(writes(&h), 1, "the agent wrote after the owner revoked");
}

/// The access token is expired, so the proxy refreshes it before the first
/// send. The grant ends in that time.
#[tokio::test]
async fn a_grant_that_ends_before_the_first_send_sends_nothing() {
    let (h, event) = waiting_harness().await;
    connect_crm(&h, "at-1", Some("rt-1"), Some(1)).await;
    h.clock.advance(chrono::Duration::seconds(10));
    h.http.reply("POST", NOTES, HttpResponse::new(201, ""));
    let (id, agent) = new_grant(&h, 8_000, 100).await;
    time_passes(&h, &event, 9_000);

    let (status, r) = write_note(&h, &agent, "0").await;

    assert_eq!(writes(&h), 0, "the agent wrote after the end of the grant");
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(r["error"]["code"], "grant_expired");
    assert_eq!(logged(&h, &id).await["verdict"], "expired");
}

/// Control: a live grant keeps its retries, also the one that uses the last
/// call of the budget.
#[tokio::test]
async fn a_live_grant_keeps_its_retries() {
    let (h, _) = waiting_harness().await;
    connect_crm(&h, "at-1", None, None).await;
    rate_limited(&h);
    h.http.reply("POST", NOTES, HttpResponse::new(201, ""));
    let (id, agent) = new_grant(&h, 600_000, 2).await;

    let (status, _) = write_note(&h, &agent, "9").await;

    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(writes(&h), 2);
    assert_eq!(uses(&h, &id).await, 2);
    assert_eq!(logged(&h, &id).await["verdict"], "allow");
}
