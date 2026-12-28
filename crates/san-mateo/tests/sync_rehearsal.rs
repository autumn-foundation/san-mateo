//! The rehearsal of a sync: what a run would change, with no write.
//! ADR 0061.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::records::RecordQuery;
use san_mateo::transport::HttpResponse;
use san_mateo::{
    ConnectionKey, Error, MAX_REHEARSED_CHANGES, PaginateOptions, ProxyRequest, Registry, Result,
    Store as _, SyncContext, SyncFunction, SyncRehearsalOptions, SyncSpec,
};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const API: &str = "https://api.crm.example.com";
const ADMIN: &str = "Bearer sk_test_dev_0123456789";

fn spec(name: &str) -> SyncSpec {
    SyncSpec {
        name: name.into(),
        integration: "crm".into(),
        models: vec!["Contact".into()],
        frequency: Duration::from_secs(3_600),
        auto_start: true,
    }
}

/// What a run saw: `is_rehearsal`, if it had a last sync date, the
/// checkpoint at its start and the one at its end.
type Run = (bool, bool, Option<Value>, Option<Value>);
type Seen = Arc<Mutex<Vec<Run>>>;

/// Reads the contacts, saves them, deletes the gone ones, and keeps a
/// checkpoint.
struct Contacts {
    seen: Seen,
}

#[async_trait]
impl SyncFunction for Contacts {
    fn spec(&self) -> SyncSpec {
        spec("contacts")
    }
    async fn run(&self, ctx: &SyncContext) -> Result<()> {
        let start = ctx.get_checkpoint().await?;
        let rows = ctx
            .paginate(
                ProxyRequest::get("/v3/contacts"),
                PaginateOptions::default(),
            )
            .await?;
        ctx.batch_save("Contact", rows).await?;
        ctx.save_checkpoint(json!({"page": 1})).await?;
        let gone = ctx.get("/v3/gone").await?.json::<Vec<Value>>()?;
        ctx.batch_delete("Contact", gone).await?;
        let end = ctx.get_checkpoint().await?;
        self.seen.lock().unwrap().push((
            ctx.is_rehearsal(),
            ctx.last_sync_date().is_some(),
            start,
            end,
        ));
        Ok(())
    }
}

/// Sends calls that change something, and goes on after each refusal.
struct Writer;

#[async_trait]
impl SyncFunction for Writer {
    fn spec(&self) -> SyncSpec {
        spec("writer")
    }
    async fn run(&self, ctx: &SyncContext) -> Result<()> {
        let post = ProxyRequest::new("POST", "/v3/ack?token=t0p").json(&json!({"n": 1}));
        assert!(matches!(ctx.proxy(post).await, Err(Error::Function(_))));
        let hidden = ProxyRequest::get("/v3/contacts/1").header("X-HTTP-Method-Override", "DELETE");
        assert!(ctx.proxy(hidden).await.is_err());
        let page = ProxyRequest::new("DELETE", "/v3/pages");
        assert!(
            ctx.paginate(page, PaginateOptions::default())
                .await
                .is_err()
        );
        ctx.get("/v3/gone").await?;
        Ok(())
    }
}

/// Never stops on its own.
struct Endless;

#[async_trait]
impl SyncFunction for Endless {
    fn spec(&self) -> SyncSpec {
        spec("endless")
    }
    async fn run(&self, ctx: &SyncContext) -> Result<()> {
        loop {
            ctx.get("/v3/gone").await?;
        }
    }
}

/// Changes one record two times, brings it back after a delete, clears its
/// checkpoint, then panics.
struct Panics;

#[async_trait]
impl SyncFunction for Panics {
    fn spec(&self) -> SyncSpec {
        spec("panics")
    }
    async fn run(&self, ctx: &SyncContext) -> Result<()> {
        ctx.batch_save("Contact", vec![json!({"id": 1, "n": "a"})])
            .await?;
        let again = ctx
            .batch_save("Contact", vec![json!({"id": 1, "n": "a"})])
            .await?;
        assert_eq!(again.unchanged, ["1"]);
        ctx.batch_save("Contact", vec![json!({"id": 1, "n": "b"})])
            .await?;
        ctx.batch_delete("Contact", vec![json!({"id": 1})]).await?;
        ctx.batch_save("Contact", vec![json!({"id": 1, "n": "b"})])
            .await?;
        assert_eq!((ctx.counts().added, ctx.counts().updated), (1, 2));
        ctx.clear_checkpoint().await?;
        assert_eq!(ctx.get_checkpoint().await?, None);
        panic!("a bug in the sync");
    }
}

/// Saves 250 records.
struct Many;

#[async_trait]
impl SyncFunction for Many {
    fn spec(&self) -> SyncSpec {
        spec("many")
    }
    async fn run(&self, ctx: &SyncContext) -> Result<()> {
        let rows = (0..250).map(|i| json!({"id": i, "n": i})).collect();
        ctx.batch_save("Contact", rows).await?;
        Ok(())
    }
}

async fn setup() -> (Harness, ConnectionKey, Seen) {
    let seen = Seen::default();
    let registry = Registry::new()
        .sync(Contacts { seen: seen.clone() })
        .sync(Writer)
        .sync(Endless)
        .sync(Panics)
        .sync(Many);
    let h = ready_with(registry).await;
    let key = connect_crm(&h, "at", None, None).await.key();
    contacts(
        &h,
        &json!([
            {"id": "1", "name": "Ada", "city": "Paris"},
            {"id": "2", "name": "Bob"},
            {"id": "3", "name": "Cy"},
        ]),
    );
    gone(&h, &json!([]));
    h.san.flush().await;
    (h, key, seen)
}

fn contacts(h: &Harness, rows: &Value) {
    let url = format!("{API}/v3/contacts");
    h.http.reply(
        "GET",
        &url,
        HttpResponse::json(200, &json!({"results": rows})),
    );
}

fn gone(h: &Harness, rows: &Value) {
    let url = format!("{API}/v3/gone");
    h.http.reply("GET", &url, HttpResponse::json(200, rows));
}

/// Everything that a run writes: the records, the sync states, the webhooks.
async fn written(h: &Harness, key: &ConnectionKey) -> String {
    h.san.flush().await;
    let conn = h
        .store
        .get_connection("dev", &key.provider_config_key, &key.connection_id)
        .await
        .unwrap()
        .unwrap();
    let query = RecordQuery {
        model: "Contact".into(),
        limit: 1_000,
        ..RecordQuery::default()
    };
    let records = h.store.list_records(conn.id, &query).await.unwrap();
    let state = h.store.get_sync_state(conn.id, "contacts").await.unwrap();
    format!("{records:?} {state:?} {:?}", webhooks_sent(h))
}

#[tokio::test]
async fn a_rehearsal_tells_what_a_run_changes_and_writes_nothing() {
    let (h, key, seen) = setup().await;
    let run = h.san.run_sync("dev", &key, "contacts").await.unwrap();
    assert!(run.success, "{run:?}");
    contacts(
        &h,
        &json!([
            {"id": "1", "name": "Ada L.", "email": "ada@example.com"},
            {"id": "2", "name": "Bob"},
            {"id": "4", "name": "Dee"},
        ]),
    );
    gone(&h, &json!([{"id": "3"}, {"id": "9"}]));
    h.clock.advance(chrono::Duration::minutes(1));
    let before = written(&h, &key).await;

    let r = h
        .san
        .rehearse_sync("dev", &key, "contacts", SyncRehearsalOptions::default())
        .await
        .unwrap();
    assert!(r.success && r.complete, "{r:?}");
    assert_eq!(r.error, None);
    assert_eq!((r.calls, r.max_calls, r.limit_reached), (2, 100, false));
    assert!(r.blocked.is_empty());
    assert_eq!(r.last_sync_date, Some(start()));
    assert!(r.checkpoint_changed);
    let m = &r.models["Contact"];
    assert_eq!(
        (m.added, m.updated, m.unchanged, m.deleted),
        (1, 1, 1, 1),
        "{r:?}"
    );
    let changes = serde_json::to_value(&r.changes).unwrap();
    assert_eq!(
        changes,
        json!([
            {"model": "Contact", "id": "1", "change": "updated", "fields": ["city", "email", "name"]},
            {"model": "Contact", "id": "4", "change": "added", "fields": null},
            {"model": "Contact", "id": "3", "change": "deleted", "fields": null},
        ])
    );
    let seen = seen.lock().unwrap().clone();
    let page = Some(json!({"page": 1}));
    assert!(!seen[0].0, "a run is no rehearsal");
    assert_eq!(
        seen[1],
        (true, true, page.clone(), page),
        "as a real run sees it"
    );
    assert_eq!(written(&h, &key).await, before, "no write");

    // The real run then does what the rehearsal said.
    let run = h.san.run_sync("dev", &key, "contacts").await.unwrap();
    assert_eq!(
        (run.counts.added, run.counts.updated, run.counts.deleted),
        (1, 1, 1)
    );
}

#[tokio::test]
async fn a_rehearsal_with_reset_starts_as_a_first_run() {
    let (h, key, seen) = setup().await;
    h.san.run_sync("dev", &key, "contacts").await.unwrap();
    let before = written(&h, &key).await;
    let options = SyncRehearsalOptions {
        reset: true,
        ..SyncRehearsalOptions::default()
    };
    let r = h
        .san
        .rehearse_sync("dev", &key, "contacts", options)
        .await
        .unwrap();
    assert_eq!(r.last_sync_date, None);
    assert_eq!(r.models["Contact"].unchanged, 3, "the records stay");
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen[1], (true, false, None, Some(json!({"page": 1}))));
    assert_eq!(written(&h, &key).await, before);
}

#[tokio::test]
async fn a_rehearsal_sends_no_call_that_changes_something() {
    let (h, key, _) = setup().await;
    let sent = h.http.requests().len();
    let r = h
        .san
        .rehearse_sync("dev", &key, "writer", SyncRehearsalOptions::default())
        .await
        .unwrap();
    assert!(r.success, "the sync goes on after a refusal: {r:?}");
    assert!(!r.complete, "but the result can differ from a run");
    assert_eq!(r.calls, 1);
    let new = h.http.requests()[sent..].to_vec();
    assert_eq!(new.len(), 1, "{new:?}");
    assert_eq!(
        (new[0].method.as_str(), &*new[0].url),
        ("GET", &*format!("{API}/v3/gone"))
    );
    assert_eq!(
        serde_json::to_value(&r.blocked).unwrap(),
        json!([
            {"method": "POST", "path": "/v3/ack"},
            {"method": "GET", "path": "/v3/contacts/1"},
            {"method": "DELETE", "path": "/v3/pages"},
        ]),
        "with no query"
    );
}

#[tokio::test]
async fn a_rehearsal_stops_at_its_call_limit() {
    let (h, key, _) = setup().await;
    let limit = |n| SyncRehearsalOptions {
        max_calls: Some(n),
        ..SyncRehearsalOptions::default()
    };
    let r = h
        .san
        .rehearse_sync("dev", &key, "endless", limit(3))
        .await
        .unwrap();
    assert_eq!((r.calls, r.max_calls), (3, 3));
    assert!(r.limit_reached && !r.complete && !r.success, "{r:?}");
    assert_eq!(h.http.requests_to(&format!("{API}/v3/gone")).len(), 3);
    for bad in [0, 1_001] {
        let e = h
            .san
            .rehearse_sync("dev", &key, "endless", limit(bad))
            .await;
        assert!(matches!(e, Err(Error::Invalid(_))), "{bad}: {e:?}");
    }
}

#[tokio::test]
async fn a_rehearsal_follows_its_own_changes_and_reports_a_panic() {
    let (h, key, _) = setup().await;
    h.san
        .save_records("dev", &key, "Contact", vec![json!({"id": 1, "n": "z"})])
        .await
        .unwrap();
    let r = h
        .san
        .rehearse_sync("dev", &key, "panics", SyncRehearsalOptions::default())
        .await
        .unwrap();
    assert!(!r.success && !r.complete);
    assert!(r.error.as_deref().unwrap().contains("panicked"), "{r:?}");
    let m = &r.models["Contact"];
    assert_eq!((m.added, m.updated, m.unchanged, m.deleted), (1, 2, 1, 1));
    assert!(r.checkpoint_changed);
    assert_eq!(r.changes[0].fields, Some(vec!["n".to_owned()]));
    assert_eq!(
        r.changes[1].fields, None,
        "the stored data is not the data before this change"
    );
}

#[tokio::test]
async fn a_rehearsal_lists_the_first_changes_only() {
    let (h, key, _) = setup().await;
    h.san
        .save_records("dev", &key, "Contact", vec![json!({"id": 240, "n": 240})])
        .await
        .unwrap();
    let r = h
        .san
        .rehearse_sync("dev", &key, "many", SyncRehearsalOptions::default())
        .await
        .unwrap();
    let m = &r.models["Contact"];
    assert_eq!((m.added, m.unchanged), (249, 1), "past one store page");
    assert_eq!(r.changes.len(), MAX_REHEARSED_CHANGES);
}

#[tokio::test]
async fn an_unknown_sync_or_connection_gives_an_error() {
    let (h, key, _) = setup().await;
    let o = SyncRehearsalOptions::default;
    let e = h.san.rehearse_sync("dev", &key, "nope", o()).await;
    assert!(matches!(e, Err(Error::UnknownFunction(_))), "{e:?}");
    let other = ConnectionKey::new("crm", "nope");
    let e = h.san.rehearse_sync("dev", &other, "contacts", o()).await;
    assert!(matches!(e, Err(Error::UnknownConnection(_))), "{e:?}");
    let e = h.san.rehearse_sync("prod", &key, "contacts", o()).await;
    assert!(matches!(e, Err(Error::UnknownConnection(_))), "{e:?}");
}

async fn send(h: &Harness, path: &str, auth: &str, body: &Value) -> (StatusCode, Value) {
    let req = Request::post(path)
        .header("authorization", auth)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .body(Body::from(body.to_string()))
        .unwrap();
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(req)
        .await
        .unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn api_key(h: &Harness, name: &str, scopes: &[&str]) -> String {
    let body = json!({"display_name": name, "scopes": scopes});
    let (status, v) = send(h, "/environments/dev/api-keys", ADMIN, &body).await;
    assert!(status.is_success(), "{v}");
    format!("Bearer {}", v["data"]["secret"].as_str().unwrap())
}

#[tokio::test]
async fn the_route_shows_record_ids_only_to_a_key_that_reads_records() {
    let (h, key, _) = setup().await;
    let body = json!({
        "provider_config_key": "crm",
        "connection_id": key.connection_id,
        "sync_name": "contacts",
    });
    let (status, v) = send(&h, "/sync/rehearse", ADMIN, &body).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let d = &v["data"];
    assert_eq!(d["sync_name"], "contacts");
    assert_eq!(d["connection_id"], json!(key.connection_id));
    assert_eq!(d["provider_config_key"], "crm");
    assert_eq!(d["complete"], true);
    assert_eq!(d["last_sync_date"], Value::Null);
    assert_eq!(
        d["models"],
        json!([{"model": "Contact", "added": 3, "updated": 0, "unchanged": 0, "deleted": 0}])
    );
    assert_eq!(d["changes"].as_array().unwrap().len(), 3);
    assert!(!v.to_string().contains("Ada"), "no record value: {v}");

    let runner = api_key(&h, "runner", &["environment:syncs:execute"]).await;
    let (status, v) = send(&h, "/sync/rehearse", &runner, &body).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["data"]["models"][0]["added"], 3);
    assert_eq!(v["data"]["changes"], Value::Null);

    let reader = api_key(&h, "reader", &["environment:records:read"]).await;
    let (status, v) = send(&h, "/sync/rehearse", &reader, &body).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{v}");
}

#[tokio::test]
async fn the_route_refuses_a_body_that_it_does_not_know() {
    let (h, key, _) = setup().await;
    let base = json!({
        "provider_config_key": "crm",
        "connection_id": key.connection_id,
        "sync_name": "contacts",
    });
    let mut typo = base.clone();
    typo["maxCalls"] = json!(5);
    let mut zero = base.clone();
    zero["max_calls"] = json!(0);
    for body in [typo, zero, json!({"provider_config_key": "crm"})] {
        let (status, v) = send(&h, "/sync/rehearse", ADMIN, &body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body} {v}");
    }
}

#[tokio::test]
async fn the_mcp_tool_rehearses_a_sync() {
    let (h, key, _) = setup().await;
    let before = written(&h, &key).await;
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "syncs_rehearse",
        "arguments": {
            "integration_id": "crm",
            "connection_id": key.connection_id,
            "sync_name": "contacts",
            "reset": true,
            "max_calls": 10,
        },
    }});
    let (status, v) = send(&h, "/mcp", ADMIN, &body).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let data = &v["result"]["structuredContent"]["data"];
    assert_eq!(data["max_calls"], 10, "{v}");
    assert_eq!(data["models"][0]["added"], 3);
    assert_eq!(written(&h, &key).await, before);
}
