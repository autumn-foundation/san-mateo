//! A grant call has its entry in the call log, also when its caller goes
//! away before the reply (issue 190).
//!
//! Threat: an agent sends a write through `/grant/proxy` and closes the
//! connection before the provider replies. The server drops the request, so
//! the upstream call stops. But the provider has the write, so the audit log
//! must have the call. Its entry has no status: nobody saw the reply.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::functions::{ActionContext, ActionFunction, ActionSpec, Registry};
use san_mateo::proxy::ProxyRequest;
use san_mateo::transport::{
    HttpRequest, HttpResponse, HttpTransport, MemoryTransport, TransportError,
};
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use tower::ServiceExt as _;

const AUTH: &str = "Bearer sk_test_dev_0123456789";
const NOTES: &str = "https://api.crm.example.com/v3/notes";
const TOKEN: &str = "https://auth.crm.example.com/token";
/// A bound on each wait, so that a failure does not hang. It is less than
/// the longest wait before a retry (5 s).
const LIMIT: Duration = Duration::from_secs(4);

/// The provider gets each request at `url`, and replies when the test lets
/// it.
struct SlowProvider {
    http: MemoryTransport,
    url: &'static str,
    got: Arc<Semaphore>,
    reply: Arc<Semaphore>,
    open: Arc<AtomicUsize>,
}

/// One call that is open at the provider. A drop closes it.
struct Open(Arc<AtomicUsize>);

impl Open {
    fn new(open: &Arc<AtomicUsize>) -> Self {
        open.fetch_add(1, Ordering::SeqCst);
        Self(open.clone())
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[async_trait]
impl HttpTransport for SlowProvider {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let slow = request.url == self.url;
        let _open = slow.then(|| Open::new(&self.open));
        let reply = self.http.send(request).await;
        if slow {
            self.got.add_permits(1);
            self.reply.acquire().await.unwrap().forget();
        }
        reply
    }
}

/// A tool that writes one note.
struct WriteNote;

#[async_trait]
impl ActionFunction for WriteNote {
    fn spec(&self) -> ActionSpec {
        ActionSpec {
            name: "write-note".into(),
            integration: "crm".into(),
        }
    }

    async fn run(&self, ctx: &ActionContext, _input: Value) -> san_mateo::Result<Value> {
        let reply = ctx.proxy(ProxyRequest::new("POST", "/v3/notes")).await?;
        Ok(json!({ "status": reply.status }))
    }
}

struct Slow {
    h: Harness,
    got: Arc<Semaphore>,
    reply: Arc<Semaphore>,
    /// The calls that are open at the slow URL.
    open: Arc<AtomicUsize>,
    id: String,
    bearer: String,
}

impl Slow {
    /// A provider that is slow at `url`, and a write grant for the end user
    /// of one connection.
    async fn at(url: &'static str) -> Self {
        let (got, reply) = (Arc::new(Semaphore::new(0)), Arc::new(Semaphore::new(0)));
        let open = Arc::new(AtomicUsize::new(0));
        let h = harness_on(
            Registry::new().action(WriteNote),
            |http| {
                Arc::new(SlowProvider {
                    http,
                    url,
                    got: got.clone(),
                    reply: reply.clone(),
                    open: open.clone(),
                })
            },
            |memory| memory,
        );
        add_integrations(&h).await;
        // The sign-in of the connection is not slow.
        if url == TOKEN {
            reply.add_permits(1);
        }
        connect_crm(&h, "at-1", Some("rt-1"), None).await;
        got.forget_permits(1);
        let (id, bearer) = new_grant(&h).await;
        Self {
            h,
            got,
            reply,
            open,
            id,
            bearer,
        }
    }

    /// Sends a request of the agent, and hangs up when the provider has it.
    async fn hang_up(&self, uri: &str, headers: &[(&str, &str)], body: Option<Value>) {
        tokio::select! {
            (status, _) = send(&self.h, "POST", uri, &self.bearer, headers, body) => {
                panic!("the call ended with {status} before the hang-up");
            }
            got = tokio::time::timeout(LIMIT, self.got.acquire()) => got.unwrap().unwrap().forget(),
        }
    }

    /// All work of San Mateo ends. The provider still does not reply.
    async fn finish(&self) {
        assert!(self.h.san.flush_within(LIMIT).await, "a task still runs");
    }

    async fn get(&self, uri: &str) -> Value {
        let (status, r) = send(&self.h, "GET", uri, AUTH, &[], None).await;
        assert_eq!(status, StatusCode::OK, "{}", r["error"]["code"]);
        r["data"].clone()
    }

    async fn uses(&self) -> Value {
        self.get(&format!("/grants/{}", self.id)).await["uses"].clone()
    }

    /// The one call log entry of the grant. The OCSF export has it too.
    async fn logged(&self) -> Value {
        let calls = self.get(&format!("/grants/{}/calls", self.id)).await;
        assert_eq!(calls.as_array().unwrap().len(), 1, "{calls}");
        let events = self.get("/audit/ocsf").await;
        assert_eq!(events.as_array().unwrap().len(), 1, "{events}");
        calls[0].clone()
    }

    fn writes(&self) -> usize {
        self.h.http.requests_to(NOTES).len()
    }
}

/// A new write grant for the end user of the crm connection: its id and its
/// bearer.
async fn new_grant(h: &Harness) -> (String, String) {
    let grant = json!({
        "display_name": "agent-1",
        "end_user_id": "user-1",
        "integrations": [{"key": "crm", "write": true, "tools": ["write-note"]}],
        "expires_in_ms": 600_000,
    });
    let (status, r) = send(h, "POST", "/grants", AUTH, &[], Some(grant)).await;
    assert_eq!(status, StatusCode::OK, "{}", r["error"]["code"]);
    (
        r["data"]["id"].as_str().unwrap().to_owned(),
        format!("Bearer {}", r["data"]["token"].as_str().unwrap()),
    )
}

async fn send(
    h: &Harness,
    method: &str,
    uri: &str,
    bearer: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", bearer)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream");
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let body = body.map_or_else(Body::empty, |b| Body::from(b.to_string()));
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(req.body(body).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn a_hang_up_stops_the_upstream_call_and_logs_it() {
    let s = Slow::at(NOTES).await;

    s.hang_up("/grant/proxy/crm/v3/notes", &[], None).await;
    assert_eq!(s.open.load(Ordering::SeqCst), 0, "still open upstream");
    s.finish().await;

    let entry = s.logged().await;
    assert_eq!(entry["verdict"], "allow");
    assert_eq!(entry["status"], Value::Null);
    assert_eq!(entry["path"], "/v3/notes");
    assert!(entry["connection_id"].is_string());
    assert_eq!((s.writes(), s.uses().await), (1, json!(1)));
}

#[tokio::test]
async fn a_hang_up_of_an_mcp_proxy_call_stops_and_logs_it() {
    let s = Slow::at(NOTES).await;

    let rpc = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "proxy",
        "arguments": {"integration": "crm", "method": "POST", "endpoint": "/v3/notes"},
    }});
    s.hang_up("/grant/mcp", &[], Some(rpc)).await;
    assert_eq!(s.open.load(Ordering::SeqCst), 0, "still open upstream");
    s.finish().await;

    let entry = s.logged().await;
    assert_eq!(entry["verdict"], "allow");
    assert_eq!(entry["status"], Value::Null);
}

/// A tool is code of the app. A stop between two of its writes would leave
/// half a change, so it runs to its end.
#[tokio::test]
async fn a_tool_call_whose_caller_hangs_up_runs_to_its_end() {
    let s = Slow::at(NOTES).await;
    s.h.http.reply("POST", NOTES, HttpResponse::new(201, ""));

    let body = Some(json!({"input": {}}));
    s.hang_up("/grant/tools/crm/write-note", &[], body).await;
    assert_eq!(s.open.load(Ordering::SeqCst), 1, "the tool stopped");
    s.reply.add_permits(1);
    s.finish().await;

    let entry = s.logged().await;
    assert_eq!(entry["method"], "TOOL");
    assert_eq!(entry["path"], "write-note");
    assert_eq!(entry["status"], 200);
}

/// The agent hangs up during the first send. No retry goes out later, and
/// none is charged.
#[tokio::test]
async fn a_caller_that_hangs_up_gets_no_retry() {
    let s = Slow::at(NOTES).await;
    s.h.http.reply("POST", NOTES, HttpResponse::new(429, ""));

    let retries = [("retries", "9")];
    s.hang_up("/grant/proxy/crm/v3/notes", &retries, None).await;
    s.reply.add_permits(10);
    s.finish().await;

    assert_eq!(s.logged().await["status"], Value::Null);
    assert_eq!((s.writes(), s.uses().await), (1, json!(1)));
}

/// The agent hangs up while the proxy waits before a retry. The retry does
/// not go out, and the entry does not wait for it.
#[tokio::test]
async fn a_hang_up_ends_the_wait_before_a_retry() {
    let s = Slow::at(NOTES).await;
    let reply = HttpResponse::new(429, "").header("retry-after", "5");
    s.h.http.reply("POST", NOTES, reply);
    s.reply.add_permits(10);

    {
        let retries = [("retries", "9")];
        let uri = "/grant/proxy/crm/v3/notes";
        let mut call = pin!(send(&s.h, "POST", uri, &s.bearer, &retries, None));
        // The second charge comes just before the wait.
        let waits = async {
            while s.uses().await != json!(2) {
                tokio::task::yield_now().await;
            }
        };
        tokio::select! {
            (status, _) = &mut call => panic!("the call ended with {status}"),
            waits = tokio::time::timeout(LIMIT, waits) => waits.unwrap(),
        }
    }
    s.finish().await;

    assert_eq!(s.logged().await["status"], Value::Null);
    assert_eq!(s.writes(), 1);
}

/// The agent hangs up during the token refresh after a 401. The refresh
/// ends, but the send after it does not go out.
#[tokio::test]
async fn a_hang_up_during_a_token_refresh_sends_nothing_more() {
    let s = Slow::at(TOKEN).await;
    s.h.http.reply("POST", NOTES, HttpResponse::new(401, ""));
    s.h.http.reply("POST", NOTES, HttpResponse::new(201, ""));

    s.hang_up("/grant/proxy/crm/v3/notes", &[], None).await;
    s.reply.add_permits(10);
    s.finish().await;

    assert_eq!(s.logged().await["status"], Value::Null);
    assert_eq!(s.writes(), 1);
}

/// The caller goes away at each point where the call can wait. Each charged
/// call has one entry, and nothing goes out without one.
#[tokio::test]
async fn a_drop_at_any_point_leaves_one_entry_for_each_charge() {
    let s = Slow::at(NOTES).await;
    s.h.http.reply("POST", NOTES, HttpResponse::new(201, ""));
    s.reply.add_permits(1_000);
    let uri = "/grant/proxy/crm/v3/notes";
    let (mut charged, mut unseen) = (0, 0);
    for polls in 0..1_000 {
        let (id, bearer) = new_grant(&s.h).await;
        let before = s.writes();
        let ended = {
            let mut call = pin!(send(&s.h, "POST", uri, &bearer, &[], None));
            let mut ended = false;
            for _ in 0..polls {
                if futures::poll!(&mut call).is_ready() {
                    ended = true;
                    break;
                }
                tokio::task::yield_now().await;
            }
            ended
        };
        s.finish().await;

        let uses = s.get(&format!("/grants/{id}")).await["uses"].clone();
        let calls = s.get(&format!("/grants/{id}/calls")).await;
        let calls = calls.as_array().unwrap();
        assert_eq!(json!(calls.len()), uses, "dropped after {polls} polls");
        assert!(s.writes() - before <= calls.len(), "after {polls} polls");
        charged += calls.len();
        unseen += calls.iter().filter(|c| c["status"].is_null()).count();
        if ended {
            assert_eq!(calls[0]["status"], 201);
            assert!(charged > 1 && unseen > 0, "{charged} {unseen}");
            return;
        }
    }
    panic!("the call never ended");
}

/// An app can drop the call on a thread with no Tokio runtime.
#[test]
fn a_drop_outside_the_runtime_is_logged() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let s = rt.block_on(Slow::at(NOTES));
    let san = s.h.san.clone();
    let token = s.bearer.strip_prefix("Bearer ").unwrap().to_owned();
    let mut call = Box::pin(async move {
        let request = ProxyRequest::new("POST", "/v3/notes");
        san.grant_proxy(&token, "crm", request).await
    });
    rt.block_on(async {
        tokio::select! {
            _ = &mut call => panic!("the call ended"),
            got = tokio::time::timeout(LIMIT, s.got.acquire()) => got.unwrap().unwrap().forget(),
        }
    });

    drop(call);

    rt.block_on(async {
        s.finish().await;
        assert_eq!(s.logged().await["status"], Value::Null);
    });
}

/// Control: a caller that waits gets the reply, and its retries go out.
#[tokio::test]
async fn a_caller_that_waits_keeps_its_retries() {
    let s = Slow::at(NOTES).await;
    s.h.http.reply("POST", NOTES, HttpResponse::new(429, ""));
    s.h.http.reply("POST", NOTES, HttpResponse::new(201, ""));
    s.reply.add_permits(10);

    let retries = [("retries", "9")];
    let uri = "/grant/proxy/crm/v3/notes";
    let (status, _) = send(&s.h, "POST", uri, &s.bearer, &retries, None).await;

    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(s.logged().await["status"], 201);
    assert_eq!((s.writes(), s.uses().await), (2, json!(2)));
}
