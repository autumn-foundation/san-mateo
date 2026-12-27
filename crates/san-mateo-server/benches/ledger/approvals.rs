//! The approval workloads of the `ledger` bench (ADR 0050, ADR 0056).
//!
//! A store never deletes an approval request, so an environment keeps each
//! request of the year. The fixture has two requests for each `prod`
//! connection, from up to 200 grants with the approval mode `writes`, in a
//! skewed share. 70 % are used, 10 % are approved and not used, 8 % are
//! denied and 12 % had no decision in time.
//!
//! - `approval inbox`: the approval page of an app polls `GET
//!   /grant-approvals?status=pending`, 60 polls, one each 10 seconds, with
//!   no held call.
//! - `approval flow`: ten held calls, each from the first call to the
//!   provider reply. The agent sends a write (held). The app polls the
//!   pending requests, reads the request and its history, and approves it.
//!   The agent reads the decision and sends the call again. Then the owner
//!   opens the list of all requests one time.

use std::fmt::Write as _;

use san_mateo::clock::{Clock as _, ManualClock};
use san_mateo::service::GrantSpec;
use san_mateo::store::{
    ApprovalMode, ApprovalState, ConnectionFilter, GrantApprovalRow, GrantIntegration,
};
use san_mateo::{SanMateo, Secret};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{PROD, PROD_SECRET, Probe, Profile, Rng, call, digest, key, measure, render};

/// The polls of the `approval inbox` workload.
pub const POLLS: usize = 60;
/// The held calls of the `approval flow` workload.
const HELD: usize = 10;
/// The most grants that hold calls.
const GRANTS: usize = 200;

/// The grants of the fixture: id and token.
struct Fixture {
    grants: Vec<(Uuid, Secret)>,
    note: String,
}

/// Seeds a year of approval requests, for `total` connections.
async fn seed(san: &SanMateo, clock: &ManualClock, total: usize) -> Fixture {
    let mut rng = Rng(0x6170_7072 + total as u64);
    let filter = ConnectionFilter {
        provider_config_key: Some(key(0)),
        ..Default::default()
    };
    let users: Vec<String> = san
        .store()
        .list_connections(PROD, &filter)
        .await
        .unwrap()
        .into_iter()
        .filter(|c| !c.refresh_exhausted)
        .filter_map(|c| c.end_user.map(|u| u.id))
        .take(GRANTS)
        .collect();
    let mut grants = Vec::new();
    for user in users {
        let created = san
            .create_grant(
                PROD,
                GrantSpec {
                    display_name: format!("approval agent of {user}"),
                    end_user_id: user,
                    integrations: vec![GrantIntegration::new(key(0), true)],
                    expires_in_ms: 30 * 86_400_000,
                    max_uses: None,
                    require_purpose: false,
                    approval: ApprovalMode::Writes,
                    require_dpop: false,
                    dpop_jkt: None,
                },
            )
            .await
            .unwrap();
        grants.push((created.grant.id, created.token));
    }
    let rows = total * 2;
    // The newest request ended before the workloads start.
    let end = clock.now() - chrono::Duration::minutes(30);
    let step = chrono::Duration::days(365) / i32::try_from(rows).unwrap();
    let mut counts = [0_usize; 4];
    for n in 0..rows {
        let at = end - step * i32::try_from(rows - n).unwrap();
        let ceiling = rng.below(grants.len() as u64) + 1;
        let grant_id = grants[rng.below(ceiling) as usize].0;
        let id = Uuid::from_u64_pair(rng.next(), rng.next());
        let store = san.store();
        store
            .park_grant_approval(GrantApprovalRow {
                id,
                environment: PROD.to_owned(),
                grant_id,
                integration: key(0),
                method: "POST".to_owned(),
                path: format!("/contacts/{}/notes", rng.below(50)),
                call_hash: format!("{:064x}", rng.next()),
                goal: rng.chance(50).then(|| "answer the ticket".to_owned()),
                intent: None,
                state: ApprovalState::Pending,
                created_at: at,
                expires_at: at + chrono::Duration::minutes(15),
                decided_at: None,
                used_at: None,
            })
            .await
            .unwrap();
        let kind = match rng.below(100) {
            0..70 => 0,
            70..80 => 1,
            80..88 => 2,
            _ => 3,
        };
        counts[kind] += 1;
        if kind == 3 {
            continue;
        }
        let state = if kind == 2 {
            ApprovalState::Denied
        } else {
            ApprovalState::Approved
        };
        let decided = at + chrono::Duration::seconds(5 + rng.below(800) as i64);
        let until = decided + chrono::Duration::minutes(5);
        assert!(
            store
                .decide_grant_approval(PROD, id, state, decided, until)
                .await
                .unwrap()
        );
        if kind == 0 {
            let used = decided + chrono::Duration::seconds(2);
            assert!(store.use_grant_approval(PROD, id, used).await.unwrap());
        }
    }
    let [used, unused, denied, expired] = counts;
    let note = format!(
        "{rows} requests of {} grants in 365 days: used {used}, approved and not used {unused}, \
         denied {denied}, no decision {expired}",
        grants.len()
    );
    Fixture { grants, note }
}

/// Sends one request. Returns the status and the body.
async fn send(
    san: &SanMateo,
    method: &str,
    path: &str,
    token: &str,
    body: Option<Value>,
) -> (u16, Value) {
    let req = http::Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(body.map_or_else(axum::body::Body::empty, |b| {
            axum::body::Body::from(b.to_string())
        }))
        .unwrap();
    let (status, bytes) = call(san, req).await;
    (status, serde_json::from_slice(&bytes).unwrap())
}

/// Reads a path as the app. Fails when the status is not 200.
async fn read(san: &SanMateo, path: &str) -> Value {
    let (status, body) = send(san, "GET", path, PROD_SECRET, None).await;
    assert_eq!(status, 200, "GET {path}: {body}");
    body
}

const INBOX: &str = "/grant-approvals?status=pending";

/// The `approval inbox` workload.
async fn inbox(san: &SanMateo, clock: &ManualClock) -> (String, String) {
    let mut text = String::new();
    let mut found = 0;
    for _ in 0..POLLS {
        clock.advance(chrono::Duration::seconds(10));
        let body = read(san, INBOX).await;
        found += body["data"].as_array().unwrap().len();
        writeln!(text, "{body}").unwrap();
    }
    (
        digest(text.as_bytes()),
        format!("polls: {POLLS}; requests in the replies: {found}"),
    )
}

/// The `approval flow` workload.
async fn flow(san: &SanMateo, clock: &ManualClock, fx: &Fixture) -> (String, String) {
    let mut text = String::new();
    let step = (fx.grants.len() / HELD).max(1);
    let mut held = 0;
    for (n, (_, token)) in fx.grants.iter().step_by(step).take(HELD).enumerate() {
        clock.advance(chrono::Duration::seconds(20));
        let path = format!("/grant/proxy/{}/contacts/{n}/notes", key(0));
        let note = || Some(json!({"text": "hello"}));
        let (status, body) = send(san, "POST", &path, token.expose(), note()).await;
        assert_eq!(status, 403, "the write was not held: {body}");
        let id = body["error"]["approval"]["id"].as_str().unwrap().to_owned();
        let list = read(san, INBOX).await;
        assert_eq!(list["data"][0]["id"], id.as_str(), "the inbox: {list}");
        writeln!(text, "{list}").unwrap();
        for part in ["", "/history"] {
            let body = read(san, &format!("/grant-approvals/{id}{part}")).await;
            writeln!(text, "{body}").unwrap();
        }
        clock.advance(chrono::Duration::seconds(5));
        let approve = format!("/grant-approvals/{id}/approve");
        let (status, body) = send(san, "POST", &approve, PROD_SECRET, None).await;
        assert_eq!(status, 200, "POST {approve}: {body}");
        writeln!(text, "{body}").unwrap();
        let poll = format!("/grant/approvals/{id}");
        let (status, body) = send(san, "GET", &poll, token.expose(), None).await;
        assert_eq!(status, 200, "GET {poll}: {body}");
        writeln!(text, "{body}").unwrap();
        let (status, body) = send(san, "POST", &path, token.expose(), note()).await;
        assert_eq!(status, 200, "the approved write failed: {body}");
        writeln!(text, "{body}").unwrap();
        held += 1;
    }
    let all = read(san, "/grant-approvals").await;
    writeln!(text, "{all}").unwrap();
    (digest(text.as_bytes()), format!("held calls: {held}"))
}

/// A digest of the list for each status and three limits, now and at later
/// times, while live requests end. Not measured.
async fn lists(san: &SanMateo, clock: &ManualClock, fx: &Fixture) -> String {
    let mut text = String::new();
    // Five live requests: two are approved.
    let mut ids = Vec::new();
    for (n, (_, token)) in fx.grants.iter().take(5).enumerate() {
        clock.advance(chrono::Duration::minutes(1));
        let path = format!("/grant/proxy/{}/tasks/{n}", key(0));
        let (_, body) = send(san, "POST", &path, token.expose(), Some(json!({}))).await;
        ids.push(body["error"]["approval"]["id"].as_str().unwrap().to_owned());
    }
    for id in ids.iter().take(2) {
        let approve = format!("/grant-approvals/{id}/approve");
        assert_eq!(send(san, "POST", &approve, PROD_SECRET, None).await.0, 200);
    }
    for _ in 0..7 {
        for status in ["pending", "approved", "denied", "used", "expired"] {
            for limit in [1, 100, 1_000] {
                let path = format!("/grant-approvals?status={status}&limit={limit}");
                writeln!(text, "{path} {}", read(san, &path).await).unwrap();
            }
        }
        for limit in [1, 100, 1_000] {
            let path = format!("/grant-approvals?limit={limit}");
            writeln!(text, "{path} {}", read(san, &path).await).unwrap();
        }
        clock.advance(chrono::Duration::minutes(3));
    }
    digest(text.as_bytes())
}

/// `true` for the statement of `Store::list_grant_approvals`, in the SQL
/// text of both stores.
fn is_list(sql: &str) -> bool {
    let t = sql.replace('"', "").to_lowercase();
    t.starts_with("select")
        && t.contains("from sm_grant_approvals where")
        && t.contains("order by")
        && !t.contains("call_hash = ")
}

/// The calls and the cost of the lists of approval requests.
fn list_cost(profile: &Profile) -> (u64, u64) {
    profile
        .iter()
        .filter(|(sql, _)| is_list(sql))
        .fold((0, 0), |(calls, cost), (_, s)| {
            (calls + s.calls, cost + s.cost)
        })
}

/// What the approval workloads give to the report and to the checks.
pub struct Outcome {
    pub report: String,
    /// The lists of the `approval inbox` workload: statements and cost.
    pub inbox: (u64, u64),
}

/// Seeds the requests and measures the two workloads.
pub async fn run(
    probe: &Probe,
    san: &SanMateo,
    clock: &ManualClock,
    total: usize,
    unit: &str,
) -> Outcome {
    let fx = seed(san, clock, total).await;
    probe.analyze().await;
    let inbox_m = measure(probe, san, || inbox(san, clock)).await;
    let flow_m = measure(probe, san, || flow(san, clock, &fx)).await;
    let lists = lists(san, clock, &fx).await;
    let mut report = format!("approval fixture: {}\n", fx.note);
    let mut plans = std::collections::BTreeSet::new();
    for (title, m) in [
        (
            "workload approval inbox: GET /grant-approvals?status=pending, 60 polls",
            &inbox_m,
        ),
        (
            "workload approval flow: 10 held calls, from the first call to the provider reply",
            &flow_m,
        ),
    ] {
        report.push('\n');
        report.push_str(&render(title, m, unit));
        let (calls, cost) = list_cost(&m.profile);
        writeln!(
            report,
            "\napproval lists: {calls} statements, {cost} {unit}"
        )
        .unwrap();
        for sql in m.profile.keys().filter(|s| is_list(s)) {
            plans.insert(format!("-- {sql}\n{}", probe.plan_of(sql).await));
        }
    }
    writeln!(
        report,
        "\ndigest of the lists of each status, at 7 times: {lists}\n\n\
         ## plans of the approval lists"
    )
    .unwrap();
    for plan in plans {
        writeln!(report, "{plan}").unwrap();
    }
    Outcome {
        report,
        inbox: list_cost(&inbox_m.profile),
    }
}
