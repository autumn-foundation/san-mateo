//! The `sync pause` and `sync start` workloads of the `ledger` bench.
//!
//! A provider has an outage. The operator pauses the syncs of the
//! integration for all its connections (`POST /sync/pause` with no
//! `connection_id`), and starts them again after it (`POST /sync/start`).
//! The integration is the largest one, with three syncs. About 10 % of the
//! manual syncs have no state yet, and about 5 % of the syncs are paused
//! before.

use std::fmt::Write as _;

use san_mateo::SanMateo;
use serde_json::json;

use super::{PROD, PROD_SECRET, Probe, Profile, SYNCS, call, digest, key, measure, render};

/// Sends one request for all connections and all syncs of `app-00`.
async fn send(san: &SanMateo, path: &str) -> (String, String) {
    let body = json!({"provider_config_key": key(0), "syncs": []});
    let req = http::Request::post(path)
        .header("authorization", format!("Bearer {PROD_SECRET}"))
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body.to_string()))
        .unwrap();
    let (status, bytes) = call(san, req).await;
    assert_eq!(status, 200, "POST {path} failed");
    (digest(&bytes), format!("POST {path}"))
}

/// A digest of each field of each sync state of `app-00`, with the counts
/// of the states and of the paused ones. Not measured.
async fn state(san: &SanMateo) -> (String, usize, usize) {
    let mut lines = Vec::new();
    let mut paused = 0;
    for (name, _, _) in SYNCS {
        let states = san
            .store()
            .list_integration_sync_states(PROD, &key(0), name)
            .await
            .unwrap();
        for s in states {
            paused += usize::from(s.paused);
            lines.push(format!("{s:?}"));
        }
    }
    lines.sort_unstable();
    (digest(lines.join("\n").as_bytes()), lines.len(), paused)
}

/// The writes of sync states: statements and cost.
fn writes(profile: &Profile) -> (u64, u64) {
    profile
        .iter()
        .filter(|(sql, _)| {
            sql.trim_start()
                .to_lowercase()
                .starts_with("insert into sm_sync_states")
        })
        .fold((0, 0), |(calls, cost), (_, s)| {
            (calls + s.calls, cost + s.cost)
        })
}

/// What the workloads give to the report and to the checks.
pub struct Outcome {
    pub report: String,
    /// The writes of sync states of the two requests: statements and cost.
    pub writes: (u64, u64),
    /// The sync states of the integration.
    pub states: usize,
}

/// Measures the two requests.
pub async fn run(probe: &Probe, san: &SanMateo, unit: &str) -> Outcome {
    probe.analyze().await;
    let before = state(san).await;
    let pause_m = measure(probe, san, || send(san, "/sync/pause")).await;
    let paused = state(san).await;
    assert_eq!(paused.1, paused.2, "a sync is not paused");
    let start_m = measure(probe, san, || send(san, "/sync/start")).await;
    let started = state(san).await;
    assert_eq!(started.2, 0, "a sync is still paused");
    let mut report = String::new();
    let mut total = (0, 0);
    for (title, m) in [
        ("workload sync pause: POST /sync/pause for app-00", &pause_m),
        ("workload sync start: POST /sync/start for app-00", &start_m),
    ] {
        report.push('\n');
        report.push_str(&render(title, m, unit));
        let (calls, cost) = writes(&m.profile);
        writeln!(
            report,
            "\nsync state writes: {calls} statements, {cost} {unit}"
        )
        .unwrap();
        total = (total.0 + calls, total.1 + cost);
    }
    for (name, (digest, states, paused)) in [
        ("before", &before),
        ("after the pause", &paused),
        ("after the start", &started),
    ] {
        writeln!(
            report,
            "sync state digest {name}: {digest} ({states} states, {paused} paused)"
        )
        .unwrap();
    }
    Outcome {
        report,
        writes: total,
        states: started.1,
    }
}
