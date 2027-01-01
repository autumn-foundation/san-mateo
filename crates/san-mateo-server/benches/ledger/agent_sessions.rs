//! The `agent sessions` workload of the `ledger` bench (ADR 0016).
//!
//! An MCP client starts each session with `initialize`,
//! `notifications/initialized` and `tools/list`. An app often makes a new
//! client for each conversation, so these messages are as frequent as the
//! tool calls. The workload sends them to `POST /grant/mcp` for each of 40
//! agents, then `grant_get` and three `proxy` calls: seven messages for each
//! session.
//!
//! Each agent has its own end user and its own grant, for 1 to 12
//! integrations. An end user has a connection in about 70 % of the
//! integrations of the grant, and some have connections that no longer
//! refresh, connections outside the grant, or many connections in one
//! integration. One agent of three uses a grant narrowed from another.
//!
//! The digest of the grant views is not measured. It has the views of all
//! these grants, of the integrations with no connection, and of a revoked
//! and an expired grant.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use san_mateo::clock::ManualClock;
use san_mateo::service::GrantSpec;
use san_mateo::store::{ApprovalMode, GrantIntegration};
use san_mateo::{Credentials, EndUser, ImportConnection, NarrowSpec, SanMateo, Secret};
use serde_json::{Value, json};

use super::{INTEGRATIONS, PROD, Probe, Profile, Rng, call, digest, key, measure, render};

/// The sessions of the workload, one for each agent.
pub const SESSIONS: usize = 40;
/// The `proxy` calls of each session.
const CALLS: usize = 3;
/// The store reads the connections of an end user one time for `grant_get`
/// and one time for each `proxy` call.
pub const LISTS: u64 = (SESSIONS * (1 + CALLS)) as u64;

/// An agent, with an integration that its end user has connected.
struct Agent {
    token: Secret,
    integration: String,
}

struct Fixture {
    agents: Vec<Agent>,
    note: String,
}

/// Connects `user` in the integration `i`.
async fn connect(san: &SanMateo, user: &str, i: usize, n: usize, works: bool) {
    let made = san
        .import_connection(
            PROD,
            ImportConnection {
                connection_id: Some(format!("session-{user}-{i}-{n}")),
                provider_config_key: key(i),
                credentials: if i.is_multiple_of(2) {
                    Credentials::OAuth2(san_mateo::credentials::OAuth2Credentials {
                        access_token: Secret::new(format!("at-{user}-{n}")),
                        refresh_token: None,
                        expires_at: None,
                        raw: json!({}),
                    })
                } else {
                    Credentials::ApiKey {
                        api_key: Secret::new(format!("key-{user}-{n}")),
                    }
                },
                connection_config: serde_json::Map::new(),
                metadata: serde_json::Map::new(),
                tags: std::collections::BTreeMap::new(),
                end_user: Some(EndUser {
                    id: user.to_owned(),
                    ..EndUser::default()
                }),
                webhook_url_override: None,
            },
        )
        .await
        .unwrap();
    if !works {
        let store = san.store();
        let mut row = store
            .get_connections(PROD, &[made.id])
            .await
            .unwrap()
            .remove(0);
        row.refresh_exhausted = true;
        store.update_connection(&row).await.unwrap().unwrap();
    }
}

/// Seeds the end users, their connections and the grants of the agents.
async fn seed(san: &SanMateo) -> Fixture {
    let mut rng = Rng(0x6167_656e_7473);
    let mut agents = Vec::new();
    let (mut sizes, mut connections, mut narrowed) = (Vec::new(), 0, 0);
    for a in 0..SESSIONS {
        let user = format!("session-user-{a}");
        let size = match rng.below(10) {
            0..2 => 1,
            2..5 => 2 + rng.below(2) as usize,
            5..8 => 4 + rng.below(3) as usize,
            _ => 7 + rng.below(6) as usize,
        };
        let mut picked = BTreeSet::new();
        while picked.len() < size {
            picked.insert(rng.below(INTEGRATIONS as u64) as usize);
        }
        let first = *picked.first().unwrap();
        for i in 0..INTEGRATIONS {
            let in_grant = picked.contains(&i);
            if i == first || (in_grant && rng.chance(70)) || (!in_grant && rng.chance(10)) {
                connect(san, &user, i, 0, true).await;
                connections += 1;
            } else if in_grant && rng.chance(30) {
                connect(san, &user, i, 0, false).await;
                connections += 1;
            }
        }
        // A few end users have many connections in one integration.
        if a % 10 == 3 {
            for n in 1..=30 {
                connect(san, &user, first, n, n % 5 != 0).await;
                connections += 1;
            }
        }
        let root = san
            .create_grant(
                PROD,
                GrantSpec {
                    display_name: format!("session agent {a}"),
                    end_user_id: user,
                    integrations: picked
                        .iter()
                        .map(|i| GrantIntegration::new(key(*i), false))
                        .collect(),
                    expires_in_ms: 86_400_000,
                    max_uses: None,
                    require_purpose: false,
                    approval: ApprovalMode::None,
                    require_dpop: false,
                    dpop_jkt: None,
                },
            )
            .await
            .unwrap();
        let token = if a % 3 == 0 {
            narrowed += 1;
            san.narrow_grant(root.token.expose(), NarrowSpec::default())
                .await
                .unwrap()
                .token
        } else {
            root.token
        };
        sizes.push(size);
        agents.push(Agent {
            token,
            integration: key(first),
        });
    }
    sizes.sort_unstable();
    let note = format!(
        "{SESSIONS} agents, {narrowed} with a narrowed grant; integrations of a grant: median {}, \
         largest {}, all {}; connections of their end users: {connections}",
        sizes[sizes.len() / 2],
        sizes[sizes.len() - 1],
        sizes.iter().sum::<usize>(),
    );
    Fixture { agents, note }
}

/// Sends one MCP message. Returns the reply text.
async fn message(san: &SanMateo, token: &str, body: &Value, status: u16) -> String {
    let req = http::Request::post("/grant/mcp")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2025-06-18")
        .body(axum::body::Body::from(body.to_string()))
        .unwrap();
    let (got, bytes) = call(san, req).await;
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    assert_eq!(got, status, "POST /grant/mcp: {text}");
    text
}

/// The `agent sessions` workload.
async fn sessions(san: &SanMateo, clock: &ManualClock, fx: &Fixture) -> (String, String) {
    let mut text = String::new();
    let mut messages = 0;
    for a in &fx.agents {
        clock.advance(chrono::Duration::seconds(1));
        let token = a.token.expose();
        let hello = json!({
            "jsonrpc": "2.0", "id": 0, "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "ledger", "version": "1.0.0"},
            },
        });
        let ready = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        let list = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}});
        let mut tools = vec![json!({"name": "grant_get", "arguments": {}})];
        for page in 0..CALLS {
            tools.push(json!({"name": "proxy", "arguments": {
                "integration": a.integration, "method": "GET",
                "endpoint": "/contacts", "query": {"page": page.to_string()},
                "goal": "answer the ticket", "intent": "read the contacts",
            }}));
        }
        for (body, status) in [(hello, 200), (ready, 202), (list, 200)] {
            writeln!(text, "{}", message(san, token, &body, status).await).unwrap();
            messages += 1;
        }
        for (n, params) in tools.into_iter().enumerate() {
            let body = json!({
                "jsonrpc": "2.0", "id": n + 2, "method": "tools/call", "params": params,
            });
            let reply = message(san, token, &body, 200).await;
            let v: Value = serde_json::from_str(&reply).unwrap();
            assert_ne!(v["result"]["isError"], true, "a tool failed: {reply}");
            assert!(v["result"].is_object(), "no result: {reply}");
            writeln!(text, "{reply}").unwrap();
            messages += 1;
        }
    }
    (
        digest(text.as_bytes()),
        format!("sessions: {SESSIONS}; messages: {messages}"),
    )
}

/// A digest of `GET /grant` for each agent: live, then with each third grant
/// revoked, then expired. Not measured.
async fn views(san: &SanMateo, clock: &ManualClock, fx: &Fixture) -> String {
    let mut text = String::new();
    for step in 0..3 {
        for (n, a) in fx.agents.iter().enumerate() {
            let req = http::Request::get("/grant")
                .header("authorization", format!("Bearer {}", a.token.expose()))
                .body(axum::body::Body::empty())
                .unwrap();
            let (status, body) = call(san, req).await;
            assert_eq!(status, 200, "GET /grant failed");
            let body = String::from_utf8(body.to_vec()).unwrap();
            writeln!(text, "{body}").unwrap();
            if step == 0 && n % 3 == 0 {
                let v: Value = serde_json::from_str(&body).unwrap();
                let id = v["data"]["id"].as_str().unwrap().parse().unwrap();
                san.revoke_grant(PROD, id).await.unwrap();
            }
        }
        if step == 1 {
            clock.advance(chrono::Duration::days(2));
        }
    }
    digest(text.as_bytes())
}

/// `true` for a list of the connections of an end user, in the SQL text of
/// both stores.
fn is_list(sql: &str) -> bool {
    let t = sql.replace('"', "").to_lowercase();
    t.starts_with("select") && t.contains("from sm_connections") && t.contains("end_user_id = ")
}

/// The calls and the cost of the connection lists.
fn lists(profile: &Profile) -> (u64, u64) {
    profile
        .iter()
        .filter(|(sql, _)| is_list(sql))
        .fold((0, 0), |(calls, cost), (_, s)| {
            (calls + s.calls, cost + s.cost)
        })
}

/// What the workload gives to the report and to the checks.
pub struct Outcome {
    pub report: String,
    /// The connection lists of the sessions.
    pub lists: u64,
}

/// Seeds the agents and measures their sessions.
pub async fn run(probe: &Probe, san: &SanMateo, clock: &ManualClock, unit: &str) -> Outcome {
    let fx = seed(san).await;
    probe.analyze().await;
    let m = measure(probe, san, || sessions(san, clock, &fx)).await;
    let views = views(san, clock, &fx).await;
    let (calls, cost) = lists(&m.profile);
    let mut report = render(
        "workload agent sessions: POST /grant/mcp, 40 sessions x (3 start messages + grant_get \
         + 3 proxy calls)",
        &m,
        unit,
    );
    writeln!(
        report,
        "\nsession fixture: {}\nend-user connection lists: {calls} statements, {cost} {unit}\n\
         digest of GET /grant, live, revoked and expired: {views}\n\n\
         ## plans of the connection lists",
        fx.note
    )
    .unwrap();
    for sql in m.profile.keys().filter(|s| is_list(s)) {
        writeln!(report, "-- {sql}\n{}", probe.plan_of(sql).await).unwrap();
    }
    Outcome {
        report,
        lists: calls,
    }
}
