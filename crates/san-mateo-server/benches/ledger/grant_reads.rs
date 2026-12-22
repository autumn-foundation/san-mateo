//! The grant workloads of the `ledger` bench.
//!
//! The store never deletes a grant, so an environment keeps each grant of
//! the year. The fixture has two root grants for each `prod` connection.
//! 30 % of the root grants have grants narrowed from them, up to 3 levels
//! deep. The end users are skewed: the largest have many grants, most have
//! one to three. About 15 % of the grants are live at the end.
//!
//! - `grant reads`: `GET /grant/tree` and `GET /grant/runway` with the
//!   token of each of 20 live grants, as an agent sends them. Then
//!   `GET /grants/{id}/tree`, `/runway` and `/fit` with the secret key for
//!   five of them. 55 requests, through the router.
//! - `security events`: `SanMateo::receive_signal` for five end users, as
//!   `POST /ssf/{env}/push` calls it.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use san_mateo::clock::{Clock as _, ManualClock};
use san_mateo::service::{CAEP_SESSION_REVOKED, GrantSpec, SignalIssuer, SignalSubject};
use san_mateo::store::{ApprovalMode, GrantCallRow, GrantIntegration, GrantRow};
use san_mateo::{NarrowSpec, SanMateo, Secret};
use serde_json::json;

use super::{PROD, PROD_SECRET, Profile, Rng, call, digest, key};

#[path = "../../../san-mateo/src/jwt_test_keys.rs"]
mod keys;

/// The transmitter of the security events.
const IDP: &str = "https://idp.example.com";
/// Live root grants whose holders read their tree and their runway.
const HOLDERS: usize = 20;
/// The grants of [`HOLDERS`] that the app reads with its secret key.
const ADMIN: usize = 5;
/// The requests of the `grant reads` workload.
pub const REQUESTS: usize = HOLDERS * 2 + ADMIN * 3;
/// The end users that get a security event.
pub const EVENTS: usize = 5;

const HOUR_MS: u64 = 60 * 60 * 1000;
const DAY_MS: u64 = 24 * HOUR_MS;

/// The signing key of the transmitter, and its settings for `prod`.
pub struct Idp(keys::SigningKey);

impl Idp {
    pub fn new() -> Self {
        Self(keys::SigningKey::p256("idp-1"))
    }

    pub fn issuer(&self) -> SignalIssuer {
        let mut t = SignalIssuer::new(IDP);
        t.jwks = Some(self.0.jwks());
        t.subject = SignalSubject::Opaque;
        t
    }
}

/// A live root grant that the workloads read.
struct Holder {
    token: Secret,
    id: uuid::Uuid,
    end_user: String,
}

/// The grants of the fixture.
pub struct Grants {
    holders: Vec<Holder>,
    /// The facts for the report.
    pub note: String,
}

/// Seeds a year of grants and their call logs, for `total` connections.
pub async fn seed(san: &SanMateo, clock: &ManualClock, total: usize) -> Grants {
    let mut rng = Rng(0x6_7261_6e74 + total as u64);
    let end = clock.now();
    let roots = total * 2;
    let users = (total / 2).max(4) as u64;
    let year = 365 * 86_400;
    let mut by_user: BTreeMap<String, usize> = BTreeMap::new();
    let (mut grants, mut calls, mut live) = (0_usize, 0_usize, 0_usize);
    let mut parents = Vec::new();
    let mut lone = Vec::new();
    for n in 0..roots {
        let at = end - chrono::Duration::seconds((year - year * n / roots) as i64);
        clock.set(at);
        // Two draws: user k has a share of about ln(users / k).
        let ceiling = rng.below(users) + 1;
        let end_user = format!("agent-user-{}", rng.below(ceiling));
        let ttl = match rng.below(10) {
            0..=2 => HOUR_MS,
            3..=5 => DAY_MS,
            6..=8 => 30 * DAY_MS,
            _ => 366 * DAY_MS,
        };
        let root = san
            .create_grant(
                PROD,
                GrantSpec {
                    display_name: format!("agent {n}"),
                    end_user_id: end_user.clone(),
                    integrations: (0..=rng.below(3) as usize)
                        .map(|i| GrantIntegration {
                            key: key(i),
                            write: rng.chance(30),
                        })
                        .collect(),
                    expires_in_ms: ttl,
                    max_uses: rng.chance(40).then_some(5_000),
                    require_purpose: false,
                    approval: ApprovalMode::None,
                    require_dpop: false,
                    dpop_jkt: None,
                },
            )
            .await
            .unwrap();
        let mut tree = vec![root.grant.id];
        if rng.chance(30) {
            // One to three grants below, each under a random one.
            let mut tokens = vec![root.token.clone()];
            for _ in 0..=rng.below(3) {
                let parent = tokens[rng.below(tokens.len() as u64) as usize].clone();
                let child = san
                    .narrow_grant(parent.expose(), NarrowSpec::default())
                    .await
                    .unwrap();
                tokens.push(child.token);
                tree.push(child.grant.id);
            }
        }
        grants += tree.len();
        *by_user.entry(end_user.clone()).or_default() += tree.len();
        let revoked = rng.chance(20);
        if revoked {
            san.store()
                .revoke_grant(PROD, root.grant.id, at + chrono::Duration::minutes(30))
                .await
                .unwrap();
        }
        let alive = !revoked && root.grant.expires_at > end + chrono::Duration::hours(1);
        if alive {
            live += tree.len();
            let holder = Holder {
                token: root.token,
                id: root.grant.id,
                end_user,
            };
            if tree.len() > 1 {
                parents.push((holder, tree, at));
            } else {
                lone.push((holder, tree, at));
            }
        } else {
            // A finished session made a few calls.
            for id in tree {
                for c in 0..rng.below(4) {
                    log_call(san, &mut rng, id, at + chrono::Duration::minutes(c as i64)).await;
                    calls += 1;
                }
            }
        }
    }
    // The holders: half with grants below, half with none.
    let pick = |mut all: Vec<_>, n: usize| {
        let step = (all.len() / n).max(1);
        let mut i = 0;
        all.retain(|_| {
            i += 1;
            (i - 1) % step == 0
        });
        all.truncate(n);
        all
    };
    let mut holders = Vec::new();
    let picked = pick(parents, HOLDERS / 2)
        .into_iter()
        .chain(pick(lone, HOLDERS / 2));
    for (holder, tree, at) in picked {
        // 40 calls for each grant, from its start to now, at most a week.
        let from = at.max(end - chrono::Duration::days(7));
        let step = (end - from) / 41;
        for id in tree {
            for c in 1..=40 {
                log_call(san, &mut rng, id, from + step * c).await;
                calls += 1;
            }
        }
        holders.push(holder);
    }
    clock.set(end);
    let mut sizes: Vec<usize> = by_user.values().copied().collect();
    sizes.sort_unstable();
    let note = format!(
        "prod grants {grants} ({roots} root, {live} live) of {} end users \
         (grants for each: median {}, largest {}); call log {calls}",
        sizes.len(),
        sizes[sizes.len() / 2],
        sizes[sizes.len() - 1],
    );
    Grants { holders, note }
}

async fn log_call(
    san: &SanMateo,
    rng: &mut Rng,
    grant_id: uuid::Uuid,
    at: chrono::DateTime<chrono::Utc>,
) {
    let refused = rng.chance(5);
    san.store()
        .insert_grant_call(GrantCallRow {
            id: uuid::Uuid::from_u64_pair(rng.next(), rng.next()),
            environment: PROD.to_owned(),
            grant_id,
            integration: key(0),
            connection_id: rng.chance(90).then(|| "acct-000001".to_owned()),
            method: if rng.chance(20) { "POST" } else { "GET" }.to_owned(),
            path: "/contacts".to_owned(),
            status: (!refused).then_some(200),
            verdict: if refused {
                san_mateo::policy::GRANT_EXPIRED
            } else {
                san_mateo::policy::GRANT_ALLOW
            },
            at,
            goal: None,
            intent: None,
        })
        .await
        .unwrap();
}

/// The `grant reads` workload.
pub async fn reads(san: &SanMateo, grants: &Grants) -> (String, String) {
    let mut all = Vec::new();
    let mut requests = Vec::new();
    for h in &grants.holders {
        for path in ["/grant/tree", "/grant/runway"] {
            requests.push((path.to_owned(), h.token.expose().to_owned()));
        }
    }
    for h in grants.holders.iter().step_by(HOLDERS / ADMIN).take(ADMIN) {
        for part in ["tree", "runway", "fit"] {
            requests.push((format!("/grants/{}/{part}", h.id), PROD_SECRET.to_owned()));
        }
    }
    let n = requests.len();
    for (path, token) in requests {
        let req = http::Request::get(&path)
            .header("authorization", format!("Bearer {token}"))
            .body(axum::body::Body::empty())
            .unwrap();
        let (status, body) = call(san, req).await;
        assert_eq!(status, 200, "GET {path} failed");
        all.extend_from_slice(&body);
    }
    (digest(&all), format!("requests: {n}"))
}

/// The `security events` workload: the session of an end user ended.
pub async fn events(
    san: &SanMateo,
    clock: &ManualClock,
    idp: &Idp,
    grants: &Grants,
) -> (String, String) {
    let mut text = String::new();
    let mut sent = 0;
    for h in grants.holders.iter().step_by(HOLDERS / EVENTS).take(EVENTS) {
        let token = idp.0.sign(
            &json!({"typ": "secevent+jwt"}),
            &json!({
                "iss": IDP,
                "aud": san.signal_push_url(PROD),
                "iat": clock.now().timestamp(),
                "jti": format!("set-{sent}"),
                "sub_id": {"format": "opaque", "id": h.end_user},
                "events": {CAEP_SESSION_REVOKED: {}},
            }),
        );
        let out = san
            .receive_signal(PROD, None, &token)
            .await
            .unwrap()
            .unwrap();
        writeln!(text, "{out:?}").unwrap();
        sent += 1;
    }
    (digest(text.as_bytes()), format!("events: {sent}"))
}

/// A digest of all grants of `prod`, in list order.
pub async fn state(san: &SanMateo) -> String {
    let rows: Vec<GrantRow> = san.store().list_grants(PROD).await.unwrap();
    digest(format!("{rows:?}").as_bytes())
}

/// Counts the reads of all grants of an environment in a profile, in the
/// SQL text of both stores.
pub fn environment_lists(profile: &Profile) -> u64 {
    profile
        .iter()
        .filter(|(sql, _)| {
            let t = sql.replace('"', "").to_lowercase();
            t.starts_with("select")
                && t.contains("from sm_grants where")
                && t.contains("order by")
                && !t.contains("end_user_id = ")
        })
        .map(|(_, s)| s.calls)
        .sum()
}
