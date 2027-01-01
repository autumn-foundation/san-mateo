//! Workload identity and token exchange (ADR 0048): discovery, the JWT
//! bearer grant with a workload assertion, RFC 8693 token exchange of a
//! grant token with a workload actor, each check of the assertion, replay,
//! and the actor that the owner and the holder see.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

#[path = "../src/jwt_test_keys.rs"]
mod keys;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use keys::SigningKey;
use san_mateo::clock::{ManualClock, SeqEntropy};
use san_mateo::functions::Registry;
use san_mateo::provider::Catalog;
use san_mateo::proxy::ProxySettings;
use san_mateo::service::{
    ACCESS_TOKEN_TYPE, EnvironmentConfig, JWT_BEARER_GRANT, JWT_TOKEN_TYPE, SanMateo,
    TOKEN_EXCHANGE_GRANT, TrustedWorkload,
};
use san_mateo::store::{ApprovalMode, GrantIntegration, MemoryStore};
use san_mateo::transport::{HttpResponse, MemoryTransport};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const SPIRE: &str = "https://spire.example.org";
const SPIRE_KEYS: &str = "https://spire.example.org/keys";
const CI: &str = "https://token.ci.example.com";
const DEV: &str = "https://sm.example.com/oauth2/dev";
const WL: &str = "https://sm.example.com/oauth2/wl";
const GRANT_MCP: &str = "https://sm.example.com/grant/mcp";
const MCP: &str = "https://sm.example.com/mcp";
const PLANNER: &str = "spiffe://example.org/ns/agents/sa/planner";
const CODER: &str = "spiffe://example.org/ns/agents/sa/coder";
const NOTES: &str = "https://api.crm.example.com/v3/notes";
const AUTH: &str = "sk_test_dev_0123456789";
const AP: &str = "https://sm.example.com/oauth2/ap";
const AP_KEY: &str = "sk_test_ap_0123456789";
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

struct Fixture {
    h: Harness,
    spire: SigningKey,
    ci: SigningKey,
    jti: std::sync::atomic::AtomicU32,
}

fn gi(key: &str, write: bool) -> GrantIntegration {
    GrantIntegration::new(key, write)
}

/// `dev` has a login page and trusts two workload issuers:
/// - SPIRE, by `jwks_uri`, in the trust domain `example.org`: read on
///   `crm`, write on `zen`, 30 minute tokens, the fixed end user `user-1`,
///   single use;
/// - a CI token service, inline keys, no trust domain, `/mcp` scopes and
///   write on `crm`, the `sub` as the end user after `ci:`, not single use.
///
/// `wl` has no login page and trusts only SPIRE. `prod` has no token
/// endpoint.
async fn fixture() -> Fixture {
    let spire = SigningKey::p256("spire-1");
    let ci = SigningKey::rsa("ci-1");
    let http = MemoryTransport::new();
    http.reply("POST", HOOK, HttpResponse::new(200, ""));
    http.reply("GET", SPIRE_KEYS, HttpResponse::json(200, &spire.jwks()));

    let mut by_uri = TrustedWorkload::new(SPIRE);
    by_uri.jwks_uri = Some(SPIRE_KEYS.to_owned());
    by_uri.trust_domain = Some("example.org".to_owned());
    by_uri.integrations = vec![gi("crm", false), gi("zen", true)];
    by_uri.end_user_id = Some("user-1".to_owned());
    by_uri.expires_in_ms = 30 * 60 * 1000;

    let mut inline = TrustedWorkload::new(CI);
    inline.jwks = Some(ci.jwks());
    inline.mcp_scopes = vec![
        "environment:mcp".to_owned(),
        "environment:connections:list".to_owned(),
    ];
    inline.integrations = vec![gi("crm", true)];
    "ci:".clone_into(&mut inline.end_user_prefix);
    inline.single_use = false;
    inline.max_uses = Some(3);

    let mut dev = EnvironmentConfig::new("dev", SECRET);
    dev.webhooks = webhooks();
    dev.oauth_login_url = Some(LOGIN.to_owned());
    dev.trusted_workloads = vec![by_uri.clone(), inline];

    let mut ap = EnvironmentConfig::new("ap", AP_KEY);
    let mut held = by_uri.clone();
    held.approval = ApprovalMode::Writes;
    ap.trusted_workloads = vec![held];

    let mut wl = EnvironmentConfig::new("wl", "sk_test_wl_0123456789");
    wl.trusted_workloads = vec![by_uri];

    let clock = Arc::new(ManualClock::new(start()));
    let memory = Arc::new(MemoryStore::new());
    let san = SanMateo::builder()
        .server_url(SERVER)
        .environment(dev)
        .environment(wl)
        .environment(ap)
        .environment(EnvironmentConfig::new("prod", PROD_SECRET))
        .catalog(Catalog::from_yaml_str(CATALOG).unwrap())
        .store(memory.clone())
        .key_ring(keys())
        .transport(Arc::new(http.clone()))
        .clock(clock.clone())
        .entropy(Arc::new(SeqEntropy::default()))
        .proxy_settings(ProxySettings::default())
        .registry(Registry::new())
        .build()
        .unwrap();
    let h = Harness {
        san,
        http,
        clock,
        store: memory,
        keys: keys(),
    };
    add_integrations(&h).await;
    for (env, key) in [("wl", "crm"), ("wl", "zen"), ("ap", "crm"), ("ap", "zen")] {
        h.san
            .create_integration(
                env,
                san_mateo::service::NewIntegration {
                    unique_key: key.to_owned(),
                    provider: key.to_owned(),
                    client_id: Some("id".to_owned()),
                    client_secret: Some(san_mateo::Secret::new("secret")),
                    ..san_mateo::service::NewIntegration::default()
                },
            )
            .await
            .unwrap();
    }
    Fixture {
        h,
        spire,
        ci,
        jti: std::sync::atomic::AtomicU32::new(0),
    }
}

impl Fixture {
    fn now_s(&self) -> i64 {
        now(&self.h).timestamp()
    }

    fn jti(&self) -> String {
        let n = self.jti.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        format!("jti-{n}")
    }

    /// The claims of a good SPIRE JWT-SVID of `sub` for `aud`.
    fn svid_claims(&self, sub: &str, aud: &str) -> Value {
        let now = self.now_s();
        json!({
            "iss": SPIRE,
            "sub": sub,
            "aud": [aud],
            "jti": self.jti(),
            "iat": now,
            "exp": now + 300,
        })
    }

    fn svid(&self, sub: &str, aud: &str) -> String {
        self.sign_spire(&self.svid_claims(sub, aud))
    }

    fn sign_spire(&self, claims: &Value) -> String {
        self.spire.sign(&json!({"typ": "JWT"}), claims)
    }

    /// A CI token with no `jti` and no `typ`.
    fn ci_token(&self, sub: &str, aud: &str) -> String {
        let now = self.now_s();
        self.ci.sign(
            &json!({}),
            &json!({"iss": CI, "sub": sub, "aud": aud, "iat": now, "exp": now + 300}),
        )
    }
}

async fn http(
    h: &Harness,
    method: &str,
    uri: &str,
    auth: Option<&str>,
    body: &str,
) -> (StatusCode, Value) {
    let app = san_mateo::api::router(h.san.clone());
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(token) = auth {
        req = req.header("authorization", format!("Bearer {token}"));
    }
    if body.starts_with('{') {
        req = req.header("content-type", "application/json");
    } else if !body.is_empty() {
        req = req.header("content-type", "application/x-www-form-urlencoded");
    }
    let res = app
        .oneshot(req.body(Body::from(body.to_owned())).unwrap())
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

fn form(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

async fn token(f: &Fixture, env: &str, pairs: &[(&str, &str)]) -> (StatusCode, Value) {
    http(
        &f.h,
        "POST",
        &format!("/oauth2/{env}/token"),
        None,
        &form(pairs),
    )
    .await
}

/// A JWT bearer request with a workload assertion.
async fn bearer(
    f: &Fixture,
    env: &str,
    assertion: &str,
    extra: &[(&str, &str)],
) -> (StatusCode, Value) {
    let mut pairs = vec![("grant_type", JWT_BEARER_GRANT), ("assertion", assertion)];
    pairs.extend_from_slice(extra);
    token(f, env, &pairs).await
}

/// A token exchange of a grant token, with an optional actor.
async fn exchange(
    f: &Fixture,
    env: &str,
    subject: &str,
    actor: Option<&str>,
    extra: &[(&str, &str)],
) -> (StatusCode, Value) {
    let mut pairs = vec![
        ("grant_type", TOKEN_EXCHANGE_GRANT),
        ("subject_token", subject),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
    ];
    if let Some(a) = actor {
        pairs.push(("actor_token", a));
        pairs.push(("actor_token_type", JWT_TOKEN_TYPE));
    }
    pairs.extend_from_slice(extra);
    token(f, env, &pairs).await
}

fn error_of(reply: &(StatusCode, Value)) -> (&str, &str) {
    assert_eq!(reply.0, StatusCode::BAD_REQUEST, "{}", reply.1);
    (
        reply.1["error"].as_str().unwrap_or_default(),
        reply.1["error_description"].as_str().unwrap_or_default(),
    )
}

/// A root grant over the API: write on `crm` and `zen` for `user-1`.
async fn parent_grant(f: &Fixture) -> (String, String) {
    let body = json!({
        "display_name": "orchestrator",
        "end_user_id": "user-1",
        "integrations": [{"key": "crm", "write": true}, {"key": "zen", "write": true}],
        "expires_in_ms": DAY_MS,
        "max_uses": 10,
    })
    .to_string();
    let (status, v) = http(&f.h, "POST", "/grants", Some(AUTH), &body).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    // A later child sorts after its parent in the list.
    f.h.clock.advance(chrono::Duration::seconds(1));
    (
        v["data"]["id"].as_str().unwrap().to_owned(),
        v["data"]["token"].as_str().unwrap().to_owned(),
    )
}

async fn owner_view(f: &Fixture, env_key: &str, id: &str) -> Value {
    let (status, v) = http(&f.h, "GET", &format!("/grants/{id}"), Some(env_key), "").await;
    assert_eq!(status, StatusCode::OK, "{v}");
    v["data"].clone()
}

#[tokio::test]
async fn metadata_lists_token_exchange_and_the_workload_grant() {
    let f = fixture().await;
    let (status, dev) = http(
        &f.h,
        "GET",
        "/.well-known/oauth-authorization-server/oauth2/dev",
        None,
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        dev["grant_types_supported"],
        json!([
            "authorization_code",
            "refresh_token",
            JWT_BEARER_GRANT,
            TOKEN_EXCHANGE_GRANT
        ])
    );
    assert_eq!(
        dev["token_endpoint_auth_methods_supported"],
        json!(["none"])
    );
    assert!(dev.get("authorization_grant_profiles_supported").is_none());

    // Only a trusted workload: a token endpoint with no authorize endpoint.
    let (status, wl) = http(
        &f.h,
        "GET",
        "/.well-known/oauth-authorization-server/oauth2/wl",
        None,
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(wl["issuer"], json!(WL));
    assert_eq!(
        wl["grant_types_supported"],
        json!([JWT_BEARER_GRANT, TOKEN_EXCHANGE_GRANT])
    );
    assert!(wl.get("authorization_endpoint").is_none());

    let (status, _) = http(
        &f.h,
        "GET",
        "/.well-known/oauth-authorization-server/oauth2/prod",
        None,
        "",
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_workload_assertion_gives_a_root_grant_that_the_workload_holds() {
    let f = fixture().await;
    connect_crm(&f.h, "at-1", None, None).await;
    f.h.http
        .reply("GET", NOTES, HttpResponse::json(200, &json!([])));

    let svid = f.svid(PLANNER, DEV);
    let r = bearer(&f, "dev", &svid, &[("resource", GRANT_MCP)]).await;
    assert_eq!(r.0, StatusCode::OK, "{}", r.1);
    let t = &r.1;
    assert_eq!(t["token_type"], json!("Bearer"));
    assert_eq!(t["expires_in"], json!(30 * 60));
    assert_eq!(
        t["scope"],
        json!("integration:crm:read integration:zen:write")
    );
    assert!(t.get("refresh_token").is_none());
    assert!(t.get("issued_token_type").is_none(), "not a token exchange");
    let grant = t["access_token"].as_str().unwrap();
    assert!(grant.starts_with("smg_"));

    // The holder reaches the connection of the fixed end user.
    let (status, _) = http(&f.h, "GET", "/grant/proxy/crm/v3/notes", Some(grant), "").await;
    assert_eq!(status, StatusCode::OK);

    // The owner sees the workload as the actor.
    let (_, list) = http(&f.h, "GET", "/grants", Some(AUTH), "").await;
    let row = &list["data"][0];
    assert_eq!(row["end_user_id"], json!("user-1"));
    assert_eq!(row["display_name"], json!(PLANNER));
    assert_eq!(row["actor"], json!({"issuer": SPIRE, "subject": PLANNER}));

    // A single-use issuer: the same assertion fails the second time.
    let again = bearer(&f, "dev", &svid, &[("resource", GRANT_MCP)]).await;
    assert_eq!(
        error_of(&again),
        ("invalid_grant", "workload: the assertion was used before")
    );
}

#[tokio::test]
async fn a_reusable_workload_token_gives_a_grant_and_an_api_key() {
    let f = fixture().await;
    let ci = f.ci_token("repo:acme/app", DEV);
    // The token endpoint is an accepted audience too.
    let at_endpoint = f.ci_token("repo:acme/app", &format!("{DEV}/token"));
    for assertion in [&ci, &ci, &at_endpoint] {
        let r = bearer(&f, "dev", assertion, &[("resource", GRANT_MCP)]).await;
        assert_eq!(r.0, StatusCode::OK, "{}", r.1);
        assert_eq!(r.1["scope"], json!("integration:crm:write"));
    }
    let (_, list) = http(&f.h, "GET", "/grants", Some(AUTH), "").await;
    let rows = list["data"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["end_user_id"], json!("ci:repo:acme/app"));
    assert_eq!(rows[0]["max_uses"], json!(3));

    // The scope parameter narrows the trust for `/mcp`.
    let r = bearer(
        &f,
        "dev",
        &ci,
        &[
            ("resource", MCP),
            ("scope", "environment:mcp environment:connections:write"),
        ],
    )
    .await;
    assert_eq!(r.0, StatusCode::OK, "{}", r.1);
    assert_eq!(r.1["scope"], json!("environment:mcp"));
    assert!(r.1["access_token"].as_str().unwrap().starts_with("smk_"));

    // SPIRE gives no `/mcp` access.
    let r = bearer(&f, "dev", &f.svid(PLANNER, DEV), &[("resource", MCP)]).await;
    assert_eq!(error_of(&r).0, "access_denied");
}

/// `base` with the keys of `patch`. A null value removes the key.
fn with(mut base: Value, patch: &Value) -> Value {
    for (k, v) in patch.as_object().unwrap() {
        if v.is_null() {
            base.as_object_mut().unwrap().remove(k);
        } else {
            base[k] = v.clone();
        }
    }
    base
}

#[tokio::test]
async fn each_check_of_a_workload_assertion_is_enforced() {
    let f = fixture().await;
    let (_, parent) = parent_grant(&f).await;
    let now = f.now_s();
    let other_key = SigningKey::p256("spire-1");
    let cases: Vec<(String, &str)> = vec![
        (
            f.sign_spire(&with(
                f.svid_claims(PLANNER, DEV),
                &json!({"aud": "https://other.example.com"}),
            )),
            "the audience is not this server",
        ),
        (
            f.sign_spire(&with(
                f.svid_claims(PLANNER, DEV),
                &json!({"aud": GRANT_MCP}),
            )),
            "the audience is not this server",
        ),
        (
            f.svid("spiffe://evil.org/ns/agents/sa/planner", DEV),
            "the subject is not a trusted workload",
        ),
        (
            f.svid("spiffe://example.org", DEV),
            "the subject is not a trusted workload",
        ),
        (
            f.sign_spire(&with(f.svid_claims(PLANNER, DEV), &json!({"exp": now - 1}))),
            "the assertion is expired",
        ),
        (
            f.sign_spire(&with(
                f.svid_claims(PLANNER, DEV),
                &json!({"iat": now + 120}),
            )),
            "the assertion is issued in the future",
        ),
        (
            f.sign_spire(&with(
                f.svid_claims(PLANNER, DEV),
                &json!({"exp": now + 3600}),
            )),
            "the assertion lives too long",
        ),
        (
            f.sign_spire(&with(f.svid_claims(PLANNER, DEV), &json!({"jti": null}))),
            "the assertion needs a jti",
        ),
        (
            f.sign_spire(&with(f.svid_claims(PLANNER, DEV), &json!({"sub": null}))),
            "the assertion needs sub and exp",
        ),
        (
            f.sign_spire(&with(
                f.svid_claims(PLANNER, DEV),
                &json!({"cnf": {"jkt": "x"}}),
            )),
            "a sender-constrained assertion is not supported",
        ),
        (
            f.sign_spire(&with(
                f.svid_claims(PLANNER, DEV),
                &json!({"iss": "https://unknown.example.com"}),
            )),
            "the issuer, the type or the signature is not valid",
        ),
        (
            f.spire.sign(
                &json!({"typ": "oauth-id-jag+jwt"}),
                &f.svid_claims(PLANNER, DEV),
            ),
            "the issuer, the type or the signature is not valid",
        ),
        (
            f.spire
                .sign(&json!({"typ": "at+jwt"}), &f.svid_claims(PLANNER, DEV)),
            "the issuer, the type or the signature is not valid",
        ),
        (
            other_key.sign(&json!({}), &f.svid_claims(PLANNER, DEV)),
            "the issuer, the type or the signature is not valid",
        ),
        ("not-a-jwt".to_owned(), "the assertion is not a valid JWT"),
    ];
    for (actor, why) in &cases {
        let r = exchange(&f, "dev", &parent, Some(actor), &[]).await;
        assert_eq!(
            error_of(&r),
            ("invalid_request", format!("actor_token: {why}").as_str()),
            "{why}"
        );
    }
    // The same checks on the JWT bearer grant are `invalid_grant`.
    let r = bearer(&f, "dev", &cases[0].0, &[("resource", GRANT_MCP)]).await;
    assert_eq!(
        error_of(&r),
        ("invalid_grant", "workload: the audience is not this server")
    );
    // A refused actor creates no grant and spends no `jti`.
    let (_, list) = http(&f.h, "GET", "/grants", Some(AUTH), "").await;
    assert_eq!(list["data"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn a_token_exchange_gives_a_child_grant_that_the_actor_holds() {
    let f = fixture().await;
    connect_crm(&f.h, "at-1", None, None).await;
    f.h.http
        .reply("GET", NOTES, HttpResponse::json(200, &json!([])));
    f.h.http
        .reply("POST", NOTES, HttpResponse::json(201, &json!({})));
    let (parent_id, parent) = parent_grant(&f).await;

    let actor = f.svid(CODER, DEV);
    let r = exchange(&f, "dev", &parent, Some(&actor), &[("resource", GRANT_MCP)]).await;
    assert_eq!(r.0, StatusCode::OK, "{}", r.1);
    let t = &r.1;
    assert_eq!(t["issued_token_type"], json!(ACCESS_TOKEN_TYPE));
    assert_eq!(t["token_type"], json!("Bearer"));
    // The actor trust gives read on crm: the parent write is cut.
    assert_eq!(
        t["scope"],
        json!("integration:crm:read integration:zen:write")
    );
    assert_eq!(
        t["expires_in"],
        json!(30 * 60),
        "the life of the actor trust"
    );
    let child = t["access_token"].as_str().unwrap();

    let (status, _) = http(&f.h, "GET", "/grant/proxy/crm/v3/notes", Some(child), "").await;
    assert_eq!(status, StatusCode::OK);
    let (status, v) = http(&f.h, "POST", "/grant/proxy/crm/v3/notes", Some(child), "{}").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{v}");
    // The parent still writes.
    let (status, _) = http(
        &f.h,
        "POST",
        "/grant/proxy/crm/v3/notes",
        Some(&parent),
        "{}",
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // The owner sees the child under the parent, with its actor.
    let (_, list) = http(&f.h, "GET", "/grants", Some(AUTH), "").await;
    let rows = list["data"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    let child_row = &rows[1];
    assert_eq!(child_row["parent_id"], json!(parent_id));
    assert_eq!(child_row["end_user_id"], json!("user-1"));
    assert_eq!(child_row["display_name"], json!(CODER));
    assert_eq!(
        child_row["actor"],
        json!({"issuer": SPIRE, "subject": CODER})
    );
    assert!(rows[0]["actor"].is_null(), "the parent has no actor");
    // The child gets the calls that the parent had left at the exchange.
    assert_eq!(child_row["max_uses"], json!(10));
    let id = child_row["id"].as_str().unwrap();
    assert_eq!(
        owner_view(&f, AUTH, id).await["actor"]["subject"],
        json!(CODER)
    );
    let (status, tree) = http(
        &f.h,
        "GET",
        &format!("/grants/{parent_id}/tree"),
        Some(AUTH),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tree}");
    assert_eq!(tree["data"]["nodes"][1]["actor"]["subject"], json!(CODER));

    // A revoked parent stops the child at once.
    let (status, _) = http(
        &f.h,
        "DELETE",
        &format!("/grants/{parent_id}"),
        Some(AUTH),
        "",
    )
    .await;
    assert!(status.is_success());
    let (status, v) = http(&f.h, "GET", "/grant/proxy/crm/v3/notes", Some(child), "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(v["error"]["code"], json!("grant_revoked"));
    // And it cannot be exchanged again.
    let r = exchange(&f, "dev", &parent, Some(&f.svid(CODER, DEV)), &[]).await;
    assert_eq!(
        error_of(&r),
        ("invalid_request", "the subject grant is revoked or expired")
    );
}

#[tokio::test]
async fn a_scope_narrows_an_exchange_and_never_widens_it() {
    let f = fixture().await;
    let (_, parent) = parent_grant(&f).await;
    let r = exchange(
        &f,
        "dev",
        &parent,
        Some(&f.svid(CODER, DEV)),
        &[(
            "scope",
            "integration:zen:read integration:crm:write integration:keyed:write",
        )],
    )
    .await;
    assert_eq!(r.0, StatusCode::OK, "{}", r.1);
    assert_eq!(
        r.1["scope"],
        json!("integration:zen:read integration:crm:read")
    );

    let r = exchange(
        &f,
        "dev",
        &parent,
        Some(&f.svid(CODER, DEV)),
        &[("scope", "integration:keyed:read")],
    )
    .await;
    assert_eq!(error_of(&r).0, "invalid_scope");

    // The CI issuer trusts only crm: with no scope, zen is dropped.
    let r = exchange(&f, "dev", &parent, Some(&f.ci_token("job-1", DEV)), &[]).await;
    assert_eq!(r.0, StatusCode::OK, "{}", r.1);
    assert_eq!(r.1["scope"], json!("integration:crm:write"));
}

#[tokio::test]
async fn an_exchange_with_no_actor_narrows_for_the_same_holder() {
    let f = fixture().await;
    let (_, parent) = parent_grant(&f).await;
    let r = exchange(
        &f,
        "dev",
        &parent,
        None,
        &[("scope", "integration:crm:read")],
    )
    .await;
    assert_eq!(r.0, StatusCode::OK, "{}", r.1);
    assert_eq!(r.1["scope"], json!("integration:crm:read"));
    assert_eq!(r.1["expires_in"], json!(60 * 60), "the default life");
    let (_, list) = http(&f.h, "GET", "/grants", Some(AUTH), "").await;
    let child = &list["data"][1];
    assert!(child["actor"].is_null(), "no proof, no actor");
    assert_eq!(child["display_name"], json!("orchestrator"));

    // A child can be exchanged again, within the depth limit.
    let grandchild = r.1["access_token"].as_str().unwrap();
    let r = exchange(&f, "dev", grandchild, Some(&f.svid(CODER, DEV)), &[]).await;
    assert_eq!(r.0, StatusCode::OK, "{}", r.1);
    assert_eq!(r.1["scope"], json!("integration:crm:read"));
}

#[tokio::test]
async fn a_decoy_subject_looks_unknown_and_alerts() {
    let f = fixture().await;
    let spec = san_mateo::DecoySpec {
        display_name: "decoy".to_owned(),
        end_user_id: "user-1".to_owned(),
        expires_in_ms: DAY_MS,
    };
    let d = f.h.san.create_decoy_grant("dev", spec).await.unwrap();
    let unknown = format!("smg_{}", "0".repeat(64));
    // The token endpoint of another environment alerts too.
    for env in ["dev", "wl"] {
        let real = exchange(&f, env, d.token.expose(), None, &[]).await;
        let fake = exchange(&f, env, &unknown, None, &[]).await;
        assert_eq!(real, fake, "{env}");
        assert_eq!(
            error_of(&real),
            ("invalid_request", "subject_token is not valid")
        );
    }
    f.h.san.flush().await;
    assert_eq!(webhooks_sent(&f.h).len(), 1);
    let log = f.h.san.grant_calls("dev", d.grant.id, 10).await.unwrap();
    let mut paths: Vec<&str> = log.iter().map(|c| c.path.as_str()).collect();
    paths.sort_unstable();
    assert_eq!(paths, ["/oauth2/dev/token", "/oauth2/wl/token"]);
}

#[tokio::test]
async fn bad_exchange_requests_are_refused() {
    let f = fixture().await;
    let (_, parent) = parent_grant(&f).await;
    let svid = f.svid(CODER, DEV);

    let r = exchange(&f, "dev", "smg_unknown", Some(&svid), &[]).await;
    assert_eq!(
        error_of(&r),
        ("invalid_request", "subject_token is not valid")
    );
    // A grant of `dev` is unknown at the token endpoint of `wl`.
    let r = exchange(&f, "wl", &parent, Some(&f.svid(CODER, WL)), &[]).await;
    assert_eq!(
        error_of(&r),
        ("invalid_request", "subject_token is not valid")
    );
    let r = exchange(&f, "dev", &parent, Some(&svid), &[("resource", MCP)]).await;
    assert_eq!(error_of(&r).0, "invalid_target");
    let r = exchange(
        &f,
        "dev",
        &parent,
        Some(&svid),
        &[("resource", GRANT_MCP), ("audience", MCP)],
    )
    .await;
    assert_eq!(error_of(&r).0, "invalid_target");
    let r = exchange(
        &f,
        "dev",
        &parent,
        Some(&svid),
        &[(
            "requested_token_type",
            "urn:ietf:params:oauth:token-type:refresh_token",
        )],
    )
    .await;
    assert_eq!(error_of(&r).0, "invalid_request");

    let r = token(
        &f,
        "dev",
        &[
            ("grant_type", TOKEN_EXCHANGE_GRANT),
            ("subject_token", &parent),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("actor_token", &svid),
        ],
    )
    .await;
    assert_eq!(
        error_of(&r),
        (
            "invalid_request",
            "actor_token_type must be urn:ietf:params:oauth:token-type:jwt"
        )
    );
    let r = token(
        &f,
        "dev",
        &[
            ("grant_type", TOKEN_EXCHANGE_GRANT),
            ("subject_token", &parent),
            (
                "subject_token_type",
                "urn:ietf:params:oauth:token-type:id_token",
            ),
        ],
    )
    .await;
    assert_eq!(error_of(&r).0, "invalid_request");
    let r = token(
        &f,
        "dev",
        &[
            ("grant_type", TOKEN_EXCHANGE_GRANT),
            ("subject_token", "sm_not_a_grant"),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
        ],
    )
    .await;
    assert_eq!(
        error_of(&r),
        (
            "invalid_request",
            "an access token subject must be a grant token"
        )
    );
    let r = token(&f, "dev", &[("grant_type", TOKEN_EXCHANGE_GRANT)]).await;
    assert_eq!(error_of(&r).0, "invalid_request");
    let r = token(
        &f,
        "dev",
        &[
            ("grant_type", TOKEN_EXCHANGE_GRANT),
            ("subject_token", &f.svid(PLANNER, DEV)),
            ("subject_token_type", JWT_TOKEN_TYPE),
            ("actor_token", &svid),
            ("actor_token_type", JWT_TOKEN_TYPE),
        ],
    )
    .await;
    assert_eq!(
        error_of(&r),
        (
            "invalid_request",
            "an actor_token needs a grant token as the subject"
        )
    );

    // A single-use actor works one time.
    let r = exchange(&f, "dev", &parent, Some(&svid), &[]).await;
    assert_eq!(r.0, StatusCode::OK, "{}", r.1);
    let r = exchange(&f, "dev", &parent, Some(&svid), &[]).await;
    assert_eq!(
        error_of(&r),
        (
            "invalid_request",
            "actor_token: the assertion was used before"
        )
    );
    // An environment with no token endpoint.
    let r = exchange(&f, "prod", &parent, Some(&svid), &[]).await;
    assert_eq!(r.0, StatusCode::NOT_FOUND, "{}", r.1);
}

#[tokio::test]
async fn a_workload_assertion_as_the_subject_is_the_jwt_bearer_grant() {
    let f = fixture().await;
    let r = token(
        &f,
        "wl",
        &[
            ("grant_type", TOKEN_EXCHANGE_GRANT),
            ("subject_token", &f.svid(PLANNER, WL)),
            ("subject_token_type", JWT_TOKEN_TYPE),
            ("audience", GRANT_MCP),
            ("scope", "integration:zen:write"),
        ],
    )
    .await;
    assert_eq!(r.0, StatusCode::OK, "{}", r.1);
    assert_eq!(r.1["issued_token_type"], json!(ACCESS_TOKEN_TYPE));
    assert_eq!(r.1["scope"], json!("integration:zen:write"));
    let wl_key = "sk_test_wl_0123456789";
    let (_, list) = http(&f.h, "GET", "/grants", Some(wl_key), "").await;
    assert_eq!(list["data"][0]["actor"]["subject"], json!(PLANNER));

    let r = token(
        &f,
        "wl",
        &[
            ("grant_type", TOKEN_EXCHANGE_GRANT),
            ("subject_token", &f.svid(PLANNER, DEV)),
            ("subject_token_type", JWT_TOKEN_TYPE),
            ("audience", GRANT_MCP),
        ],
    )
    .await;
    assert_eq!(
        error_of(&r),
        (
            "invalid_request",
            "subject_token: the audience is not this server"
        )
    );
}

/// A workload trust with `approval` holds the writes of each grant that it
/// gives (ADR 0050). A token exchange keeps the stricter mode of the parent
/// and the actor trust, so an exchange never drops an approval.
#[tokio::test]
async fn the_approval_mode_of_a_workload_trust_reaches_its_grants() {
    let f = fixture().await;
    let r = bearer(&f, "ap", &f.svid(PLANNER, AP), &[("resource", GRANT_MCP)]).await;
    assert_eq!(r.0, StatusCode::OK, "{}", r.1);
    let (_, list) = http(&f.h, "GET", "/grants", Some(AP_KEY), "").await;
    assert_eq!(list["data"][0]["approval"], json!("writes"));

    // An exchange of a parent with no approval: the actor trust holds writes.
    let body = json!({
        "display_name": "orchestrator",
        "end_user_id": "user-1",
        "integrations": [{"key": "zen", "write": true}],
        "expires_in_ms": DAY_MS,
    })
    .to_string();
    let (status, v) = http(&f.h, "POST", "/grants", Some(AP_KEY), &body).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["data"]["approval"], json!("none"));
    let parent = v["data"]["token"].as_str().unwrap().to_owned();
    let r = exchange(&f, "ap", &parent, Some(&f.svid(CODER, AP)), &[]).await;
    assert_eq!(r.0, StatusCode::OK, "{}", r.1);
    let child = r.1["access_token"].as_str().unwrap();
    let (status, v) = http(&f.h, "GET", "/grant", Some(child), "").await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["data"]["approval"], json!("writes"), "{v}");

    // An exchange with no actor keeps the mode of the parent.
    let body = json!({
        "display_name": "strict",
        "end_user_id": "user-1",
        "integrations": [{"key": "zen", "write": true}],
        "expires_in_ms": DAY_MS,
        "approval": "all",
    })
    .to_string();
    let (_, v) = http(&f.h, "POST", "/grants", Some(AUTH), &body).await;
    let strict = v["data"]["token"].as_str().unwrap().to_owned();
    let r = exchange(&f, "dev", &strict, None, &[]).await;
    assert_eq!(r.0, StatusCode::OK, "{}", r.1);
    let child = r.1["access_token"].as_str().unwrap();
    let (_, v) = http(&f.h, "GET", "/grant", Some(child), "").await;
    assert_eq!(v["data"]["approval"], json!("all"), "{v}");
}

/// A DPoP proof of `key` for the token endpoint of `dev`.
fn token_proof(f: &Fixture, key: &SigningKey, jti: &str) -> String {
    key.sign(
        &json!({"typ": "dpop+jwt", "jwk": key.jwk()}),
        &json!({"jti": jti, "htm": "POST", "htu": format!("{DEV}/token"),
                "iat": now(&f.h).timestamp()}),
    )
}

/// A token exchange of a grant token with a DPoP proof.
async fn dpop_exchange(f: &Fixture, subject: &str, proof: &str) -> (StatusCode, Value) {
    let body = form(&[
        ("grant_type", TOKEN_EXCHANGE_GRANT),
        ("subject_token", subject),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
    ]);
    let req = Request::builder()
        .method("POST")
        .uri("/oauth2/dev/token")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("dpop", proof)
        .body(Body::from(body))
        .unwrap();
    let res = san_mateo::api::router(f.h.san.clone())
        .oneshot(req)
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
async fn a_dpop_bound_subject_grant_needs_its_key_to_be_exchanged() {
    let f = fixture().await;
    let agent = SigningKey::p256("agent");
    let jkt = san_mateo::jwt::PublicJwk::from_value(&agent.jwk())
        .unwrap()
        .thumbprint()
        .to_owned();
    let body = json!({
        "display_name": "orchestrator",
        "end_user_id": "user-1",
        "integrations": [{"key": "crm", "write": true}],
        "expires_in_ms": DAY_MS,
        "dpop_jkt": jkt,
    })
    .to_string();
    let (status, v) = http(&f.h, "POST", "/grants", Some(AUTH), &body).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let parent = v["data"]["token"].as_str().unwrap().to_owned();

    // A stolen bound token does not become an unbound child.
    let r = exchange(&f, "dev", &parent, None, &[]).await;
    assert_eq!(error_of(&r).0, "invalid_dpop_proof");
    let thief = SigningKey::p256("thief");
    let r = dpop_exchange(&f, &parent, &token_proof(&f, &thief, "x1")).await;
    assert_eq!(error_of(&r).0, "invalid_dpop_proof");

    // The holder with the key gets a child bound to the same key.
    let r = dpop_exchange(&f, &parent, &token_proof(&f, &agent, "x2")).await;
    assert_eq!(r.0, StatusCode::OK, "{}", r.1);
    assert_eq!(r.1["token_type"], "DPoP");
    let id = r.1["access_token"].as_str().unwrap();
    let (status, _) = http(&f.h, "GET", "/grant", Some(id), "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "a bearer request fails");
    let child =
        f.h.san
            .list_grants("dev")
            .await
            .unwrap()
            .into_iter()
            .find(|g| g.parent_id.is_some())
            .unwrap();
    assert!(child.require_dpop);
    assert_eq!(child.dpop_jkt.as_deref(), Some(jkt.as_str()));
}

/// `GET /grant` with the DPoP scheme and a proof of `key`.
async fn dpop_grant_view(f: &Fixture, token: &str, key: &SigningKey, jti: &str) -> StatusCode {
    let proof = key.sign(
        &json!({"typ": "dpop+jwt", "jwk": key.jwk()}),
        &json!({"jti": jti, "htm": "GET", "htu": format!("{SERVER}/grant"),
                "iat": now(&f.h).timestamp(), "ath": san_mateo::dpop::token_hash(token)}),
    );
    let req = Request::builder()
        .uri("/grant")
        .header("authorization", format!("DPoP {token}"))
        .header("dpop", proof)
        .body(Body::empty())
        .unwrap();
    san_mateo::api::router(f.h.san.clone())
        .oneshot(req)
        .await
        .unwrap()
        .status()
}

#[tokio::test]
async fn the_first_proof_of_an_exchange_binds_the_subject_grant() {
    let f = fixture().await;
    let agent = SigningKey::p256("agent");
    let other = SigningKey::p256("other");
    let jkt = san_mateo::jwt::PublicJwk::from_value(&agent.jwk())
        .unwrap()
        .thumbprint()
        .to_owned();
    let body = json!({
        "display_name": "orchestrator",
        "end_user_id": "user-1",
        "integrations": [{"key": "crm", "write": true}],
        "expires_in_ms": DAY_MS,
        "require_dpop": true,
    })
    .to_string();
    let (status, v) = http(&f.h, "POST", "/grants", Some(AUTH), &body).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let parent = v["data"]["token"].as_str().unwrap().to_owned();
    let id = v["data"]["id"].as_str().unwrap().to_owned();

    // An exchange with no proof is refused and binds nothing.
    let r = exchange(&f, "dev", &parent, None, &[]).await;
    assert_eq!(error_of(&r).0, "invalid_dpop_proof");
    let v = owner_view(&f, AUTH, &id).await;
    assert_eq!(v["dpop_jkt"], Value::Null);

    // The first good proof binds the subject grant, not only the child.
    let r = dpop_exchange(&f, &parent, &token_proof(&f, &agent, "b1")).await;
    assert_eq!(r.0, StatusCode::OK, "{}", r.1);
    let v = owner_view(&f, AUTH, &id).await;
    assert_eq!(v["dpop_jkt"], json!(jkt));

    // Another key can neither use nor exchange the grant. The holder can.
    let status = dpop_grant_view(&f, &parent, &other, "b2").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let r = dpop_exchange(&f, &parent, &token_proof(&f, &other, "b3")).await;
    assert_eq!(error_of(&r).0, "invalid_dpop_proof");
    let status = dpop_grant_view(&f, &parent, &agent, "b4").await;
    assert_eq!(status, StatusCode::OK);
    let r = dpop_exchange(&f, &parent, &token_proof(&f, &agent, "b5")).await;
    assert_eq!(r.0, StatusCode::OK, "{}", r.1);
}

#[tokio::test]
async fn an_exchange_with_a_proof_does_not_bind_a_bearer_grant() {
    let f = fixture().await;
    let (id, parent) = parent_grant(&f).await;
    let agent = SigningKey::p256("agent");
    let r = dpop_exchange(&f, &parent, &token_proof(&f, &agent, "c1")).await;
    assert_eq!(r.0, StatusCode::OK, "{}", r.1);
    assert_eq!(r.1["token_type"], "DPoP");
    let v = owner_view(&f, AUTH, &id).await;
    assert_eq!(v["dpop_jkt"], Value::Null);
    let (status, _) = http(&f.h, "GET", "/grant", Some(&parent), "").await;
    assert_eq!(status, StatusCode::OK, "the parent stays a bearer grant");
}
