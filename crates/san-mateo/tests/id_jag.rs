//! Enterprise sign-in with an ID-JAG (ADR 0021): discovery, client
//! authentication with `private_key_jwt`, each check of the ID-JAG, the
//! access that it gives, replay and key set refresh.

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
    CLIENT_ASSERTION_TYPE, EndUserClaim, EnvironmentConfig, JWT_BEARER_GRANT, SanMateo,
    TOKEN_EXCHANGE_GRANT, TrustedIssuer,
};
use san_mateo::store::{GrantIntegration, MemoryStore};
use san_mateo::transport::{HttpResponse, MemoryTransport};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const CLIENT: &str = "https://agent.example.com/client.json";
const CLIENT_KEYS: &str = "https://agent.example.com/keys.json";
const IDP: &str = "https://acme.okta.com";
const IDP_KEYS: &str = "https://acme.okta.com/oauth2/v1/keys";
const OTHER_IDP: &str = "https://other.example.com";
const DEV: &str = "https://sm.example.com/oauth2/dev";
const CORP: &str = "https://sm.example.com/oauth2/corp";
const MCP: &str = "https://sm.example.com/mcp";
const GRANT_MCP: &str = "https://sm.example.com/grant/mcp";

struct Fixture {
    h: Harness,
    idp: SigningKey,
    client: SigningKey,
    jti: std::sync::atomic::AtomicU32,
}

fn gi(key: &str, write: bool) -> GrantIntegration {
    GrantIntegration {
        key: key.to_owned(),
        write,
    }
}

/// `dev` has a login page and trusts the identity provider with an inline
/// key set.
/// `corp` has no login page and trusts the identity provider through its
/// `jwks_uri`, for
/// grants only, and a tenant issuer. `prod` has no sign-in.
async fn fixture() -> Fixture {
    let idp = SigningKey::rsa("idp-1");
    let client = SigningKey::p256("client-1");
    let http = MemoryTransport::new();
    http.reply("POST", HOOK, HttpResponse::new(200, ""));
    http.reply(
        "GET",
        CLIENT,
        HttpResponse::json(
            200,
            &json!({
                "client_id": CLIENT,
                "client_name": "Acme agent",
                "redirect_uris": ["http://127.0.0.1:1/cb"],
                "grant_types": [JWT_BEARER_GRANT],
                "token_endpoint_auth_method": "private_key_jwt",
                "jwks_uri": CLIENT_KEYS,
            }),
        ),
    );
    http.reply("GET", CLIENT_KEYS, HttpResponse::json(200, &client.jwks()));
    http.reply("GET", IDP_KEYS, HttpResponse::json(200, &idp.jwks()));

    let mut dev = EnvironmentConfig::new("dev", SECRET);
    dev.webhooks = webhooks();
    dev.oauth_login_url = Some(LOGIN.to_owned());
    let mut trusted = TrustedIssuer::new(IDP);
    trusted.jwks = Some(idp.jwks());
    trusted.mcp_scopes = vec![
        "environment:mcp".to_owned(),
        "environment:connections:list".to_owned(),
    ];
    trusted.integrations = vec![gi("crm", true), gi("zen", false)];
    "acme:".clone_into(&mut trusted.end_user_prefix);
    trusted.expires_in_ms = 30 * 60 * 1000;
    dev.trusted_issuers = vec![trusted];

    let mut corp = EnvironmentConfig::new("corp", "sk_test_corp_0123456789");
    let mut by_uri = TrustedIssuer::new(IDP);
    by_uri.jwks_uri = Some(IDP_KEYS.to_owned());
    by_uri.integrations = vec![gi("crm", true)];
    by_uri.end_user = EndUserClaim::Email;
    by_uri.clients = vec![CLIENT.to_owned()];
    by_uri.max_uses = Some(5);
    by_uri.require_purpose = true;
    let mut tenant = TrustedIssuer::new(OTHER_IDP);
    tenant.jwks = Some(idp.jwks());
    tenant.tenant = Some("t-1".to_owned());
    tenant.integrations = vec![gi("crm", false)];
    corp.trusted_issuers = vec![by_uri, tenant];

    let clock = Arc::new(ManualClock::new(start()));
    let memory = Arc::new(MemoryStore::new());
    let san = SanMateo::builder()
        .server_url(SERVER)
        .environment(dev)
        .environment(corp)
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
    for key in ["crm", "zen"] {
        h.san
            .create_integration(
                "corp",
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
        idp,
        client,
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

    /// The claims of a good ID-JAG for `aud`.
    fn claims(&self, aud: &str) -> Value {
        let now = self.now_s();
        json!({
            "iss": IDP,
            "sub": "u-42",
            "aud": aud,
            "client_id": CLIENT,
            "jti": self.jti(),
            "iat": now,
            "exp": now + 300,
            "email": "pat@acme.example",
        })
    }

    fn id_jag(&self, claims: &Value) -> String {
        self.idp.sign(&json!({"typ": "oauth-id-jag+jwt"}), claims)
    }

    fn client_assertion(&self, aud: &str) -> String {
        let now = self.now_s();
        self.client.sign(
            &json!({"typ": "JWT"}),
            &json!({
                "iss": CLIENT, "sub": CLIENT, "aud": aud,
                "jti": self.jti(), "iat": now, "exp": now + 60,
            }),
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
    if !body.is_empty() {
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

/// Sends a JWT bearer token request to an environment.
async fn token(
    f: &Fixture,
    env: &str,
    id_jag: &str,
    client_assertion: Option<&str>,
    extra: &[(&str, &str)],
) -> (StatusCode, Value) {
    let mut pairs = vec![("grant_type", JWT_BEARER_GRANT), ("assertion", id_jag)];
    if let Some(a) = client_assertion {
        pairs.push(("client_assertion_type", CLIENT_ASSERTION_TYPE));
        pairs.push(("client_assertion", a));
    }
    pairs.extend_from_slice(extra);
    http(
        &f.h,
        "POST",
        &format!("/oauth2/{env}/token"),
        None,
        &form(&pairs),
    )
    .await
}

/// A token request with a fresh client assertion for `dev`.
async fn dev_token(f: &Fixture, id_jag: &str, extra: &[(&str, &str)]) -> (StatusCode, Value) {
    let ca = f.client_assertion(DEV);
    token(f, "dev", id_jag, Some(&ca), extra).await
}

fn error_of(reply: &(StatusCode, Value)) -> (&str, &str) {
    assert_eq!(reply.0, StatusCode::BAD_REQUEST, "{}", reply.1);
    (
        reply.1["error"].as_str().unwrap_or_default(),
        reply.1["error_description"].as_str().unwrap_or_default(),
    )
}

#[tokio::test]
async fn metadata_lists_the_grant_profile() {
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
        json!(["none", "private_key_jwt"])
    );
    assert_eq!(
        dev["authorization_grant_profiles_supported"],
        json!(["urn:ietf:params:oauth:grant-profile:id-jag"])
    );
    assert_eq!(
        dev["authorization_endpoint"],
        json!(format!("{DEV}/authorize"))
    );

    // An environment with only trusted issuers has no authorize endpoint.
    let (status, corp) = http(
        &f.h,
        "GET",
        "/.well-known/oauth-authorization-server/oauth2/corp",
        None,
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(corp["issuer"], json!(CORP));
    assert_eq!(
        corp["grant_types_supported"],
        json!([JWT_BEARER_GRANT, TOKEN_EXCHANGE_GRANT])
    );
    assert_eq!(corp["response_types_supported"], json!([]));
    assert!(corp.get("authorization_endpoint").is_none());
    assert!(corp.get("revocation_endpoint").is_none());

    let (_, resource) = http(
        &f.h,
        "GET",
        "/.well-known/oauth-protected-resource/mcp",
        None,
        "",
    )
    .await;
    assert_eq!(resource["authorization_servers"], json!([DEV, CORP]));

    // No sign-in, no metadata.
    let (status, _) = http(
        &f.h,
        "GET",
        "/.well-known/oauth-authorization-server/oauth2/prod",
        None,
        "",
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // An issuer-only environment has no authorize endpoint.
    let (status, _) = http(&f.h, "GET", "/oauth2/corp/authorize?client_id=x", None, "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn an_id_jag_gives_an_mcp_api_key() {
    let f = fixture().await;
    let mut claims = f.claims(DEV);
    claims["resource"] = json!(MCP);
    claims["scope"] = json!("environment:mcp environment:connections:list environment:*");
    let (status, body) = dev_token(&f, &f.id_jag(&claims), &[]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(body["expires_in"], 1800);
    // `environment:*` is not in the trust, so it is dropped.
    assert_eq!(
        body["scope"],
        "environment:mcp environment:connections:list"
    );
    assert!(body.get("refresh_token").is_none(), "no refresh token");
    let key = body["access_token"].as_str().unwrap();
    assert!(key.starts_with("smk_"), "an API key");

    // The key works on a REST route of its scopes and not on another.
    let (status, _) = http(&f.h, "GET", "/connections", Some(key), "").await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = http(&f.h, "GET", "/integrations", Some(key), "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // The key expires with the issuer's token life.
    f.h.clock.advance(chrono::Duration::minutes(31));
    let (status, _) = http(&f.h, "GET", "/connections", Some(key), "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // The client assertion can name the token endpoint as its audience.
    let mut claims = f.claims(DEV);
    claims["resource"] = json!(MCP);
    let ca = f.client_assertion(&format!("{DEV}/token"));
    let (status, body) = token(&f, "dev", &f.id_jag(&claims), Some(&ca), &[]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // No scope claim: the whole trust.
    assert_eq!(
        body["scope"],
        "environment:mcp environment:connections:list"
    );
}

#[tokio::test]
async fn an_id_jag_gives_a_narrowed_grant() {
    let f = fixture().await;
    let mut claims = f.claims(DEV);
    claims["scope"] = json!("integration:zen:write integration:crm:read integration:nope:write");
    // The resource can come from the request.
    let (status, body) = dev_token(&f, &f.id_jag(&claims), &[("resource", GRANT_MCP)]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["scope"], "integration:zen:read integration:crm:read");
    let grant = body["access_token"].as_str().unwrap();
    assert!(grant.starts_with("smg_"));
    let (status, view) = http(&f.h, "GET", "/grant", Some(grant), "").await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["data"]["end_user_id"], "acme:u-42");
    assert_eq!(view["data"]["require_purpose"], false);
    let keys: Vec<(String, bool)> = view["data"]["integrations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            (
                i["key"].as_str().unwrap().to_owned(),
                i["write"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        keys,
        vec![("zen".to_owned(), false), ("crm".to_owned(), false)]
    );
    // A grant token is not an API key.
    let (status, _) = http(&f.h, "GET", "/connections", Some(grant), "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn an_issuer_with_a_key_url_and_no_login_page_works() {
    let f = fixture().await;
    let mut claims = f.claims(CORP);
    claims["resource"] = json!(GRANT_MCP);
    let ca = f.client_assertion(CORP);
    let (status, body) = token(&f, "corp", &f.id_jag(&claims), Some(&ca), &[]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["scope"], "integration:crm:write");
    let (_, view) = http(&f.h, "GET", "/grant", body["access_token"].as_str(), "").await;
    // `end_user = "email"`, with no prefix.
    assert_eq!(view["data"]["end_user_id"], "pat@acme.example");
    assert_eq!(view["data"]["max_uses"], 5);
    // The issuer asks for a goal and an intent on each call.
    assert_eq!(view["data"]["require_purpose"], true);
    assert_eq!(f.h.http.requests_to(IDP_KEYS).len(), 1);

    // The key set is cached.
    let mut claims = f.claims(CORP);
    claims["resource"] = json!(GRANT_MCP);
    let ca = f.client_assertion(CORP);
    let (status, _) = token(&f, "corp", &f.id_jag(&claims), Some(&ca), &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(f.h.http.requests_to(IDP_KEYS).len(), 1);

    // An issuer for /grant/mcp only gives no /mcp token.
    let mut claims = f.claims(CORP);
    claims["resource"] = json!(MCP);
    let ca = f.client_assertion(CORP);
    let reply = token(&f, "corp", &f.id_jag(&claims), Some(&ca), &[]).await;
    assert_eq!(error_of(&reply).0, "access_denied");
}

#[tokio::test]
async fn a_rotated_idp_key_is_fetched_again_after_the_wait() {
    let f = fixture().await;
    let ask = |key: &SigningKey| {
        let mut claims = f.claims(CORP);
        claims["resource"] = json!(GRANT_MCP);
        let jag = key.sign(&json!({"typ": "oauth-id-jag+jwt"}), &claims);
        let ca = f.client_assertion(CORP);
        (jag, ca)
    };
    let (jag, ca) = ask(&f.idp);
    assert_eq!(
        token(&f, "corp", &jag, Some(&ca), &[]).await.0,
        StatusCode::OK
    );
    let rotated = SigningKey::rsa("idp-2");
    f.h.http
        .reply("GET", IDP_KEYS, HttpResponse::json(200, &rotated.jwks()));
    // Inside the wait, an unknown kid does not fetch the set again.
    let (jag, ca) = ask(&rotated);
    let reply = token(&f, "corp", &jag, Some(&ca), &[]).await;
    assert_eq!(error_of(&reply).0, "invalid_grant");
    assert_eq!(f.h.http.requests_to(IDP_KEYS).len(), 1);
    f.h.clock.advance(chrono::Duration::seconds(31));
    let (jag, ca) = ask(&rotated);
    let reply = token(&f, "corp", &jag, Some(&ca), &[]).await;
    assert_eq!(reply.0, StatusCode::OK, "{}", reply.1);
    assert_eq!(f.h.http.requests_to(IDP_KEYS).len(), 2);
}

#[tokio::test]
async fn an_id_jag_and_a_client_assertion_work_one_time() {
    let f = fixture().await;
    let mut claims = f.claims(DEV);
    claims["resource"] = json!(MCP);
    let jag = f.id_jag(&claims);
    assert_eq!(dev_token(&f, &jag, &[]).await.0, StatusCode::OK);
    let reply = dev_token(&f, &jag, &[]).await;
    assert_eq!(
        error_of(&reply),
        ("invalid_grant", "the ID-JAG was used before")
    );

    let mut claims = f.claims(DEV);
    claims["resource"] = json!(MCP);
    let jag = f.id_jag(&claims);
    let ca = f.client_assertion(DEV);
    let mut again = f.claims(DEV);
    again["resource"] = json!(MCP);
    assert_eq!(
        token(&f, "dev", &jag, Some(&ca), &[]).await.0,
        StatusCode::OK
    );
    let reply = token(&f, "dev", &f.id_jag(&again), Some(&ca), &[]).await;
    assert_eq!(
        error_of(&reply),
        ("invalid_client", "the client assertion was used before")
    );
}

#[tokio::test]
async fn each_bad_id_jag_is_an_invalid_grant() {
    let f = fixture().await;
    let other_key = SigningKey::rsa("idp-1");
    let good = |f: &Fixture| {
        let mut c = f.claims(DEV);
        c["resource"] = json!(MCP);
        c
    };
    let with = |f: &Fixture, name: &str, value: Value| {
        let mut c = good(f);
        c[name] = value;
        f.id_jag(&c)
    };
    let without = |f: &Fixture, name: &str| {
        let mut c = good(f);
        c.as_object_mut().unwrap().remove(name);
        f.id_jag(&c)
    };
    let now = f.now_s();
    let cases: Vec<(String, &str)> = vec![
        ("not a jwt".to_owned(), "not a valid JWT"),
        (f.idp.sign(&json!({"typ": "JWT"}), &good(&f)), "signature"),
        (
            other_key.sign(&json!({"typ": "oauth-id-jag+jwt"}), &good(&f)),
            "signature",
        ),
        (with(&f, "iss", json!(OTHER_IDP)), "signature"),
        (
            with(&f, "iss", json!("https://unknown.example")),
            "signature",
        ),
        (with(&f, "aud", json!(CORP)), "audience"),
        (with(&f, "aud", json!([DEV, CORP])), "audience"),
        (
            with(&f, "client_id", json!("https://evil.example/c.json")),
            "another client",
        ),
        (with(&f, "iat", json!(now + 120)), "future"),
        (with(&f, "exp", json!(now)), "expired"),
        (with(&f, "exp", json!(now + 601)), "too long"),
        (with(&f, "cnf", json!({"jkt": "x"})), "send a DPoP proof"),
        (with(&f, "cnf", json!({"x5t#S256": "x"})), "no jkt"),
        (without(&f, "jti"), "needs sub, jti, iat and exp"),
        (without(&f, "sub"), "needs sub, jti, iat and exp"),
        (without(&f, "iat"), "needs sub, jti, iat and exp"),
    ];
    for (jag, why) in cases {
        let reply = dev_token(&f, &jag, &[]).await;
        let (error, description) = error_of(&reply);
        assert_eq!(error, "invalid_grant", "{why}: {description}");
        assert!(description.contains(why), "{why}: {description}");
    }
    // An aud array with one item is good.
    let reply = dev_token(&f, &with(&f, "aud", json!([DEV])), &[]).await;
    assert_eq!(reply.0, StatusCode::OK, "{}", reply.1);
}

#[tokio::test]
async fn the_tenant_and_the_client_list_bind_an_id_jag() {
    let f = fixture().await;
    let ask = |tenant: Option<&str>| {
        let mut c = f.claims(CORP);
        c["iss"] = json!(OTHER_IDP);
        c["resource"] = json!(GRANT_MCP);
        if let Some(t) = tenant {
            c["tenant"] = json!(t);
        }
        f.id_jag(&c)
    };
    for (tenant, ok) in [(Some("t-1"), true), (Some("t-2"), false), (None, false)] {
        let ca = f.client_assertion(CORP);
        let reply = token(&f, "corp", &ask(tenant), Some(&ca), &[]).await;
        if ok {
            assert_eq!(reply.0, StatusCode::OK, "{}", reply.1);
        } else {
            assert_eq!(error_of(&reply).0, "invalid_grant");
        }
    }
}

#[tokio::test]
async fn the_resource_must_be_one_mcp_endpoint() {
    let f = fixture().await;
    let jag = |resource: Option<&str>| {
        let mut c = f.claims(DEV);
        if let Some(r) = resource {
            c["resource"] = json!(r);
        }
        f.id_jag(&c)
    };
    for (claim, param, why) in [
        (None, None, "must name the resource"),
        (Some(MCP), Some(GRANT_MCP), "not the resource of the ID-JAG"),
        (
            Some("https://sm.example.com/other"),
            None,
            "not an MCP endpoint",
        ),
    ] {
        let extra: Vec<(&str, &str)> = param.map(|p| ("resource", p)).into_iter().collect();
        let reply = dev_token(&f, &jag(claim), &extra).await;
        let (error, description) = error_of(&reply);
        assert_eq!(error, "invalid_target");
        assert!(description.contains(why), "{why}: {description}");
    }
    // The same resource in both places is good.
    let reply = dev_token(&f, &jag(Some(MCP)), &[("resource", MCP)]).await;
    assert_eq!(reply.0, StatusCode::OK);
}

#[tokio::test]
async fn an_id_jag_with_no_access_is_denied() {
    let f = fixture().await;
    let mut c = f.claims(DEV);
    c["resource"] = json!(MCP);
    c["scope"] = json!("environment:connections:list");
    let reply = dev_token(&f, &f.id_jag(&c), &[]).await;
    assert_eq!(error_of(&reply).0, "access_denied");
    let mut c = f.claims(DEV);
    c["resource"] = json!(GRANT_MCP);
    c["scope"] = json!("integration:basic:read");
    let reply = dev_token(&f, &f.id_jag(&c), &[]).await;
    assert_eq!(error_of(&reply).0, "access_denied");
    // A denied ID-JAG is not used up.
    let mut c = f.claims(DEV);
    c["resource"] = json!(GRANT_MCP);
    c["scope"] = json!("integration:basic:read");
    let jag = f.id_jag(&c);
    assert_eq!(error_of(&dev_token(&f, &jag, &[]).await).0, "access_denied");
    assert_eq!(error_of(&dev_token(&f, &jag, &[]).await).0, "access_denied");
}

#[tokio::test]
async fn the_client_must_authenticate_with_its_own_key() {
    let f = fixture().await;
    let mut c = f.claims(DEV);
    c["resource"] = json!(MCP);
    let jag = f.id_jag(&c);
    let now = f.now_s();
    let stranger = SigningKey::p256("client-1");
    let assertion = |key: &SigningKey, claims: Value| key.sign(&json!({}), &claims);
    let base = |f: &Fixture| json!({"iss": CLIENT, "sub": CLIENT, "aud": DEV, "jti": f.jti(), "exp": now + 60});
    let mut wrong_aud = base(&f);
    wrong_aud["aud"] = json!(CORP);
    let mut wrong_sub = base(&f);
    wrong_sub["sub"] = json!("someone");
    let mut no_jti = base(&f);
    no_jti.as_object_mut().unwrap().remove("jti");
    let mut long = base(&f);
    long["exp"] = json!(now + 3600);
    let mut no_iss = base(&f);
    no_iss.as_object_mut().unwrap().remove("iss");
    let cases = [
        (None, "private_key_jwt"),
        (Some("bad".to_owned()), "not a valid JWT"),
        (Some(assertion(&stranger, base(&f))), "signature"),
        (Some(assertion(&f.client, wrong_aud)), "audience"),
        (Some(assertion(&f.client, wrong_sub)), "another client"),
        (Some(assertion(&f.client, no_jti)), "exp and jti"),
        (Some(assertion(&f.client, long)), "too long"),
        (Some(assertion(&f.client, no_iss)), "no iss"),
    ];
    for (ca, why) in cases {
        let reply = token(&f, "dev", &jag, ca.as_deref(), &[]).await;
        let (error, description) = error_of(&reply);
        assert_eq!(error, "invalid_client", "{why}: {description}");
        assert!(description.contains(why), "{why}: {description}");
    }
    // client_id, when sent, must be the client of the assertion.
    let ca = f.client_assertion(DEV);
    let reply = token(
        &f,
        "dev",
        &jag,
        Some(&ca),
        &[("client_id", "https://x.example/c")],
    )
    .await;
    assert_eq!(error_of(&reply).0, "invalid_client");
    // A client of another IdP list is refused: corp lists only CLIENT.
    let other = "https://other-agent.example.com/client.json";
    f.h.http.reply(
        "GET",
        other,
        HttpResponse::json(
            200,
            &json!({
                "client_id": other, "client_name": "Other", "redirect_uris": [],
                "jwks": f.client.jwks(),
            }),
        ),
    );
    let mut c = f.claims(CORP);
    c["client_id"] = json!(other);
    c["resource"] = json!(GRANT_MCP);
    let ca = f.client.sign(
        &json!({}),
        &json!({"iss": other, "sub": other, "aud": CORP, "jti": f.jti(), "exp": now + 60}),
    );
    let reply = token(&f, "corp", &f.id_jag(&c), Some(&ca), &[]).await;
    let (error, description) = error_of(&reply);
    assert_eq!(error, "invalid_grant");
    assert!(description.contains("another client"), "{description}");
    // The same client on dev, with no client list, is good: an inline key
    // set in its document.
    let mut c = f.claims(DEV);
    c["client_id"] = json!(other);
    c["resource"] = json!(MCP);
    let ca = f.client.sign(
        &json!({}),
        &json!({"iss": other, "sub": other, "aud": DEV, "jti": f.jti(), "exp": now + 60}),
    );
    let reply = token(&f, "dev", &f.id_jag(&c), Some(&ca), &[]).await;
    assert_eq!(reply.0, StatusCode::OK, "{}", reply.1);
    // A document with no keys cannot authenticate.
    let keyless = "https://keyless.example.com/client.json";
    f.h.http.reply(
        "GET",
        keyless,
        HttpResponse::json(
            200,
            &json!({"client_id": keyless, "client_name": "Keyless", "redirect_uris": []}),
        ),
    );
    let ca = f.client.sign(
        &json!({}),
        &json!({"iss": keyless, "sub": keyless, "aud": DEV, "jti": f.jti(), "exp": now + 60}),
    );
    let reply = token(&f, "dev", &jag, Some(&ca), &[]).await;
    let (error, description) = error_of(&reply);
    assert_eq!(error, "invalid_client");
    assert!(description.contains("keys of the client"), "{description}");
}

#[tokio::test]
async fn an_environment_with_no_issuer_refuses_the_grant() {
    let f = fixture().await;
    // prod has no sign-in at all.
    let (status, _) = token(&f, "prod", "x", None, &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // The login harness has sign-in but no trusted issuer.
    let h = harness();
    let body = form(&[("grant_type", JWT_BEARER_GRANT), ("assertion", "x")]);
    let reply = http(&h, "POST", "/oauth2/dev/token", None, &body).await;
    assert_eq!(error_of(&reply).0, "unsupported_grant_type");
}

#[tokio::test]
async fn bad_issuer_settings_stop_the_build() {
    let mut env = EnvironmentConfig::new("dev", SECRET);
    let mut t = TrustedIssuer::new(IDP);
    t.jwks_uri = Some(IDP_KEYS.to_owned());
    t.mcp_scopes = vec!["environment:mcp".to_owned()];
    env.trusted_issuers = vec![t.clone(), t.clone()];
    let build = |env: EnvironmentConfig| {
        SanMateo::builder()
            .server_url(SERVER)
            .environment(env)
            .key_ring(keys())
            .transport(Arc::new(MemoryTransport::new()))
            .build()
    };
    let e = build(env.clone()).err().unwrap();
    assert!(e.to_string().contains("listed twice"), "{e}");
    env.trusted_issuers = vec![TrustedIssuer::new(IDP)];
    assert!(build(env).is_err());
    let mut auth = EnvironmentConfig::new("auth", SECRET);
    auth.trusted_issuers = vec![t];
    let e = build(auth).err().unwrap();
    assert!(e.to_string().contains("auth or requests"), "{e}");
}

/// A DPoP proof of `key` for the token endpoint of `dev`.
fn token_proof(f: &Fixture, key: &SigningKey) -> String {
    key.sign(
        &json!({"typ": "dpop+jwt", "jwk": key.jwk()}),
        &json!({"jti": f.jti(), "htm": "POST", "htu": format!("{DEV}/token"), "iat": f.now_s()}),
    )
}

/// A JWT bearer token request to `dev` with a DPoP proof.
async fn dpop_token(f: &Fixture, id_jag: &str, proof: &str) -> (StatusCode, Value) {
    let ca = f.client_assertion(DEV);
    let body = form(&[
        ("grant_type", JWT_BEARER_GRANT),
        ("assertion", id_jag),
        ("client_assertion_type", CLIENT_ASSERTION_TYPE),
        ("client_assertion", &ca),
        ("resource", GRANT_MCP),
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
async fn a_sender_constrained_id_jag_needs_a_proof_of_its_key() {
    let f = fixture().await;
    let agent = SigningKey::p256("agent");
    let jkt = san_mateo::jwt::PublicJwk::from_value(&agent.jwk())
        .unwrap()
        .thumbprint()
        .to_owned();
    let bound = |f: &Fixture| {
        let mut c = f.claims(DEV);
        c["cnf"] = json!({"jkt": jkt});
        f.id_jag(&c)
    };

    // The proof of another key fails.
    let thief = SigningKey::p256("thief");
    let reply = dpop_token(&f, &bound(&f), &token_proof(&f, &thief)).await;
    let (error, description) = error_of(&reply);
    assert_eq!(error, "invalid_grant");
    assert!(description.contains("not of the key"), "{description}");

    // The proof of the key gives a grant bound to it.
    let (status, body) = dpop_token(&f, &bound(&f), &token_proof(&f, &agent)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["token_type"], "DPoP");
    let grant = body["access_token"].as_str().unwrap();
    let (status, _) = http(&f.h, "GET", "/grant", Some(grant), "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "a bearer request fails");
    let row =
        f.h.san
            .list_grants("dev")
            .await
            .unwrap()
            .into_iter()
            .find(|g| g.dpop_jkt.as_deref() == Some(jkt.as_str()));
    assert!(row.is_some_and(|g| g.require_dpop));

    // An ID-JAG with no cnf and a proof gives a bound token too.
    let (status, body) = dpop_token(&f, &f.id_jag(&f.claims(DEV)), &token_proof(&f, &thief)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["token_type"], "DPoP");
}
