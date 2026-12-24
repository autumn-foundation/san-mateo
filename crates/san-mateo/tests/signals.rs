//! Revocation signals (ADR 0044): the SSF push receiver, each check of a
//! SET, the events that revoke, the subject formats, replay, and the
//! grants that a revoking event ends.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

#[path = "../src/jwt_test_keys.rs"]
mod keys;

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use keys::SigningKey;
use san_mateo::clock::{ManualClock, SeqEntropy};
use san_mateo::provider::Catalog;
use san_mateo::service::{
    CAEP_CREDENTIAL_CHANGE, CAEP_SESSION_REVOKED, EnvironmentConfig, GrantSpec,
    RISC_ACCOUNT_DISABLED, SSF_VERIFICATION, SanMateo, SignalIssuer, SignalOutcome, SignalSubject,
};
use san_mateo::store::{GrantIntegration, MemoryStore};
use san_mateo::transport::{HttpResponse, MemoryTransport};
use san_mateo::{NarrowSpec, Secret};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const IDP: &str = "https://acme.okta.com";
const IDP_KEYS: &str = "https://acme.okta.com/oauth2/v1/keys";
const LEGACY: &str = "https://risc.example.com";
const PUSH: &str = "https://sm.example.com/ssf/dev/push";
const CORP_AUD: &str = "urn:sm:corp";
const AUTH: &str = "Bearer ssf-push-secret";
const HOUR_MS: u64 = 60 * 60 * 1000;

struct Fixture {
    h: Harness,
    idp: SigningKey,
    jti: AtomicU32,
}

/// `dev` takes SETs from the identity provider with an inline key set and
/// `iss_sub` subjects, and from a legacy RISC transmitter with email
/// subjects. `corp` takes SETs through a `jwks_uri`, for its own audience,
/// with a push `Authorization` header. `prod` takes none.
fn fixture() -> Fixture {
    let idp = SigningKey::p256("idp-1");
    let http = MemoryTransport::new();
    http.reply("POST", HOOK, HttpResponse::new(200, ""));
    http.reply("GET", IDP_KEYS, HttpResponse::json(200, &idp.jwks()));

    let mut dev = EnvironmentConfig::new("dev", SECRET);
    let mut okta = SignalIssuer::new(IDP);
    okta.jwks = Some(idp.jwks());
    "acme:".clone_into(&mut okta.end_user_prefix);
    let mut legacy = SignalIssuer::new(LEGACY);
    legacy.jwks = Some(idp.jwks());
    legacy.subject = SignalSubject::Email;
    dev.signal_issuers = vec![okta, legacy];

    let mut corp = EnvironmentConfig::new("corp", "sk_test_corp_0123456789");
    let mut by_uri = SignalIssuer::new(IDP);
    by_uri.jwks_uri = Some(IDP_KEYS.to_owned());
    by_uri.audience = Some(CORP_AUD.to_owned());
    by_uri.subject = SignalSubject::Opaque;
    by_uri.authorization = Some(Secret::new(AUTH));
    corp.signal_issuers = vec![by_uri];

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
        .build()
        .unwrap();
    Fixture {
        h: Harness {
            san,
            http,
            clock,
            store: memory,
            keys: keys(),
        },
        idp,
        jti: AtomicU32::new(0),
    }
}

fn now_secs(f: &Fixture) -> i64 {
    now(&f.h).timestamp()
}

impl Fixture {
    /// The claims of a good SET for `dev`: one event, for `sub_id`.
    fn claims(&self, event: &str, body: &Value, sub_id: &Value) -> Value {
        let n = self.jti.fetch_add(1, Ordering::Relaxed);
        json!({
            "iss": IDP,
            "aud": PUSH,
            "iat": now_secs(self),
            "jti": format!("set-{n}"),
            "sub_id": sub_id,
            "events": {event: body},
        })
    }

    fn sign(&self, claims: &Value) -> String {
        self.idp.sign(&json!({"typ": "secevent+jwt"}), claims)
    }

    async fn grant(&self, env: &str, end_user: &str) -> String {
        for key in ["crm", "zen"] {
            if self.h.san.get_integration(env, key).await.is_err() {
                self.h
                    .san
                    .create_integration(
                        env,
                        san_mateo::NewIntegration {
                            unique_key: key.to_owned(),
                            provider: key.to_owned(),
                            client_id: Some("c".to_owned()),
                            client_secret: Some(Secret::new("s")),
                            ..san_mateo::NewIntegration::default()
                        },
                    )
                    .await
                    .unwrap();
            }
        }
        self.h
            .san
            .create_grant(
                env,
                GrantSpec {
                    display_name: "agent".to_owned(),
                    end_user_id: end_user.to_owned(),
                    integrations: vec![GrantIntegration::new("crm", false)],
                    expires_in_ms: HOUR_MS,
                    max_uses: None,
                    require_purpose: false,
                    approval: san_mateo::store::ApprovalMode::None,
                    require_dpop: false,
                    dpop_jkt: None,
                },
            )
            .await
            .unwrap()
            .token
            .expose()
            .to_owned()
    }

    async fn revoked(&self, token: &str) -> bool {
        self.h
            .san
            .grant_view(token)
            .await
            .unwrap()
            .grant
            .revoked_at
            .is_some()
    }
}

fn iss_sub(sub: &str) -> Value {
    json!({"format": "iss_sub", "iss": IDP, "sub": sub})
}

struct Reply {
    status: StatusCode,
    body: Value,
}

async fn push(f: &Fixture, env: &str, set: &str, auth: Option<&str>, media: &str) -> Reply {
    let app = san_mateo::api::router(f.h.san.clone());
    let mut req = Request::builder()
        .method("POST")
        .uri(format!("/ssf/{env}/push"))
        .header("content-type", media);
    if let Some(a) = auth {
        req = req.header("authorization", a);
    }
    let res = app
        .oneshot(req.body(Body::from(set.to_owned())).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    Reply { status, body }
}

async fn push_dev(f: &Fixture, set: &str) -> Reply {
    push(f, "dev", set, None, "application/secevent+jwt").await
}

#[tokio::test]
async fn a_session_revoked_event_ends_each_live_grant_of_the_end_user() {
    let f = fixture();
    let root = f.grant("dev", "acme:u1").await;
    let child =
        f.h.san
            .narrow_grant(&root, NarrowSpec::default())
            .await
            .unwrap()
            .token
            .expose()
            .to_owned();
    let second = f.grant("dev", "acme:u1").await;
    let other = f.grant("dev", "acme:u2").await;
    let unprefixed = f.grant("dev", "u1").await;
    let corp = f.grant("corp", "acme:u1").await;

    let set = f.sign(&f.claims(
        CAEP_SESSION_REVOKED,
        &json!({"event_timestamp": now_secs(&f), "initiating_entity": "policy"}),
        &iss_sub("u1"),
    ));
    let r = push_dev(&f, &set).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.body);
    assert_eq!(r.body, Value::Null, "202 has no body");

    for t in [&root, &child, &second] {
        assert!(f.revoked(t).await, "a grant of acme:u1 is revoked");
    }
    for t in [&other, &unprefixed, &corp] {
        assert!(!f.revoked(t).await, "another end user or environment");
    }
    // The grant proxy refuses the revoked grants.
    let check =
        f.h.san
            .grant_preflight(&child, "crm", "GET", san_mateo::CallPurpose::default())
            .await
            .unwrap();
    assert!(!check.allowed());
}

#[tokio::test]
async fn a_replayed_set_changes_nothing() {
    let f = fixture();
    let first = f.grant("dev", "acme:u1").await;
    let set = f.sign(&f.claims(CAEP_SESSION_REVOKED, &json!({}), &iss_sub("u1")));
    let outcome =
        f.h.san
            .receive_signal("dev", None, &set)
            .await
            .unwrap()
            .unwrap();
    assert_eq!(
        outcome,
        SignalOutcome::Revoked {
            event: CAEP_SESSION_REVOKED.to_owned(),
            end_user_id: "acme:u1".to_owned(),
            grants: 1,
        }
    );
    assert!(f.revoked(&first).await);
    // The person signs in again. A replay of the old SET must not end the
    // new grant.
    f.h.clock.advance(chrono::Duration::minutes(5));
    let fresh = f.grant("dev", "acme:u1").await;
    let outcome = f.h.san.receive_signal("dev", None, &set).await.unwrap();
    assert_eq!(outcome, Ok(SignalOutcome::Replayed));
    let r = push_dev(&f, &set).await;
    assert_eq!(r.status, StatusCode::ACCEPTED);
    assert!(!f.revoked(&fresh).await);
}

#[tokio::test]
async fn verification_and_other_events_are_accepted_and_change_nothing() {
    let f = fixture();
    let g = f.grant("dev", "acme:u1").await;
    let verify = json!({"format": "opaque", "id": "stream-1"});
    let set = f.sign(&f.claims(SSF_VERIFICATION, &json!({"state": "abc"}), &verify));
    assert_eq!(
        f.h.san.receive_signal("dev", None, &set).await.unwrap(),
        Ok(SignalOutcome::Verified)
    );
    for (event, body) in [
        (
            CAEP_CREDENTIAL_CHANGE,
            json!({"credential_type": "password", "change_type": "update"}),
        ),
        (
            CAEP_CREDENTIAL_CHANGE,
            json!({"credential_type": "fido2-roaming", "change_type": "create"}),
        ),
        (
            "https://schemas.openid.net/secevent/caep/event-type/assurance-level-change",
            json!({"namespace": "NIST-AAL", "current_level": "aal1"}),
        ),
    ] {
        let set = f.sign(&f.claims(event, &body, &iss_sub("u1")));
        assert_eq!(
            f.h.san.receive_signal("dev", None, &set).await.unwrap(),
            Ok(SignalOutcome::Ignored {
                event: event.to_owned()
            })
        );
    }
    assert!(!f.revoked(&g).await);
    // A credential that is revoked ends the grants.
    let body = json!({"credential_type": "fido2-roaming", "change_type": "revoke"});
    let set = f.sign(&f.claims(CAEP_CREDENTIAL_CHANGE, &body, &iss_sub("u1")));
    assert_eq!(push_dev(&f, &set).await.status, StatusCode::ACCEPTED);
    assert!(f.revoked(&g).await);
}

/// The other event type URI of a vendor. It sorts before each CAEP URI.
const ALT_BEFORE: &str = "https://acme.example/event-type/session-revoked";
/// The same, but it sorts after each CAEP and RISC URI.
const ALT_AFTER: &str = "https://zeta.example/event-type/session-revoked";

#[tokio::test]
async fn a_set_revokes_when_any_of_its_events_revokes() {
    let created = json!({"credential_type": "password", "change_type": "create"});
    let updated = json!({"credential_type": "password", "change_type": "update"});
    for (events, event) in [
        (
            json!({ALT_BEFORE: {}, CAEP_SESSION_REVOKED: {}}),
            CAEP_SESSION_REVOKED,
        ),
        (
            json!({ALT_AFTER: {}, CAEP_SESSION_REVOKED: {}}),
            CAEP_SESSION_REVOKED,
        ),
        (
            json!({CAEP_CREDENTIAL_CHANGE: created, RISC_ACCOUNT_DISABLED: {}}),
            RISC_ACCOUNT_DISABLED,
        ),
        (
            json!({CAEP_CREDENTIAL_CHANGE: updated, CAEP_SESSION_REVOKED: {}}),
            CAEP_SESSION_REVOKED,
        ),
        (
            json!({SSF_VERIFICATION: {}, RISC_ACCOUNT_DISABLED: {}, CAEP_SESSION_REVOKED: {}}),
            CAEP_SESSION_REVOKED,
        ),
        (
            json!({SSF_VERIFICATION: {}, "https://zeta.example/x": {}, RISC_ACCOUNT_DISABLED: {}}),
            RISC_ACCOUNT_DISABLED,
        ),
    ] {
        let f = fixture();
        let g = f.grant("dev", "acme:u1").await;
        let other = f.grant("dev", "acme:u2").await;
        let mut claims = f.claims(CAEP_SESSION_REVOKED, &json!({}), &iss_sub("u1"));
        claims["events"] = events.clone();
        let set = f.sign(&claims);
        assert_eq!(
            f.h.san.receive_signal("dev", None, &set).await.unwrap(),
            Ok(SignalOutcome::Revoked {
                event: event.to_owned(),
                end_user_id: "acme:u1".to_owned(),
                grants: 1,
            }),
            "{events}"
        );
        assert!(f.revoked(&g).await, "{events}");
        assert!(!f.revoked(&other).await, "{events}");
        // The SET is one use, with any number of events.
        assert_eq!(
            f.h.san.receive_signal("dev", None, &set).await.unwrap(),
            Ok(SignalOutcome::Replayed)
        );
    }
}

#[tokio::test]
async fn a_set_with_no_revoking_event_changes_nothing() {
    let f = fixture();
    let g = f.grant("dev", "acme:u1").await;
    let mut claims = f.claims(ALT_BEFORE, &json!({}), &iss_sub("u1"));
    claims["events"][ALT_AFTER] = json!({});
    assert_eq!(
        f.h.san
            .receive_signal("dev", None, &f.sign(&claims))
            .await
            .unwrap(),
        Ok(SignalOutcome::Ignored {
            event: ALT_BEFORE.to_owned()
        })
    );
    // The place of the verification event does not matter.
    claims["events"][SSF_VERIFICATION] = json!({});
    assert_eq!(
        f.h.san
            .receive_signal("dev", None, &f.sign(&claims))
            .await
            .unwrap(),
        Ok(SignalOutcome::Verified)
    );
    assert!(!f.revoked(&g).await);
}

/// With no `sub_id`, the subject comes from the revoking events. Another
/// event does not give it.
#[tokio::test]
async fn the_revoking_events_of_a_set_name_one_end_user() {
    let email = |id: &str| json!({"subject": {"format": "email", "email": id}});
    let f = fixture();
    let a = f.grant("dev", "a@example.com").await;
    let b = f.grant("dev", "b@example.com").await;
    let legacy = |events: Value| {
        let mut claims = f.claims(RISC_ACCOUNT_DISABLED, &json!({}), &Value::Null);
        claims["iss"] = json!(LEGACY);
        claims["events"] = events;
        claims.as_object_mut().unwrap().remove("sub_id");
        f.sign(&claims)
    };

    // Two persons in one SET: the operator of the transmitter sees a 400.
    let set = legacy(json!({
        CAEP_SESSION_REVOKED: email("a@example.com"),
        RISC_ACCOUNT_DISABLED: email("b@example.com"),
    }));
    let r = push_dev(&f, &set).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_eq!(r.body["err"], "invalid_request");
    assert!(!f.revoked(&a).await && !f.revoked(&b).await);

    // One revoking event has no subject: the other one names the person.
    let set = legacy(json!({
        ALT_BEFORE: email("b@example.com"),
        CAEP_SESSION_REVOKED: {},
        RISC_ACCOUNT_DISABLED: email("a@example.com"),
    }));
    let r = push_dev(&f, &set).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.body);
    assert!(f.revoked(&a).await);
    assert!(
        !f.revoked(&b).await,
        "only a revoking event gives a subject"
    );
}

/// The end of one session of the transmitter does not revoke, and it does
/// not hide another event that revokes.
#[tokio::test]
async fn the_end_of_one_session_does_not_hide_a_revoking_event() {
    let f = fixture();
    let g = f.grant("dev", "a@example.com").await;
    let one_session = json!({"subject": {
        "format": "complex",
        "session": {"format": "opaque", "id": "s-1"},
    }});
    let mut claims = f.claims(CAEP_SESSION_REVOKED, &one_session, &Value::Null);
    claims["iss"] = json!(LEGACY);
    claims.as_object_mut().unwrap().remove("sub_id");
    claims["events"][ALT_AFTER] = json!({});
    assert_eq!(
        f.h.san
            .receive_signal("dev", None, &f.sign(&claims))
            .await
            .unwrap(),
        Ok(SignalOutcome::Ignored {
            event: CAEP_SESSION_REVOKED.to_owned()
        })
    );
    assert!(!f.revoked(&g).await);

    claims["events"][RISC_ACCOUNT_DISABLED] =
        json!({"subject": {"format": "email", "email": "a@example.com"}});
    assert_eq!(
        f.h.san
            .receive_signal("dev", None, &f.sign(&claims))
            .await
            .unwrap(),
        Ok(SignalOutcome::Revoked {
            event: RISC_ACCOUNT_DISABLED.to_owned(),
            end_user_id: "a@example.com".to_owned(),
            grants: 1,
        })
    );
    assert!(f.revoked(&g).await);
}

#[tokio::test]
async fn a_legacy_risc_event_names_its_subject_inside_the_event() {
    let f = fixture();
    let g = f.grant("dev", "a@example.com").await;
    let mut claims = f.claims(
        RISC_ACCOUNT_DISABLED,
        &json!({
            "subject": {"format": "email", "email": "a@example.com"},
            "reason": "hijacking",
        }),
        &Value::Null,
    );
    claims["iss"] = json!(LEGACY);
    claims.as_object_mut().unwrap().remove("sub_id");
    let r = push_dev(&f, &f.sign(&claims)).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.body);
    assert!(f.revoked(&g).await);
}

#[tokio::test]
async fn a_complex_subject_names_the_person_in_its_user_member() {
    let f = fixture();
    let g = f.grant("dev", "acme:u1").await;
    let subject = json!({
        "format": "complex",
        "user": iss_sub("u1"),
        "session": {"format": "opaque", "id": "s-1"},
    });
    let set = f.sign(&f.claims(CAEP_SESSION_REVOKED, &json!({}), &subject));
    assert_eq!(push_dev(&f, &set).await.status, StatusCode::ACCEPTED);
    assert!(f.revoked(&g).await);
}

/// A San Mateo transmitter names no person when a holder ends its own
/// grant (#151). Such a SET is not an error of the transmitter.
#[tokio::test]
async fn a_session_revoked_event_for_one_session_changes_nothing() {
    let f = fixture();
    let g = f.grant("dev", "acme:u1").await;
    let session = json!({"format": "opaque", "id": "s-1"});
    let only_session = json!({"format": "complex", "session": session});
    let set = f.sign(&f.claims(CAEP_SESSION_REVOKED, &json!({}), &only_session));
    assert_eq!(push_dev(&f, &set).await.status, StatusCode::ACCEPTED);
    assert_eq!(
        f.h.san.receive_signal("dev", None, &set).await.unwrap(),
        Ok(SignalOutcome::Ignored {
            event: CAEP_SESSION_REVOKED.to_owned()
        })
    );
    // An account event is about a person. A `user` that this receiver does
    // not read is a wrong configuration. Both stay visible.
    let other_user = json!({
        "format": "complex",
        "user": {"format": "email", "email": "a@example.com"},
        "session": session,
    });
    for (event, subject) in [
        (RISC_ACCOUNT_DISABLED, &only_session),
        (CAEP_SESSION_REVOKED, &other_user),
        (CAEP_SESSION_REVOKED, &json!({"format": "complex"})),
    ] {
        let set = f.sign(&f.claims(event, &json!({}), subject));
        let r = push_dev(&f, &set).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{event} {subject}");
    }
    assert!(!f.revoked(&g).await);
}

#[tokio::test]
async fn each_bad_set_is_refused_with_an_rfc_8935_error() {
    let f = fixture();
    let g = f.grant("dev", "acme:u1").await;
    let good = || f.claims(CAEP_SESSION_REVOKED, &json!({}), &iss_sub("u1"));
    let other_key = SigningKey::p256("idp-1");
    let mut cases: Vec<(String, &str)> = vec![
        ("not a jwt".to_owned(), "invalid_request"),
        (
            other_key.sign(&json!({"typ": "secevent+jwt"}), &good()),
            "invalid_key",
        ),
        (f.idp.sign(&json!({"typ": "JWT"}), &good()), "invalid_key"),
    ];
    let mut add = |edit: &dyn Fn(&mut Value), err: &'static str| {
        let mut c = good();
        edit(&mut c);
        cases.push((f.sign(&c), err));
    };
    add(
        &|c| c["iss"] = json!("https://evil.example.com"),
        "invalid_issuer",
    );
    add(
        &|c| c["aud"] = json!("https://other.example.com"),
        "invalid_audience",
    );
    add(&|c| c["sub"] = json!("u1"), "invalid_request");
    add(&|c| c["exp"] = json!(now_secs(&f) + 60), "invalid_request");
    add(
        &|c| {
            c.as_object_mut().unwrap().remove("jti");
        },
        "invalid_request",
    );
    add(
        &|c| {
            c.as_object_mut().unwrap().remove("iat");
        },
        "invalid_request",
    );
    add(&|c| c["events"] = json!({}), "invalid_request");
    add(&|c| c["iat"] = json!(now_secs(&f) + 120), "invalid_request");
    add(
        &|c| c["iat"] = json!(now_secs(&f) - 24 * 3600),
        "invalid_request",
    );
    add(
        &|c| c["sub_id"] = json!({"format": "email", "email": "a@example.com"}),
        "invalid_request",
    );
    add(&|c| c["sub_id"] = iss_sub(""), "invalid_request");
    add(
        &|c| {
            c.as_object_mut().unwrap().remove("sub_id");
        },
        "invalid_request",
    );
    for (set, err) in cases {
        let r = push_dev(&f, &set).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{err}: {}", r.body);
        assert_eq!(r.body["err"], err, "{}", r.body);
        assert!(r.body["description"].is_string());
    }
    assert!(!f.revoked(&g).await, "no refused SET revokes");
}

#[tokio::test]
async fn the_route_checks_the_media_type_and_the_environment() {
    let f = fixture();
    let set = f.sign(&f.claims(CAEP_SESSION_REVOKED, &json!({}), &iss_sub("u1")));
    let r = push(&f, "dev", &set, None, "application/json").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.body["err"], "invalid_request");
    let r = push(
        &f,
        "dev",
        &set,
        None,
        "application/secevent+jwt; charset=utf-8",
    )
    .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.body);
    for env in ["prod", "nope"] {
        let r = push(&f, env, &set, None, "application/secevent+jwt").await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{env}");
        assert_eq!(r.body["err"], "invalid_request");
    }
    let big = "a".repeat(17 * 1024);
    let r = push(&f, "dev", &big, None, "application/secevent+jwt").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_transmitter_with_an_authorization_setting_needs_the_header() {
    let f = fixture();
    let g = f.grant("corp", "x-1").await;
    let mut claims = f.claims(
        CAEP_SESSION_REVOKED,
        &json!({}),
        &json!({"format": "opaque", "id": "x-1"}),
    );
    claims["aud"] = json!(CORP_AUD);
    let set = f.sign(&claims);
    let media = "application/secevent+jwt";
    for auth in [None, Some("Bearer wrong")] {
        let r = push(&f, "corp", &set, auth, media).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{auth:?}");
        assert_eq!(r.body["err"], "authentication_failed");
    }
    assert!(!f.revoked(&g).await);
    // The default audience is not the audience of this transmitter.
    let mut push_aud = claims.clone();
    push_aud["aud"] = json!("https://sm.example.com/ssf/corp/push");
    push_aud["jti"] = json!("other");
    let r = push(&f, "corp", &f.sign(&push_aud), Some(AUTH), media).await;
    assert_eq!(r.body["err"], "invalid_audience", "{}", r.body);
    // The key set comes from the jwks_uri.
    let r = push(&f, "corp", &set, Some(AUTH), media).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.body);
    assert!(f.revoked(&g).await);
    assert!(f.h.http.requests().iter().any(|q| q.url == IDP_KEYS));
}

#[tokio::test]
async fn an_environment_refuses_a_bad_or_doubled_transmitter() {
    let base = || {
        SanMateo::builder()
            .server_url(SERVER)
            .store(Arc::new(MemoryStore::new()))
            .key_ring(keys())
            .transport(Arc::new(MemoryTransport::new()))
    };
    let mut env = EnvironmentConfig::new("dev", SECRET);
    env.signal_issuers = vec![SignalIssuer::new(IDP)];
    assert!(base().environment(env).build().is_err(), "no key source");
    let mut t = SignalIssuer::new(IDP);
    t.jwks_uri = Some(IDP_KEYS.to_owned());
    let mut env = EnvironmentConfig::new("dev", SECRET);
    env.signal_issuers = vec![t.clone(), t];
    let err = base().environment(env).build().err().unwrap().to_string();
    assert!(err.contains("listed twice"), "{err}");
}
