//! The auth modes that San Mateo makes tokens for: `TWO_STEP`, `JWT`, `APP`
//! (GitHub App installations) and `OAUTH1` (`AC6a`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::*;
use san_mateo::credentials::Credentials;
use san_mateo::transport::HttpResponse;
use san_mateo::{
    ConnectOptions, Error, GetOptions, NewIntegration, ProxyRequest, Registry, Secret,
};
use serde_json::{Map, Value, json};

const PEM: &str = include_str!("data/test-only-rsa-pkcs8.pem");

const MODES: &str = r#"
tstep:
    auth_mode: TWO_STEP
    token_url: https://auth.tstep.example.com/token
    token_headers:
        authorization: Basic ${base64(${credentials.username}:${credentials.password})}
    token_params:
        grant: password
    token_response:
        token: data.token
        token_expiration: data.expires_in
        token_expiration_strategy: expireIn
    credentials:
        username: {type: string}
        password: {type: string, secret: true}
    proxy:
        base_url: https://api.tstep.example.com
jwtp:
    auth_mode: JWT
    signature:
        protocol: RSA
    token:
        signing_key: ${credentials.privateKey}
        expires_in_ms: 600000
        payload:
            iss: ${credentials.issuer}
    credentials:
        privateKey: {type: string, secret: true}
        issuer: {type: string}
    proxy:
        base_url: https://api.jwt.example.com
ghapp:
    auth_mode: APP
    authorization_url: ${connectionConfig.appPublicLink}/installations/new
    token_url: https://api.gh.example.com/app/installations/${connectionConfig.installation_id}/access_tokens
    connection_config:
        installation_id: {type: string, pattern: "^[0-9]+$", automated: true}
    proxy:
        base_url: https://api.gh.example.com
o1:
    auth_mode: OAUTH1
    request_url: https://o1.example.com/oauth/request_token
    authorization_url: https://o1.example.com/oauth/authorize
    token_url: https://o1.example.com/oauth/access_token
    proxy:
        base_url: https://api.o1.example.com
"#;

async fn modes() -> Harness {
    let h = harness_with_catalog(Registry::new(), MODES);
    for (key, id, secret, custom) in [
        ("tstep", None, None, vec![]),
        ("jwtp", None, None, vec![]),
        (
            "ghapp",
            Some("4242"),
            Some(PEM),
            vec![("app_link", "https://github.example.com/apps/sm-test/")],
        ),
        ("o1", Some("ck-1"), Some("cs-1"), vec![]),
    ] {
        h.san
            .create_integration(
                "dev",
                NewIntegration {
                    unique_key: key.to_owned(),
                    provider: key.to_owned(),
                    client_id: id.map(str::to_owned),
                    client_secret: secret.map(Secret::new),
                    custom: custom
                        .into_iter()
                        .map(|(k, v)| (k.to_owned(), v.to_owned()))
                        .collect(),
                    ..NewIntegration::default()
                },
            )
            .await
            .unwrap();
    }
    h
}

fn fields(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        other => panic!("{other}"),
    }
}

fn claims(jwt: &str) -> (Value, Value) {
    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3, "{jwt}");
    let dec = |p: &str| serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p).unwrap()).unwrap();
    (dec(parts[0]), dec(parts[1]))
}

fn oauth_params(header: &str) -> BTreeMap<String, String> {
    header
        .strip_prefix("OAuth ")
        .unwrap()
        .split(", ")
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap();
            (
                k.to_owned(),
                percent_encoding::percent_decode_str(v.trim_matches('"'))
                    .decode_utf8()
                    .unwrap()
                    .into_owned(),
            )
        })
        .collect()
}

#[tokio::test]
async fn two_step_connects_and_gets_a_new_token_when_it_expires() {
    let h = modes().await;
    h.http.reply(
        "POST",
        "https://auth.tstep.example.com/token",
        HttpResponse::json(200, &json!({"data": {"token": "tk-1", "expires_in": 3600}})),
    );
    let token = session(&h).await;
    // A required field is missing.
    assert!(matches!(
        h.san
            .connect_two_step(&token, "tstep", fields(json!({"username": "u"})), ConnectOptions::default())
            .await,
        Err(Error::MissingField(f)) if f == "password"
    ));
    let conn = h
        .san
        .connect_two_step(
            &token,
            "tstep",
            fields(json!({"username": "u", "password": "p"})),
            ConnectOptions::default(),
        )
        .await
        .unwrap();
    let sent = &h.http.requests_to("https://auth.tstep.example.com/token")[0];
    assert_eq!(sent.header_value("authorization"), Some("Basic dTpw"));
    assert_eq!(
        serde_json::from_slice::<Value>(&sent.body).unwrap(),
        json!({"grant": "password"})
    );
    match &conn.credentials {
        Credentials::TwoStep(c) => {
            assert_eq!(c.token.expose(), "tk-1");
            assert_eq!(c.expires_at, Some(start() + chrono::Duration::hours(1)));
            assert_eq!(c.fields["username"], "u");
        }
        _ => panic!("the credentials have the wrong mode"),
    }
    // The stored row is sealed: no plaintext password.
    let row = san_mateo::store::Store::get_connection(
        h.store.as_ref(),
        "dev",
        "tstep",
        &conn.connection_id,
    )
    .await
    .unwrap()
    .unwrap();
    assert_sealed(&row.credentials);

    // The proxy sends the token as a bearer token.
    h.http.reply(
        "GET",
        "https://api.tstep.example.com/me",
        HttpResponse::new(200, "{}"),
    );
    h.san
        .proxy("dev", &conn.key(), ProxyRequest::get("/me"))
        .await
        .unwrap();
    let sent = &h.http.requests_to("https://api.tstep.example.com/me")[0];
    assert_eq!(sent.header_value("authorization"), Some("Bearer tk-1"));

    // Near the expiry, a read gets a new token with the stored fields.
    h.http.reply(
        "POST",
        "https://auth.tstep.example.com/token",
        HttpResponse::json(200, &json!({"data": {"token": "tk-2", "expires_in": 3600}})),
    );
    h.clock.advance(chrono::Duration::minutes(59));
    let fresh = h
        .san
        .get_connection("dev", &conn.key(), GetOptions::default())
        .await
        .unwrap();
    match &fresh.credentials {
        Credentials::TwoStep(c) => assert_eq!(c.token.expose(), "tk-2"),
        _ => panic!("the credentials have the wrong mode"),
    }
    let calls = h.http.requests_to("https://auth.tstep.example.com/token");
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1].header_value("authorization"), Some("Basic dTpw"));
}

#[tokio::test]
async fn two_step_errors() {
    let h = modes().await;
    let token = session(&h).await;
    let creds = || fields(json!({"username": "u", "password": "p"}));
    h.http.reply(
        "POST",
        "https://auth.tstep.example.com/token",
        HttpResponse::json(401, &json!({"message": "bad login"})),
    );
    match h
        .san
        .connect_two_step(&token, "tstep", creds(), ConnectOptions::default())
        .await
    {
        Err(Error::Provider {
            code,
            status,
            message,
        }) => {
            assert_eq!(code, "token_exchange_failed");
            assert_eq!(status, Some(401));
            assert_eq!(message, "bad login");
        }
        _ => panic!("the credentials have the wrong mode"),
    }
    h.http.reply(
        "POST",
        "https://auth.tstep.example.com/token",
        HttpResponse::json(200, &json!({"data": {}})),
    );
    assert!(matches!(
        h.san
            .connect_two_step(&token, "tstep", creds(), ConnectOptions::default())
            .await,
        Err(Error::Provider {
            code: "token_exchange_failed",
            ..
        })
    ));
    h.http.reply(
        "POST",
        "https://auth.tstep.example.com/token",
        HttpResponse::new(200, "not json"),
    );
    assert!(matches!(
        h.san
            .connect_two_step(&token, "tstep", creds(), ConnectOptions::default())
            .await,
        Err(Error::Provider {
            code: "token_exchange_failed",
            ..
        })
    ));
    // A reserved field.
    let mut bad = creds();
    bad.insert("token".to_owned(), json!("x"));
    assert!(matches!(
        h.san
            .connect_two_step(&token, "tstep", bad, ConnectOptions::default())
            .await,
        Err(Error::Invalid(_))
    ));
    // The wrong mode.
    assert!(matches!(
        h.san
            .connect_jwt(&token, "tstep", creds(), ConnectOptions::default())
            .await,
        Err(Error::UnsupportedAuthMode(_))
    ));
}

#[tokio::test]
async fn jwt_connections_sign_a_new_token_when_it_expires() {
    let h = modes().await;
    let token = session(&h).await;
    let creds = fields(json!({"privateKey": PEM, "issuer": "me"}));
    let conn = h
        .san
        .connect_jwt(&token, "jwtp", creds, ConnectOptions::default())
        .await
        .unwrap();
    let Credentials::Jwt(c) = &conn.credentials else {
        panic!("the credentials have the wrong mode")
    };
    let (header, payload) = claims(c.token.expose());
    assert_eq!(header["alg"], "RS256");
    assert_eq!(payload["iss"], "me");
    assert_eq!(payload["iat"], start().timestamp());
    assert_eq!(payload["exp"], start().timestamp() + 600);
    assert_eq!(c.expires_at, Some(start() + chrono::Duration::minutes(10)));

    h.clock.advance(chrono::Duration::minutes(9));
    let fresh = h
        .san
        .get_connection("dev", &conn.key(), GetOptions::default())
        .await
        .unwrap();
    let Credentials::Jwt(f) = &fresh.credentials else {
        panic!()
    };
    let (_, payload) = claims(f.token.expose());
    assert_eq!(payload["iat"], start().timestamp() + 540);

    // A bad key fails.
    assert!(matches!(
        h.san
            .connect_jwt(
                &token,
                "jwtp",
                fields(json!({"privateKey": "nope", "issuer": "me"})),
                ConnectOptions::default()
            )
            .await,
        Err(Error::Invalid(_))
    ));
}

#[tokio::test]
async fn github_app_install_flow() {
    let h = modes().await;
    let token = session(&h).await;
    let url = h
        .san
        .oauth_start(&token, "ghapp", ConnectOptions::default())
        .await
        .unwrap();
    assert!(url.starts_with("https://github.example.com/apps/sm-test/installations/new?state="));
    let state = query_of(&url)["state"].clone();
    let token_url = "https://api.gh.example.com/app/installations/77/access_tokens";
    h.http.reply(
        "POST",
        token_url,
        HttpResponse::json(
            201,
            &json!({"token": "ghs_1", "expires_at": "2023-11-14T23:13:20Z"}),
        ),
    );
    // A bad installation id.
    let bad = BTreeMap::from([
        ("installation_id".to_owned(), "77/../1".to_owned()),
        ("state".to_owned(), state.clone()),
    ]);
    assert!(matches!(
        h.san.oauth_callback(&bad).await,
        Err(Error::Invalid(_))
    ));

    let url = h
        .san
        .oauth_start(&token, "ghapp", ConnectOptions::default())
        .await
        .unwrap();
    let state = query_of(&url)["state"].clone();
    let cb = BTreeMap::from([
        ("installation_id".to_owned(), "77".to_owned()),
        ("setup_action".to_owned(), "install".to_owned()),
        ("state".to_owned(), state),
    ]);
    let conn = h.san.oauth_callback(&cb).await.unwrap();
    assert_eq!(conn.connection_config["installation_id"], "77");
    match &conn.credentials {
        Credentials::App(c) => {
            assert_eq!(c.access_token.expose(), "ghs_1");
            assert_eq!(c.expires_at, Some(start() + chrono::Duration::hours(1)));
        }
        _ => panic!("the credentials have the wrong mode"),
    }
    let sent = &h.http.requests_to(token_url)[0];
    let jwt = sent
        .header_value("authorization")
        .unwrap()
        .strip_prefix("Bearer ")
        .unwrap();
    let (header, payload) = claims(jwt);
    assert_eq!(header["alg"], "RS256");
    assert_eq!(payload["iss"], "4242");
    assert_eq!(payload["iat"], start().timestamp() - 60);
    assert_eq!(payload["exp"], start().timestamp() + 540);

    // A new installation token near the expiry.
    h.http.reply(
        "POST",
        token_url,
        HttpResponse::json(
            201,
            &json!({"token": "ghs_2", "expires_at": "2023-11-15T00:13:20Z"}),
        ),
    );
    h.clock.advance(chrono::Duration::minutes(58));
    let fresh = h
        .san
        .get_connection("dev", &conn.key(), GetOptions::default())
        .await
        .unwrap();
    match &fresh.credentials {
        Credentials::App(c) => assert_eq!(c.access_token.expose(), "ghs_2"),
        _ => panic!("the credentials have the wrong mode"),
    }

    // Without the app link the flow cannot start.
    h.san
        .update_integration(
            "dev",
            "ghapp",
            san_mateo::IntegrationPatch {
                custom: Some(BTreeMap::new()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let token = session(&h).await;
    assert!(matches!(
        h.san
            .oauth_start(&token, "ghapp", ConnectOptions::default())
            .await,
        Err(Error::MissingField(f)) if f == "app_link"
    ));
}

#[tokio::test]
async fn oauth1_flow_and_signed_proxy_calls() {
    let h = modes().await;
    h.http.reply(
        "POST",
        "https://o1.example.com/oauth/request_token",
        HttpResponse::new(
            200,
            "oauth_token=temp-1&oauth_token_secret=temp-secret&oauth_callback_confirmed=true",
        ),
    );
    let token = session(&h).await;
    let url = h
        .san
        .oauth_start(&token, "o1", ConnectOptions::default())
        .await
        .unwrap();
    assert_eq!(
        url,
        "https://o1.example.com/oauth/authorize?oauth_token=temp-1"
    );
    let req = &h
        .http
        .requests_to("https://o1.example.com/oauth/request_token")[0];
    let p = oauth_params(req.header_value("authorization").unwrap());
    assert_eq!(p["oauth_consumer_key"], "ck-1");
    assert_eq!(p["oauth_callback"], format!("{SERVER}/oauth/callback"));
    assert_eq!(p["oauth_signature_method"], "HMAC-SHA1");
    assert!(!p.contains_key("oauth_token"));

    h.http.reply(
        "POST",
        "https://o1.example.com/oauth/access_token",
        HttpResponse::new(200, "oauth_token=at-1&oauth_token_secret=ats-1&user_id=9"),
    );
    // A wrong temporary token finds no flow.
    let wrong = BTreeMap::from([
        ("oauth_token".to_owned(), "temp-2".to_owned()),
        ("oauth_verifier".to_owned(), "v".to_owned()),
    ]);
    assert!(matches!(
        h.san.oauth_callback(&wrong).await,
        Err(Error::InvalidOAuthState)
    ));
    let cb = BTreeMap::from([
        ("oauth_token".to_owned(), "temp-1".to_owned()),
        ("oauth_verifier".to_owned(), "ver-1".to_owned()),
    ]);
    let conn = h.san.oauth_callback(&cb).await.unwrap();
    match &conn.credentials {
        Credentials::OAuth1(c) => {
            assert_eq!(c.oauth_token.expose(), "at-1");
            assert_eq!(c.oauth_token_secret.expose(), "ats-1");
            assert_eq!(c.raw["user_id"], "9");
        }
        _ => panic!("the credentials have the wrong mode"),
    }
    let req = &h
        .http
        .requests_to("https://o1.example.com/oauth/access_token")[0];
    let p = oauth_params(req.header_value("authorization").unwrap());
    assert_eq!(p["oauth_token"], "temp-1");
    assert_eq!(p["oauth_verifier"], "ver-1");
    // The flow is single use.
    assert!(matches!(
        h.san.oauth_callback(&cb).await,
        Err(Error::InvalidOAuthState)
    ));

    // The proxy signs each call with the access token.
    h.http.reply(
        "GET",
        "https://api.o1.example.com/me",
        HttpResponse::new(200, "{}"),
    );
    h.san
        .proxy(
            "dev",
            &conn.key(),
            ProxyRequest::get("/me").query("a", "b c"),
        )
        .await
        .unwrap();
    let sent = &h.http.requests_to("https://api.o1.example.com/me")[0];
    let auth = sent.header_value("authorization").unwrap();
    let p = oauth_params(auth);
    assert_eq!(p["oauth_token"], "at-1");
    let signer = san_mateo::oauth1::Signer {
        consumer_key: "ck-1",
        consumer_secret: "cs-1",
        token: Some("at-1"),
        token_secret: "ats-1",
        method: san_mateo::provider::OAuth1SignatureMethod::HmacSha1,
        timestamp: p["oauth_timestamp"].parse().unwrap(),
        nonce: &p["oauth_nonce"],
        extra: Vec::new(),
    };
    assert_eq!(
        p["oauth_signature"],
        signer.signature("GET", &sent.url, &[]).unwrap()
    );
}

#[tokio::test]
async fn oauth1_errors() {
    let h = modes().await;
    let token = session(&h).await;
    h.http.reply(
        "POST",
        "https://o1.example.com/oauth/request_token",
        HttpResponse::new(401, "oauth_problem=signature_invalid"),
    );
    assert!(matches!(
        h.san
            .oauth_start(&token, "o1", ConnectOptions::default())
            .await,
        Err(Error::Provider {
            code: "request_token_failed",
            status: Some(401),
            ..
        })
    ));
    h.http.reply(
        "POST",
        "https://o1.example.com/oauth/request_token",
        HttpResponse::new(200, "nothing=here"),
    );
    assert!(matches!(
        h.san
            .oauth_start(&token, "o1", ConnectOptions::default())
            .await,
        Err(Error::Provider {
            code: "request_token_failed",
            ..
        })
    ));
}

/// A provider names a denied request token in one of two shapes. X/Twitter
/// sends only `denied`. Each shape ends the flow and tells the integrator.
#[tokio::test]
async fn an_oauth1_denial_ends_the_flow_in_each_callback_shape() {
    for shape in [&["denied"][..], &["oauth_token", "denied"][..]] {
        let h = modes().await;
        let token = session(&h).await;
        h.http.reply(
            "POST",
            "https://o1.example.com/oauth/request_token",
            HttpResponse::new(200, "oauth_token=t2&oauth_token_secret=s2"),
        );
        h.san
            .oauth_start(&token, "o1", ConnectOptions::default())
            .await
            .unwrap();
        let callback = |t: &str| -> BTreeMap<String, String> {
            shape
                .iter()
                .map(|k| ((*k).to_owned(), t.to_owned()))
                .collect()
        };

        // An unknown or empty request token finds no flow.
        for t in ["other", ""] {
            assert!(
                matches!(
                    h.san.oauth_callback(&callback(t)).await,
                    Err(Error::InvalidOAuthState)
                ),
                "{shape:?} {t:?}"
            );
        }

        // The user said no.
        let denied = h.san.oauth_callback(&callback("t2")).await;
        let Err(Error::Provider { code, message, .. }) = denied else {
            panic!("{shape:?} did not give a provider error");
        };
        assert_eq!(code, "authorization_denied", "{shape:?}");
        assert!(!message.contains("t2"), "the message has the request token");

        h.san.flush().await;
        let hooks = webhooks_sent(&h);
        assert_eq!(hooks.len(), 1, "{shape:?}");
        assert_eq!(hooks[0]["success"], false);
        assert_eq!(hooks[0]["authMode"], "OAUTH1");
        assert_eq!(hooks[0]["error"]["type"], "authorization_denied");

        // The denial used the flow.
        assert!(matches!(
            h.san.oauth_callback(&callback("t2")).await,
            Err(Error::InvalidOAuthState)
        ));
    }
}
