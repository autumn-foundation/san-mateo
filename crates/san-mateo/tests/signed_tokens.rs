//! `TWO_STEP` providers that take a token which San Mateo signs (issue
//! #225): the shapes are those of the Nango catalog.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::Request;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::{Harness, harness_with_catalog};
use san_mateo::model::IntegrationDefaults;
use san_mateo::transport::HttpResponse;
use san_mateo::{
    ConnectOptions, ConnectSessionInput, Connection, ConnectionKey, Credentials, Error, GetOptions,
    NewIntegration, ProxyRequest, Registry, Secret,
};
use serde_json::{Map, Value, json};
use tower::ServiceExt as _;

const PEM: &str = include_str!("data/test-only-rsa-pkcs8.pem");
const TOKEN_URL: &str = "https://auth.example.com/token";

const CATALOG: &str = r"
google:
    display_name: Google
    auth_mode: TWO_STEP
    signature: {protocol: RSA}
    body_format: form
    token:
        signing_key: ${credentials.privateKey}
        expires_in_ms: 3600000
        header: {alg: RS256, typ: JWT}
        payload:
            iss: ${credentials.email}
            aud: https://auth.example.com/token
            sub: ${credentials.delegate}
            jti: ${random}
    token_url: https://auth.example.com/token
    token_params:
        grant_type: urn:ietf:params:oauth:grant-type:jwt-bearer
        assertion: ${token}
    token_response: {token: access_token, token_expiration: expires_in}
    credentials:
        email: {type: string, title: Email}
        privateKey: {type: string, title: Private Key}
        delegate: {type: string, title: Delegate, optional: true}
    proxy: {base_url: https://api.example.com}
instance:
    display_name: Instance
    auth_mode: TWO_STEP
    signature: {protocol: RSA}
    token: {signing_key: '${credentials.privateKey}', payload: {iss: '${credentials.clientId}'}}
    token_url: https://auth.example.com/token
    token_params: {assertion: '${token}'}
    token_response: {token: access_token}
    token_response_metadata: [instance_url]
    credentials:
        clientId: {type: string, title: Client}
        privateKey: {type: string, title: Private Key}
    proxy: {base_url: '${connectionConfig.instance_url}'}
apple:
    display_name: Apple
    auth_mode: TWO_STEP
    body_format: form
    token_url: https://auth.example.com/token
    token_params:
        client_id: ${credentials.clientId}
        client_assertion: ${credentials.assertion}
    assertion:
        type: jwt
        key: ${assertionOption.privateKey}
        lifetimeInSeconds: 600
        header: {alg: PS256, 'x5t#S256': '${credentials.keyId}'}
        payload: {iss: '${credentials.clientId}', jti: '${random}'}
    token_response: {token: access_token, token_expiration: expires_in}
    credentials:
        clientId: {type: string, title: Client ID}
        keyId: {type: string, title: Key ID}
        assertion: {type: string, title: '', automated: true}
    assertion_option:
        privateKey: {type: string, title: Private Key, description: The key.}
    proxy: {base_url: https://api.example.com}
epic:
    display_name: Epic
    auth_mode: TWO_STEP
    body_format: form
    token_url: https://auth.example.com/token
    token_params: {client_assertion: '${credentials.assertion}', scope: '${credentials.scope}'}
    assertion:
        type: jwt
        key: ${credentials.privateKey}
        lifetimeInSeconds: '300'
        header: {alg: RS384, kid: '${credentials.keyId}'}
        payload: {iss: '${credentials.clientId}'}
    token_response: {token: access_token, token_expiration: expires_in}
    integration_config:
        clientId: {type: string, title: Client ID}
        keyId: {type: string, title: Key ID}
        privateKey: {type: string, title: Private Key, secret: true}
        scope: {type: string, title: Scope}
    credentials:
        assertion: {type: string, title: '', automated: true}
    connection_config:
        site: {type: string, title: Site}
    proxy: {base_url: https://api.example.com}
workday:
    display_name: Workday
    auth_mode: TWO_STEP
    body_format: form
    token_url: https://auth.example.com/token
    token_params: {assertion: '${credentials.assertion}'}
    assertion:
        type: jwt
        key: ${credentials.privateKey}
        lifetimeInSeconds: 300
        header: {alg: RS256}
        payload: {iss: '${credentials.clientId}'}
    additional_steps:
        - token_request_method: GET
          token_url: https://auth.example.com/second?t=${connectionConfig.tenant}
          token_headers: {authorization: 'Bearer ${step1.access_token}'}
        - token_url: ${step1.next}/third
          body_format: json
          token_params: {from: '${step2.half}'}
    token_response: {token: final}
    credentials:
        clientId: {type: string, title: Client ID}
        assertion: {type: string, title: '', automated: true}
        privateKey: {type: string, title: Private Key, secret: true}
    connection_config:
        tenant: {type: string, title: Tenant}
    proxy: {base_url: https://api.example.com}
hosted:
    display_name: Hosted
    auth_mode: TWO_STEP
    token_url: https://auth.example.com/token
    additional_steps:
        - token_url: https://${connectionConfig.host}/token
    token_response: {token: access_token}
    connection_config:
        host: {type: string, title: Host}
    proxy: {base_url: https://api.example.com}
saml:
    display_name: SAML
    auth_mode: TWO_STEP
    token_url: https://auth.example.com/token
    token_params: {assertion: '${credentials.assertion}'}
    assertion: {type: saml, key: '${assertionOption.privateKey}'}
    token_response: {token: access_token}
    credentials:
        assertion: {type: string, title: '', automated: true}
    assertion_option:
        privateKey: {type: string, title: Private Key}
    proxy: {base_url: https://api.example.com}
";

async fn ready() -> Harness {
    let h = harness_with_catalog(Registry::new(), CATALOG);
    for key in [
        "google", "instance", "apple", "epic", "workday", "hosted", "saml",
    ] {
        let app = key == "epic";
        let custom = [("keyId", "kid-1")];
        let new = NewIntegration {
            unique_key: key.to_owned(),
            provider: key.to_owned(),
            client_id: app.then(|| "app-1".to_owned()),
            client_secret: app.then(|| Secret::new(PEM)),
            scopes: vec!["system/Patient.read".to_owned(), "b".to_owned()],
            custom: custom
                .iter()
                .filter(|_| app)
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            ..NewIntegration::default()
        };
        h.san.create_integration("dev", new).await.unwrap();
    }
    let reply = json!({"access_token": "tok", "expires_in": 3600,
        "instance_url": "https://eu1.example.com", "next": "https://auth.example.com"});
    h.http
        .reply("POST", TOKEN_URL, HttpResponse::new(200, reply.to_string()));
    h
}

async fn token(h: &Harness, key: &str, config: Value) -> String {
    let Value::Object(connection_config) = config else {
        panic!("the config defaults must be an object")
    };
    let defaults = IntegrationDefaults {
        connection_config,
        ..IntegrationDefaults::default()
    };
    let input = ConnectSessionInput {
        allowed_integrations: vec![key.to_owned()],
        integrations_config_defaults: BTreeMap::from([(key.to_owned(), defaults)]),
        ..ConnectSessionInput::default()
    };
    let created = h.san.create_connect_session("dev", input).await.unwrap();
    created.token.expose().to_owned()
}

async fn connect(
    h: &Harness,
    key: &str,
    fields: Value,
    config: Value,
) -> Result<Connection, Error> {
    let Value::Object(fields) = fields else {
        panic!("the fields must be an object")
    };
    let token = token(h, key, config).await;
    h.san
        .connect_two_step(&token, key, fields, ConnectOptions::default())
        .await
}

/// The body of each `POST` to the token URL, as form or JSON values.
fn token_bodies(h: &Harness) -> Vec<BTreeMap<String, String>> {
    let sent = h.http.requests();
    sent.iter()
        .filter(|r| r.url == TOKEN_URL)
        .map(|r| {
            serde_json::from_slice(&r.body)
                .unwrap_or_else(|_| url::form_urlencoded::parse(&r.body).into_owned().collect())
        })
        .collect()
}

/// The header and the claims of a JWT.
fn read(jwt: &str) -> (Value, Value) {
    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3);
    let part = |p: &str| serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p).unwrap()).unwrap();
    (part(parts[0]), part(parts[1]))
}

async fn stored(h: &Harness, c: &Connection, force_refresh: bool) -> Map<String, Value> {
    let key = ConnectionKey::new(&c.provider_config_key, &c.connection_id);
    let options = GetOptions {
        force_refresh,
        ..GetOptions::default()
    };
    let c = h.san.get_connection("dev", &key, options).await.unwrap();
    let Credentials::TwoStep(t) = c.credentials else {
        panic!("not TWO_STEP credentials")
    };
    assert!(["tok", "last"].iter().any(|w| t.token.expose() == *w));
    t.fields
}

#[tokio::test]
async fn a_signed_token_goes_into_the_token_request() {
    let h = ready().await;
    // A paste into the one-line input drops the line breaks.
    let pasted = PEM.replace('\n', "");
    let fields = json!({"email": "svc@example.com", "privateKey": pasted, "delegate": ""});
    let c = connect(&h, "google", fields, json!({})).await.unwrap();
    stored(&h, &c, true).await;
    let bodies = token_bodies(&h);
    assert_eq!(bodies.len(), 2);
    let (header, claims) = read(&bodies[0]["assertion"]);
    assert_eq!(header, json!({"alg": "RS256", "typ": "JWT"}));
    let now = common::start().timestamp();
    assert_eq!(claims["iss"], "svc@example.com");
    assert_eq!(claims["iat"], now);
    assert_eq!(claims["exp"], now + 3600);
    // An optional field with no value makes no claim. Google refuses an
    // empty `sub`.
    assert!(claims.get("sub").is_none(), "{claims}");
    // Each token has its own id.
    let (_, second) = read(&bodies[1]["assertion"]);
    assert_ne!(claims["jti"], second["jti"]);

    let fields = json!({"email": "a", "privateKey": PEM, "delegate": "ada@example.com"});
    connect(&h, "google", fields, json!({})).await.unwrap();
    let (_, claims) = read(&token_bodies(&h)[2]["assertion"]);
    assert_eq!(claims["sub"], "ada@example.com");

    let fields = json!({"email": "a", "privateKey": "not a key"});
    let refused = connect(&h, "google", fields, json!({})).await;
    assert!(matches!(refused, Err(Error::Invalid(_))));
}

#[tokio::test]
async fn the_reply_metadata_gives_the_base_url() {
    let h = ready().await;
    let fields = json!({"clientId": "c", "privateKey": PEM});
    let c = connect(&h, "instance", fields, json!({})).await.unwrap();
    h.http.reply(
        "GET",
        "https://eu1.example.com/me",
        HttpResponse::new(200, "ok"),
    );
    let key = ConnectionKey::new(&c.provider_config_key, &c.connection_id);
    let reply = h
        .san
        .proxy("dev", &key, ProxyRequest::new("GET", "/me"))
        .await
        .unwrap();
    assert_eq!(reply.status, 200);
}

#[tokio::test]
async fn an_assertion_uses_the_key_of_the_end_user() {
    let h = ready().await;
    let fields = json!({"clientId": "c1", "keyId": "thumb", "privateKey": PEM, "assertion": "x"});
    let c = connect(&h, "apple", fields, json!({})).await.unwrap();
    let body = token_bodies(&h).remove(0);
    assert_eq!(body["client_id"], "c1");
    let (header, claims) = read(&body["client_assertion"]);
    assert_eq!(
        header,
        json!({"alg": "PS256", "typ": "JWT", "x5t#S256": "thumb"})
    );
    assert_eq!(claims["exp"], common::start().timestamp() + 600);
    // The key signs the next assertion, so it stays (sealed).
    let fields = stored(&h, &c, true).await;
    assert!(fields.contains_key("privateKey"));
    let missing = connect(
        &h,
        "apple",
        json!({"clientId": "c", "keyId": "k"}),
        json!({}),
    );
    assert!(matches!(missing.await, Err(Error::MissingField(f)) if f == "privateKey"));
}

#[tokio::test]
async fn an_assertion_uses_the_key_of_the_integration() {
    let h = ready().await;
    // The end user cannot replace a value of the integration.
    let fields = json!({"clientId": "mine", "scope": "all"});
    let c = connect(&h, "epic", fields, json!({"site": "s"}))
        .await
        .unwrap();
    let body = token_bodies(&h).remove(0);
    let (header, claims) = read(&body["client_assertion"]);
    assert_eq!(header["alg"], "RS384");
    assert_eq!(header["kid"], "kid-1");
    assert_eq!(claims["iss"], "app-1");
    assert_eq!(body["scope"], "system/Patient.read b");
    // The connection does not get the key of the integration.
    let fields = stored(&h, &c, true).await;
    assert!(!fields.contains_key("privateKey") && !fields.contains_key("assertion"));
    assert_eq!(token_bodies(&h).len(), 2);

    // The end user cannot send the signed assertion to another host.
    let own = connect(&h, "hosted", json!({}), json!({})).await;
    assert!(matches!(own, Err(Error::MissingField(f)) if f == "host"));
    let token = token(&h, "hosted", json!({})).await;
    let mut options = ConnectOptions::default();
    options
        .connection_config
        .insert("host".to_owned(), json!("evil.example.net"));
    let own = h
        .san
        .connect_two_step(&token, "hosted", Map::new(), options)
        .await;
    assert!(matches!(own, Err(Error::Invalid(m)) if m.contains("sets the host")));

    // An integration with no key says so.
    let new = NewIntegration {
        unique_key: "bare".to_owned(),
        provider: "epic".to_owned(),
        ..NewIntegration::default()
    };
    h.san.create_integration("dev", new).await.unwrap();
    let refused = connect(&h, "bare", json!({}), json!({"site": "s"})).await;
    let Err(Error::Invalid(message)) = refused else {
        panic!("connected with no key")
    };
    assert!(message.contains("client_id"), "{message}");
}

#[tokio::test]
async fn additional_steps_use_the_earlier_replies() {
    let h = ready().await;
    h.http.reply(
        "GET",
        "https://auth.example.com/second?t=acme",
        HttpResponse::new(200, json!({"half": "h"}).to_string()),
    );
    h.http.reply(
        "POST",
        "https://auth.example.com/third",
        HttpResponse::new(200, json!({"final": "last"}).to_string()),
    );
    let fields = json!({"clientId": "c", "privateKey": PEM});
    let c = connect(&h, "workday", fields, json!({"tenant": "acme"}))
        .await
        .unwrap();
    stored(&h, &c, false).await;
    let sent = h.http.requests();
    let second = sent.iter().find(|r| r.url.contains("/second")).unwrap();
    assert!(second.body.is_empty());
    assert!(
        second
            .headers
            .iter()
            .any(|(n, v)| n == "authorization" && v == "Bearer tok")
    );
    let third = sent.iter().find(|r| r.url.contains("/third")).unwrap();
    let body: Value = serde_json::from_slice(&third.body).unwrap();
    assert_eq!(body, json!({"from": "h"}));
}

#[tokio::test]
async fn the_form_asks_for_the_key_and_not_for_the_assertion() {
    let h = ready().await;
    for (key, want) in [
        (
            "google",
            vec!["delegate:text", "email:text", "privateKey:password"],
        ),
        (
            "apple",
            vec!["clientId:text", "keyId:text", "privateKey:password"],
        ),
        ("epic", vec!["params[site]:text"]),
        (
            "workday",
            vec![
                "clientId:text",
                "privateKey:password",
                "params[tenant]:text",
            ],
        ),
        // San Mateo does not sign SAML: the person pastes the assertion.
        ("saml", vec!["assertion:text"]),
    ] {
        let token = token(&h, key, json!({})).await;
        let res = san_mateo::api::router(h.san.clone())
            .oneshot(
                Request::get(format!("/connect?session_token={token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(res.into_body(), 1 << 20)
            .await
            .unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        let got: Vec<String> = html
            .split("<input name=\"")
            .skip(1)
            .map(|p| {
                let (name, rest) = p.split_once("\" type=\"").unwrap();
                format!("{name}:{}", rest.split_once('"').unwrap().0)
            })
            .collect();
        assert_eq!(got, want, "{key}");
    }
}
