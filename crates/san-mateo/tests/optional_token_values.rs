//! The token request leaves out a header or a parameter that reads an empty
//! optional field of the catalog (issue #246). A missing value of another
//! kind stays an error.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::{Harness, harness_with_catalog, query_of, random_secret, token_reply};
use san_mateo::credentials::Credentials;
use san_mateo::transport::HttpResponse;
use san_mateo::{
    ConnectOptions, ConnectionKey, Error, GetOptions, NewIntegration, Registry, Secret,
};
use serde_json::{Map, Value, json};

const TOKEN: &str = "https://auth.example.com/token";

const CATALOG: &str = r"
machine:
    auth_mode: OAUTH2_CC
    token_url: https://auth.example.com/token
    token_params: {sub: '${connectionConfig.sub}'}
    connection_config:
        sub: {type: string, title: User ID, optional: true}
undeclared:
    auth_mode: OAUTH2_CC
    token_url: https://auth.example.com/token
    token_params: {sub: '${connectionConfig.sub}'}
automated:
    auth_mode: OAUTH2_CC
    token_url: https://auth.example.com/token
    token_params: {sub: '${connectionConfig.sub}'}
    connection_config:
        sub: {type: string, optional: true, automated: true}
twostep:
    auth_mode: TWO_STEP
    token_url: https://auth.example.com/token
    token_headers:
        x-application-key: ${credentials.appKey}
        x-tenant: ${credentials.tenant}
    token_params:
        user: ${credentials.user}
        region: ${connectionConfig.region}
    connection_config:
        region: {type: string, optional: true}
    credentials:
        user: {type: string}
        appKey: {type: string, optional: true}
        tenant: {type: string, optional: true}
signed:
    auth_mode: JWT
    token:
        signing_key: ${credentials.privateKey}
        payload:
            iss: ${credentials.issuer}
            scope: ${connectionConfig.scope}
    connection_config:
        scope: {type: string, optional: true}
    credentials:
        privateKey: {type: string, secret: true}
        issuer: {type: string}
browser:
    auth_mode: OAUTH2
    authorization_url: https://auth.example.com/authorize
    authorization_params: {login_hint: '${connectionConfig.hint}', prompt: consent}
    token_url: https://auth.example.com/token
    token_params: {audience: '${connectionConfig.audience}', kind: first}
    refresh_params: {audience: '${connectionConfig.audience}'}
    connection_config:
        hint: {type: string, optional: true}
        audience: {type: string, optional: true}
";

async fn ready() -> Harness {
    let h = harness_with_catalog(Registry::new(), CATALOG);
    for key in [
        "machine",
        "undeclared",
        "automated",
        "twostep",
        "signed",
        "browser",
    ] {
        let oauth = key == "browser";
        let new = NewIntegration {
            unique_key: key.to_owned(),
            provider: key.to_owned(),
            client_id: oauth.then(|| "client".to_owned()),
            client_secret: oauth.then(|| Secret::new(random_secret())),
            ..NewIntegration::default()
        };
        h.san.create_integration("dev", new).await.unwrap();
    }
    h
}

fn map(v: Value) -> Map<String, Value> {
    serde_json::from_value(v).unwrap()
}

fn config(v: Value) -> ConnectOptions {
    ConnectOptions {
        connection_config: map(v),
        ..ConnectOptions::default()
    }
}

/// The form of the last token request.
fn last_form(h: &Harness) -> BTreeMap<String, String> {
    let sent = h.http.requests_to(TOKEN);
    url::form_urlencoded::parse(&sent.last().unwrap().body)
        .into_owned()
        .collect()
}

async fn machine(h: &Harness, key: &str, cfg: Value) -> Result<(), Error> {
    let token = common::session(h).await;
    h.san
        .connect_client_credentials(
            &token,
            key,
            "id".to_owned(),
            Secret::new(random_secret()),
            config(cfg),
        )
        .await
        .map(|_| ())
}

#[tokio::test]
async fn client_credentials_leave_out_an_empty_optional_field() {
    let h = ready().await;
    h.http
        .reply("POST", TOKEN, token_reply("t", None, Some(3600)));
    for cfg in [json!({"sub": ""}), json!({})] {
        machine(&h, "machine", cfg).await.unwrap();
        assert!(!last_form(&h).contains_key("sub"));
    }
    machine(&h, "machine", json!({"sub": "42"})).await.unwrap();
    assert_eq!(last_form(&h)["sub"], "42");
}

/// San Mateo fills an automated field, so the person did not leave it empty.
#[tokio::test]
async fn a_value_that_is_not_an_optional_field_is_an_error() {
    let h = ready().await;
    for key in ["undeclared", "automated"] {
        let err = machine(&h, key, json!({})).await.unwrap_err();
        assert!(
            matches!(&err, Error::Template(m) if m == "missing value: connectionConfig.sub"),
            "{key}: {err}"
        );
    }
    assert!(h.http.requests_to(TOKEN).is_empty());
}

#[tokio::test]
async fn two_step_leaves_out_an_empty_optional_header_and_parameter() {
    let h = ready().await;
    h.http.reply(
        "POST",
        TOKEN,
        HttpResponse::json(200, &json!({"token": "t"})),
    );
    let token = common::session(&h).await;
    h.san
        .connect_two_step(
            &token,
            "twostep",
            map(json!({"user": "ann", "appKey": "", "tenant": "acme"})),
            ConnectOptions::default(),
        )
        .await
        .unwrap();
    let sent = &h.http.requests_to(TOKEN)[0];
    assert_eq!(sent.header_value("x-application-key"), None);
    assert_eq!(sent.header_value("x-tenant"), Some("acme"));
    assert_eq!(
        serde_json::from_slice::<Value>(&sent.body).unwrap(),
        json!({"user": "ann"})
    );
}

#[tokio::test]
async fn a_signed_token_leaves_out_an_empty_optional_claim() {
    let h = ready().await;
    let token = common::session(&h).await;
    let c = h
        .san
        .connect_jwt(
            &token,
            "signed",
            map(json!({"privateKey": random_secret(), "issuer": "me"})),
            ConnectOptions::default(),
        )
        .await
        .unwrap();
    let Credentials::Jwt(jwt) = &c.credentials else {
        panic!("not a JWT connection");
    };
    let part = jwt.token.expose().split('.').nth(1).unwrap();
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap();
    assert_eq!(claims["iss"], "me");
    assert_eq!(claims.get("scope"), None);
}

/// The authorization URL, the code exchange and the refresh use one rule.
/// The refresh does not take `token_params` when each of its own parameters
/// is left out.
#[tokio::test]
async fn an_oauth2_flow_leaves_out_an_empty_optional_field() {
    let h = ready().await;
    h.http
        .reply("POST", TOKEN, token_reply("t", Some("rt"), Some(3600)));
    let token = common::session(&h).await;
    let url = h
        .san
        .oauth_start(&token, "browser", ConnectOptions::default())
        .await
        .unwrap();
    let q = query_of(&url);
    assert_eq!(q["prompt"], "consent");
    assert!(!q.contains_key("login_hint"));

    let callback = BTreeMap::from([
        ("code".to_owned(), "c".to_owned()),
        ("state".to_owned(), q["state"].clone()),
    ]);
    let c = h.san.oauth_callback(&callback).await.unwrap();
    let form = last_form(&h);
    assert_eq!(form["kind"], "first");
    assert!(!form.contains_key("audience"));

    h.san
        .get_connection(
            "dev",
            &ConnectionKey::new(&c.provider_config_key, &c.connection_id),
            GetOptions {
                force_refresh: true,
                ..GetOptions::default()
            },
        )
        .await
        .unwrap();
    let form = last_form(&h);
    assert_eq!(form["grant_type"], "refresh_token");
    assert!(!form.contains_key("audience"));
    assert!(!form.contains_key("kind"));
}
