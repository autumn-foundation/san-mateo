//! The `AWS_SIGV4` mode and the cloud entries of the built-in catalog
//! (ADR 0064).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::Request;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::*;
use san_mateo::credentials::{AwsCredentials, Credentials};
use san_mateo::transport::{HttpRequest, HttpResponse};
use san_mateo::{
    ConnectOptions, ConnectSessionInput, Connection, EndUser, Error, GetOptions, ImportConnection,
    NewIntegration, ProxyRequest, Registry, Secret,
};
use serde_json::{Map, Value, json};
use tower::ServiceExt as _;

const PEM: &str = include_str!("data/test-only-rsa-pkcs8.pem");
const STS: &str = "https://sts.us-east-1.amazonaws.com/";
const ROLE: &str = "arn:aws:iam::123456789012:role/SanMateo";

/// A Nango entry with a signature in a header, and a store that is not AWS.
const EXTRA: &str = r"
nango-inspector:
    auth_mode: BASIC
    proxy:
        base_url: https://inspector2.${connectionConfig.region}.amazonaws.com
        headers:
            authorization: '${awsSigV4(${credentials.username}, ${credentials.password}, ${connectionConfig.region}, inspector2, inspector2.${connectionConfig.region}.amazonaws.com)}'
            x-amz-date: '${now:YYYYMMDDTHHmmss[Z]}'
s3-like:
    auth_mode: AWS_SIGV4
    aws_sigv4: {service: s3, region: auto}
    proxy: {base_url: https://store.example.com}
";

async fn clouds() -> Harness {
    let catalog = format!("{}\n{EXTRA}", san_mateo::provider::BUILTIN_YAML);
    let h = harness_with_catalog(Registry::new(), &catalog);
    for (key, provider, owner) in [
        ("role", "aws-s3", true),
        ("keys", "aws-s3", false),
        ("sqs", "aws-sigv4", false),
        ("iam", "aws-iam-sigv4", false),
        ("inspector", "nango-inspector", false),
        ("store", "s3-like", false),
        ("azure", "azure", false),
        ("blob", "azure-blob-storage-cc", false),
        ("cert", "azure-certificate", false),
        ("gcp", "google-cloud-service-account", false),
    ] {
        h.san
            .create_integration(
                "dev",
                NewIntegration {
                    unique_key: key.to_owned(),
                    provider: provider.to_owned(),
                    client_id: owner.then(|| "AKIAOWNER".to_owned()),
                    client_secret: owner.then(|| Secret::new(random())),
                    ..NewIntegration::default()
                },
            )
            .await
            .unwrap();
    }
    h
}

fn random() -> String {
    uuid::Uuid::new_v4().to_string()
}

async fn session_of(h: &Harness, user: Option<&str>) -> String {
    let input = ConnectSessionInput {
        end_user: user.map(|id| EndUser {
            id: id.to_owned(),
            ..EndUser::default()
        }),
        ..ConnectSessionInput::default()
    };
    let s = h.san.create_connect_session("dev", input).await.unwrap();
    s.token.expose().to_owned()
}

fn map(v: &Value) -> Map<String, Value> {
    v.as_object().cloned().unwrap()
}

fn config(v: &Value) -> ConnectOptions {
    ConnectOptions {
        connection_config: map(v),
        ..ConnectOptions::default()
    }
}

fn role_reply(id: &str, at: chrono::DateTime<chrono::Utc>) -> HttpResponse {
    HttpResponse::new(
        200,
        format!(
            "<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>{id}</AccessKeyId>\
             <SecretAccessKey>s-{id}</SecretAccessKey><SessionToken>t-{id}</SessionToken>\
             <Expiration>{}</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>",
            at.format("%Y-%m-%dT%H:%M:%SZ")
        ),
    )
}

fn denied() -> HttpResponse {
    HttpResponse::new(
        403,
        "<ErrorResponse><Error><Code>AccessDenied</Code><Message>not authorized</Message></Error></ErrorResponse>",
    )
}

const fn hour() -> chrono::Duration {
    chrono::Duration::hours(1)
}

fn form(r: &HttpRequest) -> BTreeMap<String, String> {
    url::form_urlencoded::parse(&r.body).into_owned().collect()
}

async fn role_connection(h: &Harness) -> Connection {
    h.http
        .reply("POST", STS, role_reply("ASIA1", start() + hour()));
    h.http.reply("POST", STS, denied());
    let token = session_of(h, Some("u1")).await;
    h.san
        .connect_aws_sigv4(
            &token,
            "role",
            map(&json!({"role_arn": ROLE})),
            config(&json!({"region": "eu-west-1"})),
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn a_role_connection_signs_calls_and_assumes_the_role_again() {
    let h = clouds().await;
    let conn = role_connection(&h).await;
    let calls = h.http.requests_to(STS);
    assert_eq!(calls.len(), 2);
    let first = form(&calls[0]);
    assert_eq!(first["Action"], "AssumeRole");
    assert_eq!(first["RoleArn"], ROLE);
    assert!(first["ExternalId"].starts_with("sm-"));
    // The second call proves that the role requires the external id.
    assert!(!form(&calls[1]).contains_key("ExternalId"));
    assert!(
        calls[0]
            .header_value("authorization")
            .unwrap()
            .contains("Credential=AKIAOWNER/")
    );

    let object = "https://s3.eu-west-1.amazonaws.com/bucket/a.txt";
    h.http.reply("GET", object, HttpResponse::new(200, "x"));
    let request = ProxyRequest::get("/bucket/a.txt").header("authorization", "Bearer evil");
    h.san.proxy("dev", &conn.key(), request).await.unwrap();
    let sent = &h.http.requests_to(object)[0];
    let auth = sent.header_value("authorization").unwrap();
    assert!(auth.contains("Credential=ASIA1/"), "{auth}");
    assert!(auth.contains("/eu-west-1/s3/aws4_request"), "{auth}");
    assert_eq!(sent.header_value("x-amz-security-token"), Some("t-ASIA1"));
    assert!(sent.headers.iter().all(|(_, v)| !v.contains("s-ASIA1")));

    h.clock.advance(chrono::Duration::minutes(50));
    h.http
        .reply("POST", STS, role_reply("ASIA2", start() + hour() * 2));
    let fresh = h
        .san
        .get_connection("dev", &conn.key(), GetOptions::default())
        .await
        .unwrap();
    let Credentials::AwsSigV4(c) = &fresh.credentials else {
        panic!("the credentials have the wrong mode")
    };
    assert_eq!(c.access_key_id, "ASIA2");
    assert_eq!(c.role_arn.as_deref(), Some(ROLE));
    let calls = h.http.requests_to(STS);
    assert_eq!(calls.len(), 3);
    assert_eq!(form(&calls[2])["ExternalId"], first["ExternalId"]);
}

#[tokio::test]
async fn a_role_that_requires_no_external_id_is_refused() {
    let h = clouds().await;
    let connect = async |token: String, role: &str| {
        h.san
            .connect_aws_sigv4(
                &token,
                "role",
                map(&json!({"role_arn": role})),
                config(&json!({"region": "eu-west-1"})),
            )
            .await
    };
    h.http
        .reply("POST", STS, role_reply("ASIA1", start() + hour()));
    h.http
        .reply("POST", STS, role_reply("ASIA1", start() + hour()));
    let e = connect(session_of(&h, None).await, ROLE).await.unwrap_err();
    assert!(e.to_string().contains("sts:ExternalId"), "{e}");
    // An outage proves nothing.
    h.http
        .reply("POST", STS, role_reply("ASIA1", start() + hour()));
    h.http.reply("POST", STS, HttpResponse::new(503, ""));
    let e = connect(session_of(&h, None).await, ROLE).await.unwrap_err();
    assert!(matches!(e, Error::Provider { .. }), "{e}");
    // STS refuses the role.
    h.http.reply("POST", STS, denied());
    let e = connect(session_of(&h, None).await, ROLE).await.unwrap_err();
    assert!(
        e.to_string().contains("AccessDenied: not authorized"),
        "{e}"
    );
    let sent = h.http.requests_to(STS).len();
    let e = connect(session_of(&h, None).await, "arn:aws:iam::1:user/x")
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Invalid(_)), "{e}");
    assert_eq!(h.http.requests_to(STS).len(), sent);
}

#[tokio::test]
async fn an_external_id_is_for_one_end_user() {
    let h = clouds().await;
    let id = async |user: Option<&str>| {
        let token = session_of(&h, user).await;
        let s = h.san.connect_session(&token).await.unwrap();
        h.san.aws_external_id(&s).await.unwrap()
    };
    assert_eq!(id(Some("u1")).await, id(Some("u1")).await);
    assert_ne!(id(Some("u1")).await, id(Some("u2")).await);
    assert_ne!(id(None).await, id(None).await);
    // A reconnect with no end user in the session keeps the id.
    let conn = role_connection(&h).await;
    let s = h
        .san
        .create_reconnect_session("dev", &conn.key(), ConnectSessionInput::default())
        .await
        .unwrap();
    let s = h.san.connect_session(s.token.expose()).await.unwrap();
    assert_eq!(
        h.san.aws_external_id(&s).await.unwrap(),
        id(Some("u1")).await
    );
}

#[tokio::test]
async fn access_keys_are_checked_and_sign_calls() {
    let h = clouds().await;
    let keys = || map(&json!({"access_key_id": "AKIAUSER", "secret_access_key": random()}));
    h.http.reply("POST", STS, HttpResponse::new(200, "<ok/>"));
    let token = session_of(&h, None).await;
    let conn = h
        .san
        .connect_aws_sigv4(
            &token,
            "sqs",
            keys(),
            config(&json!({"service": "email", "signing_name": "ses", "region": "us-west-2"})),
        )
        .await
        .unwrap();
    let check = &h.http.requests_to(STS)[0];
    assert_eq!(form(check)["Action"], "GetCallerIdentity");
    let url = "https://email.us-west-2.amazonaws.com/v2/email/account";
    h.http.reply("GET", url, HttpResponse::new(200, "{}"));
    h.san
        .proxy("dev", &conn.key(), ProxyRequest::get("/v2/email/account"))
        .await
        .unwrap();
    let auth = h.http.requests_to(url)[0]
        .header_value("authorization")
        .unwrap()
        .to_owned();
    assert!(auth.contains("/us-west-2/ses/aws4_request"), "{auth}");

    // Refused keys make no connection.
    h.http.reply("POST", STS, denied());
    let token = session_of(&h, None).await;
    assert!(matches!(
        h.san
            .connect_aws_sigv4(&token, "iam", keys(), ConnectOptions::default())
            .await,
        Err(Error::Provider {
            code: "connection_test_failed",
            ..
        })
    ));
    assert!(matches!(
        h.san
            .connect_aws_sigv4(&token, "iam", Map::new(), ConnectOptions::default())
            .await,
        Err(Error::MissingField(f)) if f == "access_key_id"
    ));
    // A region cannot change the host.
    assert!(
        h.san
            .connect_aws_sigv4(
                &token,
                "keys",
                keys(),
                config(&json!({"region": "x.evil/"}))
            )
            .await
            .is_err()
    );
}

#[tokio::test]
async fn a_store_that_is_not_aws_gets_no_sts_check() {
    let h = clouds().await;
    let token = session_of(&h, None).await;
    let keys = map(&json!({"access_key_id": "tid", "secret_access_key": random()}));
    let conn = h
        .san
        .connect_aws_sigv4(&token, "store", keys, ConnectOptions::default())
        .await
        .unwrap();
    assert!(h.http.requests_to(STS).is_empty());
    let url = "https://store.example.com/b";
    h.http.reply("GET", url, HttpResponse::new(200, ""));
    h.san
        .proxy("dev", &conn.key(), ProxyRequest::get("/b"))
        .await
        .unwrap();
    let sent = &h.http.requests_to(url)[0];
    assert!(
        sent.header_value("authorization")
            .unwrap()
            .contains("/auto/s3/aws4_request")
    );
}

#[tokio::test]
async fn the_nango_header_form_signs() {
    let h = clouds().await;
    h.http.reply("POST", STS, HttpResponse::new(200, "<ok/>"));
    let token = session_of(&h, None).await;
    let conn = h
        .san
        .connect_basic(
            &token,
            "inspector",
            "AKIABASIC".to_owned(),
            Secret::new(random()),
            config(&json!({"region": "us-east-2"})),
        )
        .await
        .unwrap();
    let url = "https://inspector2.us-east-2.amazonaws.com/findings/list";
    h.http.reply("POST", url, HttpResponse::new(200, "{}"));
    let request = ProxyRequest::new("POST", "/findings/list").json(&json!({}));
    h.san.proxy("dev", &conn.key(), request).await.unwrap();
    let sent = &h.http.requests_to(url)[0];
    let auth = sent.header_value("authorization").unwrap();
    assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIABASIC/"));
    assert!(auth.contains("/us-east-2/inspector2/aws4_request"));
}

#[tokio::test]
async fn an_imported_role_is_checked() {
    let h = clouds().await;
    let import = |external_id: Option<&str>| ImportConnection {
        provider_config_key: "role".to_owned(),
        connection_id: Some("c1".to_owned()),
        credentials: Credentials::AwsSigV4(AwsCredentials {
            access_key_id: "old".to_owned(),
            secret_access_key: "old".into(),
            session_token: None,
            expires_at: None,
            role_arn: Some(ROLE.to_owned()),
            external_id: external_id.map(str::to_owned),
        }),
        connection_config: map(&json!({"region": "eu-west-1"})),
        metadata: Map::new(),
        tags: BTreeMap::default(),
        end_user: None,
        webhook_url_override: None,
    };
    assert!(matches!(
        h.san.import_connection("dev", import(None)).await,
        Err(Error::MissingField(f)) if f == "external_id"
    ));
    h.http
        .reply("POST", STS, role_reply("ASIA1", start() + hour()));
    h.http
        .reply("POST", STS, role_reply("ASIA1", start() + hour()));
    assert!(
        h.san
            .import_connection("dev", import(Some("e1")))
            .await
            .is_err()
    );
    h.http
        .reply("POST", STS, role_reply("ASIA9", start() + hour()));
    h.http.reply("POST", STS, denied());
    let c = h
        .san
        .import_connection("dev", import(Some("e1")))
        .await
        .unwrap();
    let Credentials::AwsSigV4(c) = c.credentials else {
        panic!("the credentials have the wrong mode")
    };
    assert_eq!(c.access_key_id, "ASIA9");
}

#[tokio::test]
async fn the_page_and_the_session_show_what_the_person_needs() {
    let h = clouds().await;
    let get = async |path: String, token: &str| {
        let req = Request::get(path)
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let r = san_mateo::api::router(h.san.clone())
            .oneshot(req)
            .await
            .unwrap();
        let body = axum::body::to_bytes(r.into_body(), usize::MAX)
            .await
            .unwrap();
        String::from_utf8(body.to_vec()).unwrap()
    };
    let token_for = async |key: &str| {
        let input = ConnectSessionInput {
            allowed_integrations: vec![key.to_owned()],
            ..ConnectSessionInput::default()
        };
        let s = h.san.create_connect_session("dev", input).await.unwrap();
        s.token.expose().to_owned()
    };
    let token = token_for("role").await;
    let s = h.san.connect_session(&token).await.unwrap();
    let id = h.san.aws_external_id(&s).await.unwrap();
    let page = get(format!("/connect?session_token={token}"), &token).await;
    assert!(page.contains(&id));
    assert!(page.contains("name=\"role_arn\"") && !page.contains("name=\"access_key_id\""));
    let session = get("/connect/session".to_owned(), &token).await;
    assert!(session.contains(&id), "{session}");

    let token = token_for("keys").await;
    let page = get(format!("/connect?session_token={token}"), &token).await;
    assert!(!page.contains("external ID"));
    assert!(!page.contains("name=\"role_arn\"") && page.contains("name=\"access_key_id\""));
    assert!(page.contains("name=\"secret_access_key\" type=\"password\""));
    let session = get("/connect/session".to_owned(), &token).await;
    assert!(!session.contains("aws_external_id"), "{session}");
}

#[tokio::test]
async fn azure_apps_get_a_token_for_the_api_they_call() {
    let h = clouds().await;
    let tenant = "11111111-2222-3333-4444-555555555555";
    let login = format!("https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token");
    for (key, cfg, scope, url) in [
        (
            "azure",
            json!({"tenantId": tenant}),
            "https://management.azure.com/.default",
            "https://management.azure.com/subscriptions?api-version=2022-12-01",
        ),
        (
            "blob",
            json!({"tenantId": tenant, "accountName": "acct1"}),
            "https://storage.azure.com/.default",
            "https://acct1.blob.core.windows.net/?comp=list",
        ),
    ] {
        h.http.reply(
            "POST",
            &login,
            HttpResponse::json(200, &json!({"access_token": "at", "expires_in": 3599})),
        );
        let token = session_of(&h, None).await;
        let conn = h
            .san
            .connect_client_credentials(
                &token,
                key,
                "app".to_owned(),
                Secret::new(random()),
                config(&cfg),
            )
            .await
            .unwrap();
        let asked = h.http.requests_to(&login);
        assert_eq!(form(asked.last().unwrap())["scope"], scope);
        h.http.reply("GET", url, HttpResponse::new(200, "{}"));
        let path = &url[url.find(".com/").or_else(|| url.find(".net/")).unwrap() + 4..];
        h.san
            .proxy("dev", &conn.key(), ProxyRequest::get(path))
            .await
            .unwrap();
        let sent = &h.http.requests_to(url)[0];
        assert_eq!(sent.header_value("authorization"), Some("Bearer at"));
    }
}

/// The claims and the header of the JWT in `field` of a token request.
fn jwt(r: &HttpRequest, field: &str) -> (Value, Value) {
    let form = form(r);
    let mut parts = form[field].split('.').map(|p| {
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p).unwrap_or_default()).unwrap_or_default()
    });
    (parts.next().unwrap(), parts.next().unwrap())
}

#[tokio::test]
async fn signed_assertions_get_cloud_tokens() {
    let h = clouds().await;
    let tenant = "11111111-2222-3333-4444-555555555555";
    let azure = format!("https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token");
    let google = "https://oauth2.googleapis.com/token";
    let ok = || HttpResponse::json(200, &json!({"access_token": "at", "expires_in": 3599}));
    h.http.reply("POST", &azure, ok());
    h.http.reply("POST", google, ok());

    let token = session_of(&h, None).await;
    h.san
        .connect_two_step(
            &token,
            "cert",
            map(&json!({"clientId": "app", "certificateThumbprint": "tp", "privateKey": PEM})),
            config(&json!({"tenantId": tenant})),
        )
        .await
        .unwrap();
    let (header, claims) = jwt(&h.http.requests_to(&azure)[0], "client_assertion");
    assert_eq!(
        (&header["alg"], &header["x5t#S256"]),
        (&json!("PS256"), &json!("tp"))
    );
    assert_eq!(
        (&claims["iss"], &claims["aud"]),
        (&json!("app"), &json!(azure))
    );

    // An empty delegate and empty scopes: the form of a person.
    let conn = h
        .san
        .connect_two_step(
            &token,
            "gcp",
            map(
                &json!({"serviceAccountEmailAddress": "a@p.iam.gserviceaccount.com",
                       "privateKey": PEM, "scopes": "", "delegatedAccessEmailAddress": ""}),
            ),
            config(&json!({"service": "compute"})),
        )
        .await
        .unwrap();
    let (_, claims) = jwt(&h.http.requests_to(google)[0], "assertion");
    assert_eq!(
        claims["scope"],
        "https://www.googleapis.com/auth/cloud-platform"
    );
    assert_eq!(claims.get("sub"), None);
    let url = "https://compute.googleapis.com/compute/v1/projects/p";
    h.http.reply("GET", url, HttpResponse::new(200, "{}"));
    h.san
        .proxy(
            "dev",
            &conn.key(),
            ProxyRequest::get("/compute/v1/projects/p"),
        )
        .await
        .unwrap();
    assert_eq!(
        h.http.requests_to(url)[0].header_value("authorization"),
        Some("Bearer at")
    );
}

#[test]
fn google_cloud_entries_ask_for_a_cloud_scope() {
    let c = san_mateo::Catalog::builtin().unwrap();
    let p = c.get("google-cloud").unwrap();
    assert_eq!(p.auth_mode, san_mateo::AuthMode::OAuth2);
    assert_eq!(
        p.default_scopes,
        ["https://www.googleapis.com/auth/cloud-platform"]
    );
    assert_eq!(
        p.authorization_params["access_type"], "offline",
        "without it, Google gives no refresh token"
    );
}
