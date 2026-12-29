//! The entries of the built-in catalog, from the sign-in to the proxy call.
//!
//! The fake transport answers only the documented URLs, so a wrong URL in an
//! entry fails its test.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use std::collections::BTreeMap;

use chrono::Duration;
use common::{Harness, harness_with_catalog, query_of, random_secret, session, start, token_reply};
use san_mateo::provider::BUILTIN_YAML;
use san_mateo::proxy::ProxyRequest;
use san_mateo::transport::{HttpRequest, HttpResponse};
use san_mateo::{ConnectOptions, Connection, Error, GetOptions, NewIntegration, Registry, Secret};
use serde_json::{Map, Value, json};

const CLIENT: &str = "client-1";

/// One OAuth entry, as the provider documents it.
struct OAuth {
    name: &'static str,
    authorize: &'static str,
    token: &'static str,
    /// The refresh URL, when it is not the token URL.
    refresh: Option<&'static str>,
    /// The scopes that San Mateo asks for when the integration has none.
    scope: Option<&'static str>,
    /// `true` for client auth in a Basic header.
    basic: bool,
    config: &'static [(&'static str, &'static str)],
    /// Authorization parameters of the entry.
    params: &'static [(&'static str, &'static str)],
    /// Token request parameters of the entry.
    token_params: &'static [(&'static str, &'static str)],
    /// A call through the proxy: the endpoint, then the full URL.
    call: (&'static str, &'static str),
}

const BASE: OAuth = OAuth {
    name: "",
    authorize: "",
    token: "",
    refresh: None,
    scope: None,
    basic: false,
    config: &[],
    params: &[],
    token_params: &[],
    call: ("", ""),
};

const GOOGLE: OAuth = OAuth {
    authorize: "https://accounts.google.com/o/oauth2/v2/auth",
    token: "https://oauth2.googleapis.com/token",
    params: &[("access_type", "offline"), ("prompt", "consent")],
    ..BASE
};

const MICROSOFT: OAuth = OAuth {
    authorize: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
    token: "https://login.microsoftonline.com/common/oauth2/v2.0/token",
    ..BASE
};

const OAUTH: &[OAuth] = &[
    OAuth {
        name: "gmail",
        scope: Some("https://www.googleapis.com/auth/gmail.readonly"),
        call: (
            "/gmail/v1/users/me/messages",
            "https://gmail.googleapis.com/gmail/v1/users/me/messages",
        ),
        ..GOOGLE
    },
    OAuth {
        name: "google-docs",
        scope: Some("https://www.googleapis.com/auth/documents.readonly"),
        call: (
            "/v1/documents/d1",
            "https://docs.googleapis.com/v1/documents/d1",
        ),
        ..GOOGLE
    },
    OAuth {
        name: "google-drive",
        scope: Some("https://www.googleapis.com/auth/drive.file"),
        call: (
            "/drive/v3/files",
            "https://www.googleapis.com/drive/v3/files",
        ),
        ..GOOGLE
    },
    OAuth {
        name: "google-sheets",
        scope: Some("https://www.googleapis.com/auth/spreadsheets.readonly"),
        call: (
            "/v4/spreadsheets/s1",
            "https://sheets.googleapis.com/v4/spreadsheets/s1",
        ),
        ..GOOGLE
    },
    OAuth {
        name: "outlook",
        scope: Some("offline_access Mail.Read"),
        call: (
            "/v1.0/me/messages",
            "https://graph.microsoft.com/v1.0/me/messages",
        ),
        ..MICROSOFT
    },
    OAuth {
        name: "sharepoint",
        scope: Some("offline_access Sites.Read.All"),
        call: (
            "/v1.0/sites/root",
            "https://graph.microsoft.com/v1.0/sites/root",
        ),
        ..MICROSOFT
    },
    OAuth {
        name: "canva",
        authorize: "https://www.canva.com/api/oauth/authorize",
        token: "https://api.canva.com/rest/v1/oauth/token",
        basic: true,
        call: ("/v1/users/me", "https://api.canva.com/rest/v1/users/me"),
        ..BASE
    },
    OAuth {
        name: "cloudflare",
        authorize: "https://dash.cloudflare.com/oauth2/auth",
        token: "https://dash.cloudflare.com/oauth2/token",
        scope: Some("offline_access"),
        call: ("/zones", "https://api.cloudflare.com/client/v4/zones"),
        ..BASE
    },
    OAuth {
        name: "figma",
        authorize: "https://www.figma.com/oauth",
        token: "https://api.figma.com/v1/oauth/token",
        refresh: Some("https://api.figma.com/v1/oauth/refresh"),
        scope: Some("current_user:read file_content:read"),
        basic: true,
        call: ("/v1/me", "https://api.figma.com/v1/me"),
        ..BASE
    },
    OAuth {
        name: "pagerduty-oauth",
        authorize: "https://identity.pagerduty.com/oauth/authorize",
        token: "https://identity.pagerduty.com/oauth/token",
        call: ("/users/me", "https://api.pagerduty.com/users/me"),
        ..BASE
    },
    OAuth {
        name: "sentry",
        authorize: "https://sentry.io/oauth/authorize/",
        token: "https://sentry.io/oauth/token/",
        scope: Some("org:read project:read event:read"),
        call: ("/organizations/", "https://sentry.io/api/0/organizations/"),
        ..BASE
    },
    OAuth {
        name: "supabase",
        authorize: "https://api.supabase.com/v1/oauth/authorize",
        token: "https://api.supabase.com/v1/oauth/token",
        basic: true,
        call: ("/v1/projects", "https://api.supabase.com/v1/projects"),
        ..BASE
    },
    OAuth {
        name: "zoom",
        authorize: "https://zoom.us/oauth/authorize",
        token: "https://zoom.us/oauth/token",
        basic: true,
        call: ("/users/me", "https://api.zoom.us/v2/users/me"),
        ..BASE
    },
    OAuth {
        name: "zendesk",
        authorize: "https://acme.zendesk.com/oauth/authorizations/new",
        token: "https://acme.zendesk.com/oauth/tokens",
        scope: Some("read"),
        config: &[("subdomain", "acme")],
        // Without `expires_in`, an old client gets no refresh token.
        token_params: &[
            ("expires_in", "1800"),
            ("refresh_token_expires_in", "7776000"),
        ],
        call: (
            "/api/v2/users/me.json",
            "https://acme.zendesk.com/api/v2/users/me.json",
        ),
        ..BASE
    },
];

/// Makes a harness with the built-in catalog and one integration that has the
/// name of its provider.
async fn ready(name: &str, secret: Option<&str>) -> Harness {
    let h = harness_with_catalog(Registry::new(), BUILTIN_YAML);
    let new = NewIntegration {
        unique_key: name.to_owned(),
        provider: name.to_owned(),
        client_id: secret.map(|_| CLIENT.to_owned()),
        client_secret: secret.map(Secret::new),
        ..NewIntegration::default()
    };
    h.san.create_integration("dev", new).await.unwrap();
    h
}

fn options(config: &[(&str, &str)]) -> ConnectOptions {
    ConnectOptions {
        connection_config: config
            .iter()
            .map(|(k, v)| ((*k).to_owned(), json!(v)))
            .collect::<Map<String, Value>>(),
        ..ConnectOptions::default()
    }
}

/// The form body of a token request. Checks the client auth too.
fn token_form(p: &OAuth, request: &HttpRequest, secret: &str) -> BTreeMap<String, String> {
    use base64::Engine as _;
    let name = p.name;
    assert_eq!(
        request.header_value("content-type"),
        Some("application/x-www-form-urlencoded"),
        "{name}"
    );
    let form: BTreeMap<String, String> = url::form_urlencoded::parse(&request.body)
        .into_owned()
        .collect();
    let basic =
        base64::engine::general_purpose::STANDARD.encode(format!("{CLIENT}:{secret}").as_bytes());
    if p.basic {
        assert!(
            request.header_value("authorization") == Some(format!("Basic {basic}").as_str()),
            "{name}: the client auth is a Basic header"
        );
        assert!(!form.contains_key("client_secret"), "{name}");
    } else {
        assert!(request.header_value("authorization").is_none(), "{name}");
        assert!(
            form.get("client_secret").is_some_and(|s| s == secret),
            "{name}: the client auth is in the body"
        );
    }
    for (k, v) in p.token_params {
        assert_eq!(form.get(*k).map(String::as_str), Some(*v), "{name}: {k}");
    }
    form
}

fn is_bearer(request: &HttpRequest, token: &str) -> bool {
    request.header_value("authorization") == Some(format!("Bearer {token}").as_str())
}

#[tokio::test]
async fn oauth_providers_sign_in_refresh_and_call() {
    for p in OAUTH {
        let name = p.name;
        let secret = random_secret();
        let h = ready(name, Some(&secret)).await;

        // The authorization request.
        let token = session(&h).await;
        let url = h
            .san
            .oauth_start(&token, name, options(p.config))
            .await
            .unwrap();
        assert_eq!(url.split('?').next(), Some(p.authorize), "{name}");
        let q = query_of(&url);
        assert_eq!(q.get("scope").map(String::as_str), p.scope, "{name}");
        assert_eq!(q["response_type"], "code", "{name}");
        assert_eq!(q["code_challenge_method"], "S256", "{name}");
        for (k, v) in p.params {
            assert_eq!(q.get(*k).map(String::as_str), Some(*v), "{name}: {k}");
        }

        // The code exchange.
        let (first, refresh, second) = (random_secret(), random_secret(), random_secret());
        h.http.reply(
            "POST",
            p.token,
            token_reply(&first, Some(&refresh), Some(1_800)),
        );
        let callback = BTreeMap::from([
            ("code".to_owned(), "code-1".to_owned()),
            ("state".to_owned(), q["state"].clone()),
        ]);
        let conn = h.san.oauth_callback(&callback).await.unwrap();
        let form = token_form(p, &h.http.requests_to(p.token)[0], &secret);
        assert_eq!(form["grant_type"], "authorization_code", "{name}");
        assert!(form.contains_key("code_verifier"), "{name}");

        // The refresh, after the token expires. The reply has no new refresh
        // token, so the old one stays.
        h.clock.set(start() + Duration::hours(1));
        let refresh_url = p.refresh.unwrap_or(p.token);
        h.http
            .reply("POST", refresh_url, token_reply(&second, None, Some(1_800)));
        h.san
            .get_connection("dev", &conn.key(), GetOptions::default())
            .await
            .unwrap();
        let sent = h.http.requests_to(refresh_url);
        let form = token_form(p, sent.last().unwrap(), &secret);
        assert_eq!(form["grant_type"], "refresh_token", "{name}");
        assert!(form["refresh_token"] == refresh, "{name}: refresh token");

        // The proxy call has the new token.
        let (endpoint, full) = p.call;
        h.http
            .reply("GET", full, HttpResponse::json(200, &json!({})));
        let reply = h
            .san
            .proxy("dev", &conn.key(), ProxyRequest::get(endpoint))
            .await
            .unwrap();
        assert_eq!(reply.status, 200, "{name}");
        assert!(
            is_bearer(&h.http.requests_to(full)[0], &second),
            "{name}: the call has the new token"
        );
    }
}

/// An API key entry: the name, the header and its value before the key, and
/// the full URL of the credential check.
type Key = (
    &'static str,
    &'static str,
    &'static str,
    Option<&'static str>,
);

const KEYS: &[Key] = &[
    ("brave-search", "x-subscription-token", "", None),
    (
        "exa",
        "x-api-key",
        "",
        Some("https://api.exa.ai/v0/teams/me"),
    ),
    (
        "firecrawl",
        "authorization",
        "Bearer ",
        Some("https://api.firecrawl.dev/v2/team/credit-usage"),
    ),
    (
        "fly-machines",
        "authorization",
        "Bearer ",
        Some("https://api.machines.dev/v1/tokens/current"),
    ),
    (
        "gemini",
        "x-goog-api-key",
        "",
        Some("https://generativelanguage.googleapis.com/v1beta/models"),
    ),
    (
        "mistral",
        "authorization",
        "Bearer ",
        Some("https://api.mistral.ai/v1/models"),
    ),
    (
        "openrouter",
        "authorization",
        "Bearer ",
        Some("https://openrouter.ai/api/v1/key"),
    ),
    (
        "sprites",
        "authorization",
        "Bearer ",
        Some("https://api.sprites.dev/v1/sprites"),
    ),
    (
        "typesafe",
        "authorization",
        "Bearer ",
        Some("https://api.typesafe.ai/v1/models"),
    ),
];

async fn connect_key(h: &Harness, name: &str, key: &str) -> Result<Connection, Error> {
    let token = session(h).await;
    h.san
        .connect_api_key(&token, name, Secret::new(key), ConnectOptions::default())
        .await
}

fn is_refused(result: &Result<Connection, Error>) -> bool {
    matches!(
        result,
        Err(Error::Provider {
            code: "connection_test_failed",
            ..
        })
    )
}

#[tokio::test]
async fn api_key_providers_check_the_key_and_send_it() {
    for (name, header, prefix, check) in KEYS {
        let h = ready(name, None).await;
        let key = random_secret();
        if let Some(check) = check {
            h.http.reply("GET", check, HttpResponse::new(401, "{}"));
            assert!(
                is_refused(&connect_key(&h, name, &key).await),
                "{name}: a refused key makes no connection"
            );
            h.http.reply("GET", check, HttpResponse::new(200, "{}"));
        }
        let conn = connect_key(&h, name, &key).await.unwrap();
        h.san
            .proxy("dev", &conn.key(), ProxyRequest::get("/v1/any"))
            .await
            .unwrap();
        let want = format!("{prefix}{key}");
        let sent = h.http.requests();
        let mut calls = sent.iter().filter(|r| r.method == "GET").peekable();
        assert!(calls.peek().is_some(), "{name}");
        assert!(
            calls.all(|r| r.header_value(header) == Some(want.as_str())),
            "{name}: each call has the key in {header}"
        );
    }
}

#[tokio::test]
async fn brave_search_calls_its_api_root() {
    let h = ready("brave-search", None).await;
    let conn = connect_key(&h, "brave-search", &random_secret())
        .await
        .unwrap();
    let url = "https://api.search.brave.com/res/v1/web/search";
    h.http.reply("GET", url, HttpResponse::new(200, "{}"));
    let request = ProxyRequest::get("/v1/web/search?q=rust");
    let reply = h.san.proxy("dev", &conn.key(), request).await.unwrap();
    assert_eq!(reply.status, 200);
}

/// The Bot API server decodes the path, so `%3A` is the colon of the token.
#[tokio::test]
async fn telegram_puts_the_token_in_the_path() {
    let h = ready("telegram", None).await;
    let part = random_secret();
    let key = format!("123456:{part}");
    let root = format!("https://api.telegram.org/bot123456%3A{part}");
    let check = format!("{root}/getMe");
    h.http.reply("GET", &check, HttpResponse::new(401, "{}"));
    assert!(is_refused(&connect_key(&h, "telegram", &key).await));
    h.http.reply("GET", &check, HttpResponse::new(200, "{}"));
    let conn = connect_key(&h, "telegram", &key).await.unwrap();
    let send = format!("{root}/sendMessage");
    h.http.reply("POST", &send, HttpResponse::new(200, "{}"));
    let request = ProxyRequest::new("POST", "/sendMessage");
    let reply = h.san.proxy("dev", &conn.key(), request).await.unwrap();
    assert_eq!(reply.status, 200);
}

#[tokio::test]
async fn jira_scoped_tokens_use_the_gateway_of_the_site() {
    const ROOT: &str = "https://api.atlassian.com/ex/jira/11223344-a1b2-4b33-8c44-def123456789";
    let cloud = [("cloudId", "11223344-a1b2-4b33-8c44-def123456789")];
    let h = ready("jira-scoped", None).await;
    let connect = async |config: &[(&str, &str)]| {
        let token = session(&h).await;
        let (user, secret) = ("me@example.com".to_owned(), Secret::new(random_secret()));
        h.san
            .connect_basic(&token, "jira-scoped", user, secret, options(config))
            .await
    };
    let (me, projects) = (
        format!("{ROOT}/rest/api/3/myself"),
        format!("{ROOT}/rest/api/3/project/search"),
    );
    // A token with only `read:jira-work` cannot read the user.
    h.http.reply("GET", &me, HttpResponse::new(401, "{}"));
    h.http.reply("GET", &projects, HttpResponse::new(401, "{}"));
    assert!(is_refused(&connect(&cloud).await));
    h.http.reply("GET", &projects, HttpResponse::new(200, "{}"));
    let conn = connect(&cloud).await.unwrap();
    let request = ProxyRequest::get("/rest/api/3/project/search");
    let reply = h.san.proxy("dev", &conn.key(), request).await.unwrap();
    assert_eq!(reply.status, 200);
    let sent = h.http.requests_to(&projects);
    assert!(
        sent.last()
            .and_then(|r| r.header_value("authorization"))
            .is_some_and(|v| v.starts_with("Basic "))
    );
    for bad in ["a/b", "a.example.com", "../x"] {
        assert!(connect(&[("cloudId", bad)]).await.is_err(), "{bad}");
    }
}
