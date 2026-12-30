//! Warden: the redirect URI of an MCP client must be a web URL (ADR 0018).
//!
//! Any person on the internet can be an MCP client: a client is only an
//! `https` URL with a metadata document. The app sends the browser to the
//! `redirect_to` of an approval or a denial. Before the fix, a document
//! could list a `javascript:` redirect URI. Then `redirect_to` was a script
//! of the client, and it ran in the page of the app where the person is
//! signed in, also when the person denied the request.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use san_mateo::transport::HttpResponse;
use serde_json::{Value, json};
use tower::ServiceExt as _;

const CLIENT: &str = "https://client.example/oauth/meta.json";
/// RFC 7636, appendix B.
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

struct Reply {
    status: StatusCode,
    location: String,
    body: Value,
}

async fn send(h: &Harness, method: &str, uri: &str, body: Option<&Value>) -> Reply {
    let mut req = Request::builder().method(method).uri(uri);
    if body.is_some() {
        req = req
            .header("authorization", format!("Bearer {SECRET}"))
            .header("content-type", "application/json");
    }
    let body = body.map_or_else(Body::empty, |b| Body::from(b.to_string()));
    let res = san_mateo::api::router(h.san.clone())
        .oneshot(req.body(body).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let location = res
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    Reply {
        status,
        location,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

/// An anonymous client starts a sign-in with a redirect URI that its own
/// document lists. `response_type` is `code` in a good request.
async fn authorize(h: &Harness, redirect_uri: &str, response_type: &str) -> Reply {
    let doc = json!({
        "client_id": CLIENT,
        "client_name": "Example agent",
        "redirect_uris": [redirect_uri],
    });
    h.http.reply("GET", CLIENT, HttpResponse::json(200, &doc));
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("response_type", response_type),
            ("client_id", CLIENT),
            ("redirect_uri", redirect_uri),
            ("code_challenge", CHALLENGE),
            ("code_challenge_method", "S256"),
            ("resource", &format!("{SERVER}/mcp")),
            ("state", "st-1"),
        ])
        .finish();
    send(h, "GET", &format!("/oauth2/dev/authorize?{query}"), None).await
}

/// Runs a sign-in to the decision of the app. Returns the URL that the app
/// sends the browser to, or `None` when San Mateo refuses the client.
async fn redirect_to(redirect_uri: &str, decision: &str) -> Option<String> {
    let h = ready().await;
    let r = authorize(&h, redirect_uri, "code").await;
    if r.status == StatusCode::BAD_REQUEST {
        assert_eq!(r.location, "");
        return None;
    }
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let id = query_of(&r.location)["request_id"].clone();
    let body = match decision {
        "approve" => json!({"scopes": ["environment:mcp"], "expires_in_ms": 60_000}),
        _ => json!({}),
    };
    let uri = format!("/oauth2/requests/{id}/{decision}");
    let r = send(&h, "POST", &uri, Some(&body)).await;
    assert_eq!(r.status, StatusCode::OK);
    Some(r.body["redirect_to"].as_str().unwrap().to_owned())
}

/// The scheme of a URL. The full URL can hold a code, so no failure
/// message shows it.
fn scheme(url: &str) -> String {
    url::Url::parse(url).unwrap().scheme().to_owned()
}

const SCRIPTS: &[&str] = &[
    "javascript:document.title='SENTINEL'//",
    "JavaScript:document.title='SENTINEL'//",
    // The browser removes the tab, and the part after `//` is a comment
    // that ends at the line feed.
    "java\tscript://client.example/%0adocument.title='SENTINEL'//",
    "data:text/html,<script>document.title='SENTINEL'</script>",
    "vbscript:SENTINEL",
];

#[tokio::test]
async fn a_denied_client_gets_no_script_into_the_page_of_the_app() {
    for uri in SCRIPTS {
        let to = redirect_to(uri, "deny").await;
        assert_eq!(to.as_deref().map(scheme), None, "redirect_to for {uri:?}");
    }
}

#[tokio::test]
async fn an_approved_client_gets_no_script_into_the_page_of_the_app() {
    for uri in SCRIPTS {
        let to = redirect_to(uri, "approve").await;
        assert_eq!(to.as_deref().map(scheme), None, "redirect_to for {uri:?}");
    }
}

#[tokio::test]
async fn a_bad_request_does_not_go_back_to_a_script() {
    for uri in SCRIPTS {
        let h = ready().await;
        let r = authorize(&h, uri, "token").await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{uri:?}");
        assert_eq!(r.location, "");
    }
}

/// MCP 2026-07-28, Communication Security: a redirect URI is `localhost`
/// or uses HTTPS. Else the code goes over the network in clear text, or to
/// any app that takes the scheme.
#[tokio::test]
async fn a_code_goes_only_to_https_or_to_this_computer() {
    for uri in [
        "http://client.example/cb",
        "http://127.0.0.1.client.example/cb",
        "http://localhost.client.example/cb",
        "ftp://client.example/cb",
        "agent://callback",
    ] {
        let to = redirect_to(uri, "approve").await;
        assert_eq!(to.as_deref().map(scheme), None, "redirect_to for {uri:?}");
    }
}

/// The control: the redirect URIs of real clients work.
#[tokio::test]
async fn https_and_loopback_redirect_uris_work() {
    for uri in [
        "https://client.example/cb",
        "https://client.example/cb?tenant=1",
        "http://127.0.0.1:33418/callback",
        "http://localhost:8787/callback",
        "http://[::1]:8787/callback",
    ] {
        for (decision, name) in [("approve", "code"), ("deny", "error")] {
            let to = redirect_to(uri, decision).await.unwrap();
            assert!(to.starts_with(uri), "{decision} {uri}");
            assert!(query_of(&to).contains_key(name), "{decision} {uri}");
        }
    }
}
