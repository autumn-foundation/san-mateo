//! An environment can have its own OAuth callback URL, on another host name
//! or path than `server_url`. The flow cookie stays on the host of
//! `server_url`, so the callback goes back there to find it.
//!
//! These tests follow the redirects with a small browser that keeps the
//! cookie rules of RFC 6265: a host-only cookie goes only to its host, and
//! only to its path.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::*;
use san_mateo::store::ConnectionFilter;
use san_mateo::transport::HttpResponse;
use san_mateo::{
    ConnectSessionInput, EnvironmentConfig, MemoryStore, MemoryTransport, NewIntegration, Registry,
    SanMateo, Secret,
};
use tower::ServiceExt as _;
use url::Url;

const CATALOG: &str = r"
hub:
    auth_mode: OAUTH2
    authorization_url: https://hub.example.com/authorize
    token_url: https://hub.example.com/token
    proxy:
        base_url: https://api.hub.example.com
o1:
    auth_mode: OAUTH1
    request_url: https://o1.example.com/oauth/request_token
    authorization_url: https://o1.example.com/oauth/authorize
    token_url: https://o1.example.com/oauth/access_token
    proxy:
        base_url: https://api.o1.example.com
";
const TOKEN_URL: &str = "https://hub.example.com/token";
/// The callback URL of the environment `eu`, on another host name.
const OTHER_HOST: &str = "https://auth.example.com/oauth/callback";

struct App {
    san: SanMateo,
    http: MemoryTransport,
}

/// An app whose environment `eu` has the callback URL `callback`.
async fn app(server_url: &str, callback: Option<&str>) -> App {
    let http = MemoryTransport::new();
    http.reply("POST", HOOK, HttpResponse::new(200, ""));
    http.reply("POST", TOKEN_URL, token_reply("at-1", None, None));
    http.reply(
        "POST",
        "https://o1.example.com/oauth/request_token",
        HttpResponse::new(
            200,
            "oauth_token=temp-1&oauth_token_secret=ts-1&oauth_callback_confirmed=true",
        ),
    );
    http.reply(
        "POST",
        "https://o1.example.com/oauth/access_token",
        HttpResponse::new(200, "oauth_token=at-1&oauth_token_secret=ats-1"),
    );
    let mut eu = EnvironmentConfig::new("eu", "sk_test_eu_0123456789");
    eu.callback_url = callback.map(str::to_owned);
    let san = builder_with_catalog(
        Arc::new(MemoryStore::new()),
        Arc::new(http.clone()),
        Arc::new(san_mateo::clock::ManualClock::new(start())),
        Registry::new(),
        CATALOG,
    )
    .server_url(server_url)
    .environment(eu)
    .build()
    .unwrap();
    for key in ["hub", "o1"] {
        san.create_integration(
            "eu",
            NewIntegration {
                unique_key: key.to_owned(),
                provider: key.to_owned(),
                client_id: Some("id".to_owned()),
                client_secret: Some(Secret::new("secret")),
                ..NewIntegration::default()
            },
        )
        .await
        .unwrap();
    }
    App { san, http }
}

struct Cookie {
    host: String,
    path: String,
    pair: String,
}

/// One browser with its cookie jar.
#[derive(Default)]
struct Browser(Vec<Cookie>);

struct Page {
    status: StatusCode,
    location: Option<Url>,
    body: String,
}

impl Browser {
    /// Sends one GET. A proxy in front of the router maps the public URL to
    /// the route: each path that ends the OAuth flow goes to
    /// `/oauth/callback`, and the path of `server_url` goes away.
    async fn get(&mut self, app: &App, url: &Url) -> Page {
        let host = url.host_str().unwrap().to_owned();
        let cookies: Vec<&str> = self
            .0
            .iter()
            .filter(|c| c.host == host && url.path().starts_with(&c.path))
            .map(|c| c.pair.as_str())
            .collect();
        let route = url
            .path()
            .find("/oauth/")
            .map_or("/oauth/callback", |at| &url.path()[at..]);
        let mut req = Request::get(format!("{route}?{}", url.query().unwrap_or_default()))
            .header(header::HOST, &host);
        if !cookies.is_empty() {
            req = req.header(header::COOKIE, cookies.join("; "));
        }
        let res = san_mateo::api::router(app.san.clone())
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        for set in res.headers().get_all(header::SET_COOKIE) {
            let set = set.to_str().unwrap();
            assert!(!set.contains("Domain="), "a host-only cookie: {set}");
            let path = set.split("; ").find_map(|a| a.strip_prefix("Path="));
            self.0.push(Cookie {
                host: host.clone(),
                path: path.unwrap().to_owned(),
                pair: set.split(';').next().unwrap().to_owned(),
            });
        }
        let status = res.status();
        let location = res
            .headers()
            .get(header::LOCATION)
            .map(|v| Url::parse(v.to_str().unwrap()).unwrap());
        if location.is_some() && route == "/oauth/callback" {
            assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
            assert_eq!(res.headers()[header::REFERRER_POLICY], "no-referrer");
        }
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        Page {
            status,
            location,
            body: String::from_utf8_lossy(&body).into_owned(),
        }
    }

    /// Opens `url` and follows the redirects, at most three.
    /// Gives the last page and the number of redirects.
    async fn open(&mut self, app: &App, url: &Url) -> (Page, usize) {
        let mut url = url.clone();
        for hops in 0..=3 {
            let page = self.get(app, &url).await;
            match page.location.clone() {
                Some(next) => url = next,
                None => return (page, hops),
            }
        }
        panic!("the callback redirects in a loop");
    }

    /// Starts a flow and gives the provider URL.
    async fn start(&mut self, app: &App, key: &str) -> Url {
        let token = app
            .san
            .create_connect_session("eu", ConnectSessionInput::default())
            .await
            .unwrap()
            .token
            .expose()
            .to_owned();
        let base = app.san.config().server_url.trim_end_matches('/').to_owned();
        let url = format!("{base}/oauth/connect/{key}?connect_session_token={token}");
        let page = self.get(app, &Url::parse(&url).unwrap()).await;
        assert_eq!(page.status, StatusCode::FOUND, "{}", page.body);
        page.location.unwrap()
    }
}

/// The callback that the provider sends for the provider URL `consent`.
fn hub_callback(consent: &Url) -> Url {
    let q = query_of(consent.as_str());
    let mut url = Url::parse(&q["redirect_uri"]).unwrap();
    url.query_pairs_mut()
        .append_pair("code", "a+b/c &d")
        .append_pair("state", &q["state"]);
    url
}

async fn connections(app: &App) -> usize {
    app.san
        .list_connections("eu", &ConnectionFilter::default())
        .await
        .unwrap()
        .len()
}

#[tokio::test]
async fn a_callback_url_on_another_host_or_path_connects() {
    for (server, callback) in [
        (SERVER, OTHER_HOST),
        // The same host, and a proxy that maps the path.
        (SERVER, "https://sm.example.com/cb"),
        // A router below a path, and a callback URL with its own query.
        (
            "https://sm.example.com/auth/",
            "https://app.example.com/cb?t=1",
        ),
    ] {
        let app = app(server, Some(callback)).await;
        let mut browser = Browser::default();
        let consent = browser.start(&app, "hub").await;
        let (page, hops) = browser.open(&app, &hub_callback(&consent)).await;
        assert_eq!(page.status, StatusCode::OK, "{callback}: {}", page.body);
        assert_eq!(hops, 1, "{callback}");
        assert_eq!(connections(&app).await, 1, "{callback}");
        // The provider gets the redirect URI of the flow and the exact code.
        let sent = &app.http.requests_to(TOKEN_URL)[0];
        let form: BTreeMap<String, String> = url::form_urlencoded::parse(&sent.body)
            .into_owned()
            .collect();
        assert_eq!(form["redirect_uri"], callback);
        assert_eq!(form["code"], "a+b/c &d");
    }
}

#[tokio::test]
async fn an_oauth1_callback_on_another_host_connects() {
    let app = app(SERVER, Some(OTHER_HOST)).await;
    let mut browser = Browser::default();
    browser.start(&app, "o1").await;
    let callback = format!("{OTHER_HOST}?oauth_token=temp-1&oauth_verifier=v-1");
    let (page, _) = browser.open(&app, &Url::parse(&callback).unwrap()).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert_eq!(connections(&app).await, 1);
}

/// The return to `server_url` must not open the attack of
/// `oauth_browser_binding.rs`: a victim with the provider URL of another
/// person has no flow cookie on any host.
#[tokio::test]
async fn another_browser_gets_no_connection_and_no_loop() {
    let app = app(SERVER, Some(OTHER_HOST)).await;
    let mut mallory = Browser::default();
    let callback = hub_callback(&mallory.start(&app, "hub").await);

    let (page, hops) = Browser::default().open(&app, &callback).await;
    assert_eq!(page.status, StatusCode::BAD_REQUEST, "{}", page.body);
    assert!(page.body.contains("invalid_oauth_state"), "{}", page.body);
    assert_eq!(hops, 1);
    assert_eq!(connections(&app).await, 0);
    assert!(app.http.requests_to(TOKEN_URL).is_empty());

    // The state is not used: the browser that started the flow can finish.
    let (page, _) = mallory.open(&app, &callback).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
}

/// With the callback on `server_url`, a browser with no cookie gets the
/// error at once.
#[tokio::test]
async fn a_callback_on_the_server_url_never_redirects() {
    let same = format!("{SERVER}/oauth/callback");
    for callback in [None, Some(same.as_str())] {
        let app = app(SERVER, callback).await;
        let url = hub_callback(&Browser::default().start(&app, "hub").await);
        let (page, hops) = Browser::default().open(&app, &url).await;
        assert_eq!(page.status, StatusCode::BAD_REQUEST);
        assert_eq!(hops, 0);
    }
}

/// The callback of one integration (`custom.own_callback`) keeps its key on
/// the way back to `server_url`.
#[tokio::test]
async fn an_own_callback_on_another_host_connects() {
    for callback in [OTHER_HOST, "https://auth.example.com/oauth/callback?t=1"] {
        let app = app(SERVER, Some(callback)).await;
        let patch = san_mateo::IntegrationPatch {
            custom: Some(BTreeMap::from([(
                "own_callback".to_owned(),
                "true".to_owned(),
            )])),
            ..san_mateo::IntegrationPatch::default()
        };
        app.san
            .update_integration("eu", "hub", patch)
            .await
            .unwrap();
        let mut browser = Browser::default();
        let consent = browser.start(&app, "hub").await;
        let url = hub_callback(&consent);
        assert_eq!(url.path(), "/oauth/callback/hub");
        let (page, hops) = browser.open(&app, &url).await;
        assert_eq!(page.status, StatusCode::OK, "{callback}: {}", page.body);
        assert_eq!(hops, 1, "{callback}");
        assert_eq!(connections(&app).await, 1, "{callback}");
    }
}

/// A request with no state is no callback of a flow.
#[tokio::test]
async fn a_callback_with_no_state_does_not_redirect() {
    let app = app(SERVER, Some(OTHER_HOST)).await;
    let url = Url::parse(&format!("{OTHER_HOST}?code=c1")).unwrap();
    let (page, hops) = Browser::default().open(&app, &url).await;
    assert_eq!((page.status, hops), (StatusCode::BAD_REQUEST, 0));
}
