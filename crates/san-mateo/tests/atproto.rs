//! `ATPROTO_OAUTH2`: an end user signs in with an AT Protocol account (ADR
//! 0066). The fake network checks each DPoP proof, each nonce and each client
//! assertion, as a real server does.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::*;
use san_mateo::clock::ManualClock;
use san_mateo::dpop::{ProofRequest, check_proof, normalize_htu};
use san_mateo::jwt::{Jwks, Jwt};
use san_mateo::store::{ConnectionFilter, MemoryStore};
use san_mateo::transport::{HttpRequest, HttpResponse, TransportError};
use san_mateo::{
    ConnectSessionInput, ConnectionKey, Credentials, Error, GetOptions, HttpTransport,
    IntegrationDefaults, ProxyRequest, Registry, SanMateo,
};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const CATALOG: &str = include_str!("../providers/providers.yaml");
const DID: &str = "did:plc:ewvi7nxzyoun6zhxrhs64oiz";
const OTHER_DID: &str = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa";
const HANDLE: &str = "alice.example.com";
const PDS: &str = "https://pds.example.com";
const PDS_2: &str = "https://pds2.example.com";
const AS: &str = "https://entry.example.com";
const EVIL: &str = "https://evil.example.com";
const CLIENT: &str = "https://sm.example.com/oauth/client/dev/bluesky";
const RECORDS: &str = "/xrpc/com.atproto.repo.listRecords";

/// The AT Protocol network.
struct Net {
    clock: Arc<ManualClock>,
    log: Vec<HttpRequest>,
    /// The TXT values of [`HANDLE`].
    txt: Vec<String>,
    /// The body of `/.well-known/atproto-did` at the handle.
    well_known: Option<String>,
    /// The DID documents, by DID.
    docs: BTreeMap<String, Value>,
    /// The authorization server of each PDS.
    servers: BTreeMap<String, Vec<String>>,
    /// The metadata of each authorization server.
    metadata: BTreeMap<String, Value>,
    /// The client document that the server read.
    client: Value,
    /// The nonce that each proof must have.
    nonce: String,
    /// `true`: refuse each nonce.
    never_happy: bool,
    /// The key of the session, from the pushed request.
    jkt: Option<String>,
    pushed: BTreeMap<String, String>,
    /// The fields of a token reply that a test changes.
    token: Value,
    access: String,
    refresh: String,
    count: u32,
}

#[derive(Clone)]
struct Network(Arc<Mutex<Net>>);

fn document(did: &str, handle: &str, pds: &str) -> Value {
    json!({
        "id": did,
        "alsoKnownAs": [format!("at://{handle}")],
        "service": [{"id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": pds}],
    })
}

fn metadata(issuer: &str) -> Value {
    json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oauth/authorize"),
        "token_endpoint": format!("{issuer}/oauth/token"),
        "pushed_authorization_request_endpoint": format!("{issuer}/oauth/par"),
        "require_pushed_authorization_requests": true,
        "scopes_supported": ["atproto", "transition:generic"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
        "token_endpoint_auth_signing_alg_values_supported": ["ES256"],
        "dpop_signing_alg_values_supported": ["ES256"],
        "authorization_response_iss_parameter_supported": true,
        "client_id_metadata_document_supported": true,
    })
}

fn form(r: &HttpRequest) -> BTreeMap<String, String> {
    url::form_urlencoded::parse(&r.body).into_owned().collect()
}

impl Net {
    /// The error of a proof, if any. The nonce comes last, as at a server.
    fn proof_error(&mut self, r: &HttpRequest, token: Option<&str>) -> Option<&'static str> {
        let proofs: Vec<_> = r
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("dpop"))
            .collect();
        assert_eq!(proofs.len(), 1, "a request has one proof: {}", r.url);
        let proof = &proofs[0].1;
        let urls = [normalize_htu(&r.url).unwrap()];
        let now_ms = san_mateo::clock::Clock::now_ms(&*self.clock);
        let request = ProofRequest {
            method: &r.method,
            urls: &urls,
            token,
            now_ms,
        };
        let checked = check_proof(proof, &request).expect("a good proof");
        let jkt = self.jkt.get_or_insert_with(|| checked.jkt.clone());
        if *jkt != checked.jkt {
            return Some("invalid_dpop_proof");
        }
        let jwt = Jwt::parse(proof).unwrap();
        (self.never_happy || jwt.claim_str("nonce") != Some(self.nonce.as_str()))
            .then_some("use_dpop_nonce")
    }

    /// Checks the client of a PAR or token request.
    fn check_client(&self, body: &BTreeMap<String, String>, issuer: &str) {
        if body["client_id"].starts_with("http://localhost") {
            assert!(!body.contains_key("client_assertion"));
            return;
        }
        assert_eq!(body["client_id"], CLIENT);
        assert_eq!(
            body["client_assertion_type"],
            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
        );
        let jwt = Jwt::parse(&body["client_assertion"]).unwrap();
        let keys = Jwks::parse(self.client["jwks"].to_string().as_bytes()).unwrap();
        assert!(keys.verify(&jwt), "the client key signs the assertion");
        assert!(jwt.header_str("kid").is_some());
        for (claim, want) in [("iss", CLIENT), ("sub", CLIENT), ("aud", issuer)] {
            assert_eq!(jwt.claim_str(claim), Some(want), "{claim}");
        }
        assert!(jwt.claim_str("jti").is_some());
        assert!(jwt.time_ms("exp") > jwt.time_ms("iat"));
    }

    fn json(&self, status: u16, body: &Value) -> HttpResponse {
        HttpResponse::json(status, body).header("DPoP-Nonce", self.nonce.clone())
    }

    fn par(&mut self, r: &HttpRequest, issuer: &str) -> HttpResponse {
        if let Some(e) = self.proof_error(r, None) {
            return self.json(400, &json!({"error": e}));
        }
        let body = form(r);
        self.check_client(&body, issuer);
        self.pushed = body;
        self.json(201, &json!({"request_uri": "urn:req-1", "expires_in": 300}))
    }

    fn token(&mut self, r: &HttpRequest, issuer: &str) -> HttpResponse {
        if let Some(e) = self.proof_error(r, None) {
            return self.json(400, &json!({"error": e}));
        }
        let body = form(r);
        self.check_client(&body, issuer);
        let good = match body["grant_type"].as_str() {
            "authorization_code" => {
                body["code"] == "c1"
                    && body["redirect_uri"] == self.pushed["redirect_uri"]
                    && san_mateo::oauth2::pkce_challenge(&body["code_verifier"])
                        == self.pushed["code_challenge"]
            }
            _ => body["refresh_token"] == self.refresh,
        };
        if !good {
            return self.json(400, &json!({"error": "invalid_grant"}));
        }
        self.count += 1;
        self.access = format!("at-{}", self.count);
        self.refresh = format!("rt-{}", self.count);
        let mut reply = json!({
            "access_token": self.access, "refresh_token": self.refresh,
            "token_type": "DPoP", "expires_in": 3600, "sub": DID,
            "scope": "atproto transition:generic",
        });
        for (k, v) in self.token.as_object().unwrap() {
            reply[k] = v.clone();
        }
        self.json(200, &reply)
    }

    fn xrpc(&mut self, r: &HttpRequest) -> HttpResponse {
        let auth = r.header_value("authorization").unwrap_or_default();
        let token = auth.strip_prefix("DPoP ").expect("the DPoP scheme");
        let error = self
            .proof_error(r, Some(token))
            .or_else(|| (token != self.access).then_some("invalid_token"));
        let Some(e) = error else {
            return self.json(200, &json!({"records": []}));
        };
        self.json(401, &json!({"error": e}))
            .header("WWW-Authenticate", format!("DPoP error=\"{e}\""))
    }

    fn answer(&mut self, r: &HttpRequest) -> HttpResponse {
        let url = url::Url::parse(&r.url).unwrap();
        let origin = url.origin().ascii_serialization();
        let missing = HttpResponse::new(404, "");
        let found = |v: Option<&Value>| {
            v.map_or_else(
                || HttpResponse::new(404, ""),
                |v| HttpResponse::json(200, v),
            )
        };
        match (origin.as_str(), url.path()) {
            ("https://hooks.example.com", _) => HttpResponse::new(200, ""),
            ("https://cloudflare-dns.com", "/dns-query") => {
                let q: BTreeMap<_, _> = url.query_pairs().into_owned().collect();
                assert_eq!(q["type"], "TXT");
                assert_eq!(r.header_value("accept"), Some("application/dns-json"));
                let answers: Vec<Value> = self
                    .txt
                    .iter()
                    .filter(|_| q["name"] == format!("_atproto.{HANDLE}"))
                    .map(|t| json!({"type": 16, "data": format!("\"{t}\"")}))
                    .collect();
                HttpResponse::json(200, &json!({"Status": 0, "Answer": answers}))
            }
            ("https://alice.example.com", "/.well-known/atproto-did") => self
                .well_known
                .as_ref()
                .map_or(missing, |t| HttpResponse::new(200, t.clone())),
            ("https://plc.directory", did) => found(self.docs.get(&did[1..])),
            ("https://web.example.com", "/.well-known/did.json") => {
                found(self.docs.get("did:web:web.example.com"))
            }
            (_, "/.well-known/oauth-protected-resource") => found(
                self.servers
                    .get(&origin)
                    .map(|s| json!({"resource": origin, "authorization_servers": s}))
                    .as_ref(),
            ),
            (_, "/.well-known/oauth-authorization-server") => found(self.metadata.get(&origin)),
            (_, "/oauth/par") => self.par(r, &origin),
            (_, "/oauth/token") => self.token(r, &origin),
            (_, path) if path.starts_with("/xrpc/") => self.xrpc(r),
            _ => missing,
        }
    }
}

#[async_trait]
impl HttpTransport for Network {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let mut net = self.net();
        net.log.push(request.clone());
        Ok(net.answer(&request))
    }
}

impl Network {
    fn net(&self) -> MutexGuard<'_, Net> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn sent(&self, url: &str) -> Vec<HttpRequest> {
        self.net()
            .log
            .iter()
            .filter(|r| r.url.split('?').next() == Some(url))
            .cloned()
            .collect()
    }
}

struct World {
    san: SanMateo,
    net: Network,
    clock: Arc<ManualClock>,
}

fn world_at(server_url: &str) -> World {
    let clock = Arc::new(ManualClock::new(start()));
    let servers = [(PDS, AS), (PDS_2, AS), (EVIL, EVIL)];
    let net = Network(Arc::new(Mutex::new(Net {
        clock: clock.clone(),
        log: Vec::new(),
        txt: vec![format!("did={DID}")],
        well_known: None,
        docs: [
            (DID.to_owned(), document(DID, HANDLE, PDS)),
            (
                OTHER_DID.to_owned(),
                document(OTHER_DID, "bob.example.com", PDS),
            ),
        ]
        .into(),
        servers: servers
            .iter()
            .map(|(p, s)| ((*p).to_owned(), vec![(*s).to_owned()]))
            .collect(),
        metadata: [AS, EVIL]
            .iter()
            .map(|s| ((*s).to_owned(), metadata(s)))
            .collect(),
        client: Value::Null,
        nonce: "n-1".to_owned(),
        never_happy: false,
        jkt: None,
        pushed: BTreeMap::new(),
        token: json!({}),
        access: String::new(),
        refresh: String::new(),
        count: 0,
    })));
    let san = builder_with_catalog(
        Arc::new(MemoryStore::new()),
        Arc::new(net.clone()),
        clock.clone(),
        Registry::new(),
        CATALOG,
    )
    .server_url(server_url)
    .build()
    .unwrap();
    World { san, net, clock }
}

async fn world_with(custom: Value) -> World {
    let w = world_at(SERVER);
    w.add("bluesky", custom).await;
    let doc = w.get("/oauth/client/dev/bluesky", "").await;
    assert_eq!(doc.status, StatusCode::OK, "{}", doc.body);
    w.net.net().client = doc.json();
    w
}

async fn world() -> World {
    world_with(json!({})).await
}

struct Reply {
    status: StatusCode,
    location: String,
    cookie: String,
    body: String,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap()
    }
}

impl World {
    async fn send(&self, req: Request<Body>) -> Reply {
        let res = san_mateo::api::router(self.san.clone())
            .oneshot(req)
            .await
            .unwrap();
        let (parts, body) = res.into_parts();
        let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        let text = |name| {
            parts
                .headers
                .get(name)
                .map(|v| v.to_str().unwrap().to_owned())
                .unwrap_or_default()
        };
        let (status, location) = (parts.status, text(header::LOCATION));
        let cookie = text(header::SET_COOKIE)
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        Reply {
            status,
            location,
            cookie,
            body: String::from_utf8_lossy(&body).into_owned(),
        }
    }

    async fn get(&self, uri: &str, cookie: &str) -> Reply {
        let req = Request::builder().uri(uri).header(header::COOKIE, cookie);
        self.send(req.body(Body::empty()).unwrap()).await
    }

    async fn api(&self, method: &str, uri: &str, body: &Value) -> Reply {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {SECRET}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        self.send(req).await
    }

    async fn add(&self, provider: &str, custom: Value) {
        let body = json!({"unique_key": provider, "provider": provider, "custom": custom});
        let r = self.api("POST", "/integrations", &body).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    }

    async fn start_in(&self, input: ConnectSessionInput, who: &str) -> Reply {
        let session = self.san.create_connect_session("dev", input).await.unwrap();
        let who: String = url::form_urlencoded::byte_serialize(who.as_bytes()).collect();
        let uri = format!(
            "/oauth/connect/bluesky?connect_session_token={}&params[handle]={who}",
            session.token.expose()
        );
        self.get(&uri, "").await
    }

    async fn start(&self, who: &str) -> Reply {
        self.start_in(ConnectSessionInput::default(), who).await
    }

    async fn started(&self, who: &str) -> Reply {
        let r = self.start(who).await;
        assert_eq!(r.status, StatusCode::FOUND, "{}", r.body);
        r
    }

    async fn refused(&self, who: &str, status: StatusCode, text: &str) {
        let r = self.start(who).await;
        assert_eq!(r.status, status, "{who}: {}", r.body);
        assert!(r.body.contains(text), "{who}: {}", r.body);
        assert!(self.net.sent(&format!("{AS}/oauth/par")).is_empty());
    }

    /// Goes back to the callback with `query` after the state.
    async fn back(&self, flow: &Reply, query: &str) -> Reply {
        let state = self.net.net().pushed["state"].clone();
        let uri = format!("/oauth/callback?state={state}&{query}");
        self.get(&uri, &flow.cookie).await
    }

    async fn finish(&self, flow: &Reply) -> Reply {
        self.back(flow, &format!("code=c1&iss={AS}")).await
    }

    async fn connections(&self) -> Vec<ConnectionKey> {
        self.san
            .list_connections("dev", &ConnectionFilter::default())
            .await
            .unwrap()
            .iter()
            .map(|c| ConnectionKey::new(&c.provider_config_key, &c.connection_id))
            .collect()
    }

    async fn connect(&self) -> ConnectionKey {
        let flow = self.started(HANDLE).await;
        let done = self.finish(&flow).await;
        assert_eq!(done.status, StatusCode::OK, "{}", done.body);
        self.connections().await.remove(0)
    }

    async fn proxy(&self, key: &ConnectionKey, r: ProxyRequest) -> san_mateo::ProxyResponse {
        self.san.proxy("dev", key, r).await.unwrap()
    }

    async fn refresh(&self, key: &ConnectionKey) -> san_mateo::Result<Credentials> {
        let options = GetOptions {
            force_refresh: true,
            ..GetOptions::default()
        };
        self.san
            .get_connection("dev", key, options)
            .await
            .map(|c| c.credentials)
    }
}

fn query_of_url(url: &str) -> BTreeMap<String, String> {
    url::Url::parse(url)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect()
}

// ------------------------------------------------------------------- sign-in

#[tokio::test]
async fn a_person_connects_with_a_handle_and_the_proxy_calls_their_server() {
    let w = world().await;
    let flow = w.started("@Alice.example.com").await;
    // The browser gets only the client and the pushed request.
    assert!(flow.location.starts_with(&format!("{AS}/oauth/authorize?")));
    let q = query_of_url(&flow.location);
    assert_eq!(q.len(), 2, "{q:?}");
    assert_eq!(q["client_id"], CLIENT);
    assert_eq!(q["request_uri"], "urn:req-1");
    let pushed = w.net.net().pushed.clone();
    assert_eq!(pushed["response_type"], "code");
    assert_eq!(pushed["scope"], "atproto transition:generic");
    assert_eq!(pushed["code_challenge_method"], "S256");
    assert_eq!(pushed["login_hint"], HANDLE);
    assert_eq!(pushed["redirect_uri"], format!("{SERVER}/oauth/callback"));
    // The first proof had no nonce, so the server asked for one.
    assert_eq!(w.net.sent(&format!("{AS}/oauth/par")).len(), 2);

    let done = w.finish(&flow).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    // The nonce from the pushed request is good for the token request.
    assert_eq!(w.net.sent(&format!("{AS}/oauth/token")).len(), 1);

    let key = w.connections().await.remove(0);
    let conn = w
        .san
        .get_connection("dev", &key, GetOptions::default())
        .await
        .unwrap();
    assert_eq!(conn.credentials.auth_mode().as_str(), "ATPROTO_OAUTH2");
    assert_eq!(conn.connection_config["did"], DID);
    let Credentials::AtprotoOAuth2(session) = &conn.credentials else {
        panic!("wrong credentials");
    };
    assert_eq!((session.did.as_str(), session.pds_url.as_str()), (DID, PDS));
    assert_eq!(
        (session.issuer.as_str(), session.client_id.as_str()),
        (AS, CLIENT)
    );

    let r = w
        .proxy(&key, ProxyRequest::get(RECORDS).query("repo", DID))
        .await;
    assert_eq!(r.status, 200);
    let sent = w.net.sent(&format!("{PDS}{RECORDS}"));
    assert!(sent.last().unwrap().url.contains("repo=did%3Aplc%3A"));
}

#[tokio::test]
async fn each_form_of_an_account_connects() {
    // The HTTPS method, when DNS has no record.
    let w = world().await;
    w.net.net().txt.clear();
    w.net.net().well_known = Some(format!("{DID}\n"));
    w.connect().await;

    // A DID has no handle step.
    let w = world().await;
    let flow = w.started(DID).await;
    assert_eq!(w.net.net().pushed["login_hint"], DID);
    assert_eq!(w.finish(&flow).await.status, StatusCode::OK);
    assert!(
        w.net
            .sent("https://cloudflare-dns.com/dns-query")
            .is_empty()
    );

    // A `did:web` account.
    let w = world().await;
    let web = "did:web:web.example.com";
    w.net
        .net()
        .docs
        .insert(web.to_owned(), document(web, "web.example.com", PDS));
    w.net.net().token = json!({"sub": web});
    let flow = w.started(web).await;
    assert_eq!(w.finish(&flow).await.status, StatusCode::OK);

    // A server: the person picks the account there. Both the PDS and its
    // sign-in server work.
    for server in [PDS, AS] {
        let w = world().await;
        let flow = w.started(server).await;
        assert!(!w.net.net().pushed.contains_key("login_hint"));
        assert_eq!(w.finish(&flow).await.status, StatusCode::OK, "{server}");
        let key = w.connections().await.remove(0);
        assert_eq!(w.proxy(&key, ProxyRequest::get(RECORDS)).await.status, 200);
    }
}

#[tokio::test]
async fn a_handle_must_agree_in_both_directions() {
    let bad = StatusCode::BAD_GATEWAY;
    // The DID document names another handle.
    let w = world().await;
    w.net
        .net()
        .docs
        .insert(DID.to_owned(), document(DID, "bob.example.com", PDS));
    w.refused(HANDLE, bad, "does not claim the handle").await;

    // Two DIDs in DNS: HTTPS does not decide.
    let w = world().await;
    w.net.net().txt.push(format!("did={OTHER_DID}"));
    w.net.net().well_known = Some(DID.to_owned());
    w.refused(HANDLE, bad, "more than one").await;

    // No DID at all, and a reply that is not a DID.
    let w = world().await;
    w.net.net().txt.clear();
    w.refused(HANDLE, bad, "no AT Protocol account").await;
    w.net.net().well_known = Some("<html>hello</html>".to_owned());
    w.refused(HANDLE, bad, "no AT Protocol account").await;

    // A document for another DID.
    let w = world().await;
    w.net
        .net()
        .docs
        .insert(DID.to_owned(), document(OTHER_DID, HANDLE, PDS));
    w.refused(HANDLE, bad, "DID document").await;
}

#[tokio::test]
async fn a_wrong_identifier_is_refused_before_a_request() {
    let w = world().await;
    let sent = w.net.net().log.len();
    for who in [
        "me@example.com",
        "alice",
        "did:key:z6Mk",
        "https://pds.example.com/x",
    ] {
        w.refused(who, StatusCode::BAD_REQUEST, "handle").await;
    }
    for who in [
        "https://127.0.0.1",
        "https://localhost",
        "http://pds.example.com",
    ] {
        let r = w.start(who).await;
        assert!(r.status.is_client_error() || r.status == StatusCode::BAD_GATEWAY);
    }
    assert_eq!(w.net.net().log.len(), sent);
}

#[tokio::test]
async fn an_internal_server_in_a_did_document_gets_no_request() {
    for pds in [
        "https://10.0.0.1",
        "https://localhost",
        "http://pds.example.com",
    ] {
        let w = world().await;
        w.net
            .net()
            .docs
            .insert(DID.to_owned(), document(DID, HANDLE, pds));
        let r = w.start(HANDLE).await;
        assert_ne!(r.status, StatusCode::FOUND, "{pds}");
        assert!(
            !w.net.net().log.iter().any(|r| r.url.starts_with(pds)),
            "{pds}"
        );
    }
}

#[tokio::test]
async fn the_server_must_follow_the_atproto_profile() {
    for (field, value) in [
        ("pushed_authorization_request_endpoint", Value::Null),
        (
            "pushed_authorization_request_endpoint",
            json!("https://10.0.0.1/par"),
        ),
        ("dpop_signing_alg_values_supported", json!(["RS256"])),
        ("token_endpoint_auth_methods_supported", json!(["none"])),
        (
            "token_endpoint_auth_signing_alg_values_supported",
            json!(["RS256"]),
        ),
        ("scopes_supported", json!(["openid"])),
        (
            "authorization_response_iss_parameter_supported",
            Value::Null,
        ),
        ("client_id_metadata_document_supported", json!(false)),
        ("code_challenge_methods_supported", json!(["plain"])),
        ("issuer", json!(EVIL)),
    ] {
        let w = world().await;
        w.net.net().metadata.get_mut(AS).unwrap()[field] = value;
        w.refused(HANDLE, StatusCode::BAD_GATEWAY, "discovery_failed")
            .await;
    }
    // A PDS names exactly one server.
    for servers in [vec![], vec![AS.to_owned(), EVIL.to_owned()]] {
        let w = world().await;
        w.net.net().servers.insert(PDS.to_owned(), servers);
        w.refused(HANDLE, StatusCode::BAD_GATEWAY, "authorization server")
            .await;
    }
}

#[tokio::test]
async fn a_refused_pushed_request_is_an_error() {
    let w = world().await;
    w.net.net().never_happy = true;
    let r = w.start(HANDLE).await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY, "{}", r.body);
    assert!(r.body.contains("use_dpop_nonce"), "{}", r.body);
    // One send more, not a loop.
    assert_eq!(w.net.sent(&format!("{AS}/oauth/par")).len(), 2);
}

// ------------------------------------------------------------------ callback

#[tokio::test]
async fn the_callback_must_come_from_the_server_of_the_flow() {
    for query in [
        "code=c1".to_owned(),
        format!("code=c1&iss={EVIL}"),
        format!("error=access_denied&error_description=click+here&iss={EVIL}"),
    ] {
        let w = world().await;
        let flow = w.started(HANDLE).await;
        let r = w.back(&flow, &query).await;
        assert!(r.status.is_client_error(), "{query}: {}", r.status);
        assert!(!r.body.contains("click here"));
        assert!(w.net.sent(&format!("{AS}/oauth/token")).is_empty());
    }
    // The person says no.
    let w = world().await;
    let flow = w.started(HANDLE).await;
    let r = w
        .back(&flow, &format!("error=access_denied&iss={AS}"))
        .await;
    assert_ne!(r.status, StatusCode::OK);
    assert!(r.body.contains("access_denied"), "{}", r.body);
    // Another browser: it has no cookie of the flow.
    let w = world().await;
    w.started(HANDLE).await;
    let state = w.net.net().pushed["state"].clone();
    let r = w
        .get(
            &format!("/oauth/callback?state={state}&code=c1&iss={AS}"),
            "",
        )
        .await;
    assert_ne!(r.status, StatusCode::OK);
    assert!(w.connections().await.is_empty());
}

#[tokio::test]
async fn the_token_must_be_for_the_account_that_signed_in() {
    for (who, token) in [
        // The flow is for one account, and the token for another.
        (HANDLE, json!({"sub": OTHER_DID})),
        (HANDLE, json!({"sub": null})),
        (HANDLE, json!({"sub": "alice"})),
        // The spec makes the `atproto` scope and DPoP mandatory.
        (HANDLE, json!({"scope": "transition:generic"})),
        (HANDLE, json!({"scope": null})),
        (HANDLE, json!({"token_type": "Bearer"})),
        (PDS, json!({"sub": null})),
    ] {
        let w = world().await;
        w.net.net().token = token.clone();
        let flow = w.started(who).await;
        let r = w.finish(&flow).await;
        assert_eq!(r.status, StatusCode::BAD_GATEWAY, "{token}: {}", r.body);
        assert!(w.connections().await.is_empty(), "{token}");
    }
}

#[tokio::test]
async fn a_server_cannot_sign_in_an_account_of_another_server() {
    // The flow starts at a hostile server, which gives a token for a real
    // account.
    let w = world().await;
    let flow = w.started(EVIL).await;
    let r = w.back(&flow, &format!("code=c1&iss={EVIL}")).await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY, "{}", r.body);
    assert_eq!(w.net.sent(&format!("{EVIL}/oauth/token")).len(), 1);
    assert!(w.connections().await.is_empty());
}

// --------------------------------------------------------------------- proxy

#[tokio::test]
async fn a_new_nonce_makes_one_more_send() {
    let w = world().await;
    let key = w.connect().await;
    let url = format!("{PDS}/xrpc/com.atproto.repo.createRecord");
    let create = || {
        ProxyRequest::new("POST", "/xrpc/com.atproto.repo.createRecord")
            .header("dpop", "from-the-caller")
            .json(&json!({"repo": DID}))
    };
    // The server refused the first send before it did the call, so also a
    // POST goes again.
    assert_eq!(w.proxy(&key, create()).await.status, 200);
    let sent = w.net.sent(&url);
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].body, sent[1].body);
    assert_ne!(sent[0].header_value("dpop"), sent[1].header_value("dpop"));
    // The nonce stays for the next call.
    assert_eq!(w.proxy(&key, create()).await.status, 200);
    assert_eq!(w.net.sent(&url).len(), 3);
    // The server changes it.
    w.net.net().nonce = "n-2".to_owned();
    assert_eq!(w.proxy(&key, create()).await.status, 200);
    assert_eq!(w.net.sent(&url).len(), 5);
    // A server that refuses each nonce gets no loop and no refresh.
    w.net.net().never_happy = true;
    assert_eq!(w.proxy(&key, create()).await.status, 401);
    assert_eq!(w.net.sent(&url).len(), 7);
    assert_eq!(w.net.sent(&format!("{AS}/oauth/token")).len(), 1);
}

#[tokio::test]
async fn a_revoked_access_token_refreshes_one_time() {
    let w = world().await;
    let key = w.connect().await;
    w.net.net().access = "revoked".to_owned();
    // Two problems at the same time: an old nonce and an old token.
    let r = w.proxy(&key, ProxyRequest::get(RECORDS)).await;
    assert_eq!(r.status, 200);
    assert_eq!(w.net.sent(&format!("{PDS}{RECORDS}")).len(), 3);
}

#[tokio::test]
async fn an_explained_call_shows_the_server_and_no_secret() {
    let w = world().await;
    let key = w.connect().await;
    let e = w
        .san
        .explain_proxy("dev", &key, &ProxyRequest::get(RECORDS))
        .await
        .unwrap();
    assert!(e.allowed);
    assert_eq!(e.url, Some(format!("{PDS}{RECORDS}")));
    let shown: BTreeMap<_, _> = e
        .headers
        .iter()
        .map(|h| (h.name.as_str(), h.value.as_str()))
        .collect();
    assert_eq!(shown["authorization"], "DPoP REDACTED");
    assert_eq!(shown["dpop"], "REDACTED");
    assert!(e.refresh_on_401);
}

#[tokio::test]
async fn a_grant_pays_one_call_for_a_send_with_a_new_nonce() {
    let w = world().await;
    let input = ConnectSessionInput {
        end_user: Some(san_mateo::EndUser {
            id: "user-1".to_owned(),
            ..san_mateo::EndUser::default()
        }),
        ..ConnectSessionInput::default()
    };
    let flow = w.start_in(input, HANDLE).await;
    assert_eq!(w.finish(&flow).await.status, StatusCode::OK);
    let grant = w
        .san
        .create_grant(
            "dev",
            san_mateo::GrantSpec {
                display_name: "agent".to_owned(),
                end_user_id: "user-1".to_owned(),
                integrations: vec![san_mateo::store::GrantIntegration::new("bluesky", true)],
                expires_in_ms: 3_600_000,
                max_uses: Some(1),
                require_purpose: false,
                approval: san_mateo::store::ApprovalMode::None,
                require_dpop: false,
                dpop_jkt: None,
            },
        )
        .await
        .unwrap();
    let path = "/xrpc/com.atproto.repo.createRecord";
    let call = || {
        let request = ProxyRequest::new("POST", path);
        w.san.grant_proxy(grant.token.expose(), "bluesky", request)
    };
    assert_eq!(call().await.unwrap().status, 200);
    assert_eq!(w.net.sent(&format!("{PDS}{path}")).len(), 2);
    assert!(matches!(call().await, Err(Error::GrantRefused(_))));
}

// ------------------------------------------------------------------- refresh

#[tokio::test]
async fn a_refresh_keeps_the_key_and_follows_the_account() {
    let w = world().await;
    let key = w.connect().await;
    // The account moved to another PDS with the same sign-in server.
    w.net
        .net()
        .docs
        .insert(DID.to_owned(), document(DID, HANDLE, PDS_2));
    w.net.net().nonce = "n-2".to_owned();
    // The fake server refuses another key and an old refresh token.
    for n in 2..4 {
        let Credentials::AtprotoOAuth2(c) = w.refresh(&key).await.unwrap() else {
            panic!("wrong credentials");
        };
        assert_eq!(c.access_token.expose(), format!("at-{n}"));
        assert_eq!(c.pds_url, PDS_2);
        w.clock.advance(chrono::Duration::seconds(1));
    }
    assert_eq!(w.proxy(&key, ProxyRequest::get(RECORDS)).await.status, 200);
    assert!(w.net.sent(&format!("{PDS}{RECORDS}")).is_empty());
    assert!(!w.net.sent(&format!("{PDS_2}{RECORDS}")).is_empty());
}

#[tokio::test]
async fn a_refresh_stops_before_it_uses_the_token() {
    // The account is at another sign-in server now, or nobody can tell.
    let moved = document(DID, HANDLE, EVIL);
    for doc in [Some(moved), None] {
        let w = world().await;
        let key = w.connect().await;
        {
            let mut net = w.net.net();
            net.docs.remove(DID);
            if let Some(doc) = doc {
                net.docs.insert(DID.to_owned(), doc);
            }
        }
        let e = w.refresh(&key).await.unwrap_err();
        assert!(
            matches!(
                e,
                Error::Provider {
                    code: "refresh_failed",
                    ..
                }
            ),
            "{e}"
        );
        assert_eq!(w.net.sent(&format!("{AS}/oauth/token")).len(), 1);
        assert!(w.net.sent(&format!("{EVIL}/oauth/token")).is_empty());
        // The refresh token is still good when the account is back.
        w.net
            .net()
            .docs
            .insert(DID.to_owned(), document(DID, HANDLE, PDS));
        assert!(w.refresh(&key).await.is_ok());
    }
}

#[tokio::test]
async fn a_refresh_never_changes_the_account() {
    let w = world().await;
    let key = w.connect().await;
    w.net.net().token = json!({"sub": OTHER_DID});
    assert!(w.refresh(&key).await.is_err());
}

// ------------------------------------------------------- the client document

#[tokio::test]
async fn the_client_document_has_the_public_key() {
    let w = world_with(json!({"atproto_client_name": "Acme"})).await;
    let doc = w.net.net().client.clone();
    assert_eq!(doc["client_id"], CLIENT);
    assert_eq!(doc["client_name"], "Acme");
    assert_eq!(doc["client_uri"], SERVER);
    assert_eq!(doc["application_type"], "web");
    assert_eq!(doc["dpop_bound_access_tokens"], true);
    assert_eq!(doc["scope"], "atproto transition:generic");
    assert_eq!(doc["token_endpoint_auth_method"], "private_key_jwt");
    assert_eq!(doc["token_endpoint_auth_signing_alg"], "ES256");
    assert_eq!(
        doc["redirect_uris"],
        json!([format!("{SERVER}/oauth/callback")])
    );
    let keys = doc["jwks"]["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1);
    assert!(keys[0].get("d").is_none());
    assert_eq!(keys[0]["alg"], "ES256");
    // The key comes from the key ring, so it is the same after a restart.
    let again = world_with(json!({"atproto_client_name": "Acme"})).await;
    assert_eq!(again.net.net().client, doc);
    // Each integration has its own key.
    w.add("atproto", json!({})).await;
    let other = w.get("/oauth/client/dev/atproto", "").await.json();
    assert_ne!(other["jwks"], doc["jwks"]);
    assert_eq!(other["scope"], "atproto");

    w.add("mcp-generic", json!({})).await;
    for path in ["dev/mcp-generic", "dev/none", "none/bluesky"] {
        let r = w.get(&format!("/oauth/client/{path}"), "").await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}");
    }
}

#[tokio::test]
async fn a_session_scope_must_be_in_the_client_document() {
    let input = |scope: &str| {
        let mut defaults = IntegrationDefaults::default();
        defaults
            .authorization_params
            .insert("scope".to_owned(), scope.to_owned());
        ConnectSessionInput {
            integrations_config_defaults: [("bluesky".to_owned(), defaults)].into(),
            ..ConnectSessionInput::default()
        }
    };
    let w = world().await;
    let r = w.start_in(input("atproto"), HANDLE).await;
    assert_eq!(r.status, StatusCode::FOUND, "{}", r.body);
    assert_eq!(w.net.net().pushed["scope"], "atproto");
    let r = w.start_in(input("atproto repo:*"), HANDLE).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("repo:*"), "{}", r.body);
}

#[tokio::test]
async fn a_local_server_uses_the_development_client() {
    let w = world_at("http://127.0.0.1:3003");
    w.add("bluesky", json!({})).await;
    let flow = w.started(HANDLE).await;
    let q = query_of_url(&flow.location);
    let id = url::Url::parse(&q["client_id"]).unwrap();
    assert_eq!(id.origin().ascii_serialization(), "http://localhost");
    let q = query_of_url(id.as_str());
    assert_eq!(q["redirect_uri"], "http://127.0.0.1:3003/oauth/callback");
    assert_eq!(q["scope"], "atproto transition:generic");
    assert_eq!(w.finish(&flow).await.status, StatusCode::OK);
    let key = w.connections().await.remove(0);
    assert!(w.refresh(&key).await.is_ok());

    // An authorization server refuses these forms.
    for url in [
        "http://localhost:3003",
        "https://sm.example.com:8443",
        "https://203.0.113.7",
        "http://sm.example.com",
    ] {
        let w = world_at(url);
        w.add("bluesky", json!({})).await;
        w.refused(HANDLE, StatusCode::BAD_REQUEST, "server_url")
            .await;
    }
}

// ----------------------------------------------------------------- the edges

#[tokio::test]
async fn the_api_hides_the_key_with_the_refresh_token() {
    let w = world().await;
    let key = w.connect().await;
    let path = format!(
        "/connection/{}?provider_config_key=bluesky",
        key.connection_id
    );
    let hidden = w.api("GET", &path, &json!({})).await.json();
    assert_eq!(hidden["credentials"]["type"], "ATPROTO_OAUTH2");
    assert_eq!(hidden["credentials"]["did"], DID);
    assert!(hidden["credentials"].get("dpop_key").is_none());
    assert!(hidden["credentials"].get("refresh_token").is_none());
    let full = w
        .api("GET", &format!("{path}&refresh_token=true"), &json!({}))
        .await
        .json();
    assert!(full["credentials"]["dpop_key"].is_string());

    // The full form is what an import takes.
    let body = json!({
        "provider_config_key": "bluesky", "connection_id": "imported",
        "credentials": full["credentials"],
    });
    let r = w.api("POST", "/connections", &body).await;
    assert!(r.status.is_success(), "{}", r.body);
    // An import with an account id of another kind is refused.
    let mut wrong = body.clone();
    wrong["credentials"]["did"] = "did:key:z6Mk".into();
    let r = w.api("POST", "/connections", &wrong).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    let key = ConnectionKey::new("bluesky", "imported");
    assert_eq!(w.proxy(&key, ProxyRequest::get(RECORDS)).await.status, 200);
    assert!(w.refresh(&key).await.is_ok());
}

#[tokio::test]
async fn wrong_custom_values_are_refused() {
    let w = world().await;
    for (key, value) in [
        ("atproto_plc_url", "plc.example.com"),
        ("atproto_plc_url", "http://plc.example.com"),
        ("atproto_plc_url", "https://plc.example.com/#x"),
        ("atproto_dns_url", "ftp://dns.example.com"),
    ] {
        let r = w
            .api(
                "PATCH",
                "/integrations/bluesky",
                &json!({"custom": {key: value}}),
            )
            .await;
        assert_eq!(
            r.status,
            StatusCode::BAD_REQUEST,
            "{key}={value}: {}",
            r.body
        );
        assert!(r.body.contains(key), "{}", r.body);
    }
    // Another directory gets the request.
    let custom = json!({"custom": {"atproto_plc_url": "https://plc.example.com"}});
    let r = w.api("PATCH", "/integrations/bluesky", &custom).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    w.refused(DID, StatusCode::BAD_GATEWAY, "DID document")
        .await;
    assert_eq!(
        w.net.sent(&format!("https://plc.example.com/{DID}")).len(),
        1
    );
}

#[tokio::test]
async fn the_connect_page_asks_for_the_handle() {
    let w = world().await;
    let session = w
        .san
        .create_connect_session("dev", ConnectSessionInput::default())
        .await
        .unwrap();
    let page = w
        .get(
            &format!("/connect?session_token={}", session.token.expose()),
            "",
        )
        .await;
    assert!(page.body.contains("params[handle]"), "{}", page.body);
    assert!(!page.body.contains("params[did]"));
}

#[tokio::test]
async fn an_app_with_no_router_gets_the_binding() {
    let w = world().await;
    let session = w
        .san
        .create_connect_session("dev", ConnectSessionInput::default())
        .await
        .unwrap();
    let mut options = san_mateo::ConnectOptions::default();
    options
        .connection_config
        .insert("handle".to_owned(), json!(HANDLE));
    let started = w
        .san
        .oauth_start_flow(session.token.expose(), "bluesky", options)
        .await
        .unwrap();
    let state = w.net.net().pushed["state"].clone();
    let query = [("state".to_owned(), state)].into();
    assert!(started.browser_binding.is_some());
    assert_eq!(started.browser_binding, w.san.oauth_browser_binding(&query));
}
