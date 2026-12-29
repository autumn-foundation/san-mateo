//! `ATPROTO_OAUTH2`: signs an end user in with an AT Protocol account and
//! refreshes the token. See ADR 0066. The identity rules are in
//! [`crate::atproto`].

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use url::{Host, Url};

use super::connect::Target;
use super::discovery::{MAX_DOC_BYTES, cache_get, cache_put, discovery_error};
use super::{CLIENT_ASSERTION_TYPE, ConnectSession, Connection, OAuthStart, SanMateo, invalid};
use crate::atproto::{self, Did, DidDocument, Identifier, TxtDid};
use crate::credentials::{AtprotoCredentials, Credentials};
use crate::discovery::{ClientAuthMethod, ClientMetadata, same_issuer};
use crate::dpop::{DPOP_HEADER, DPOP_NONCE_HEADER, DpopKey, USE_DPOP_NONCE};
use crate::error::{Error, Result};
use crate::jwt::Es256Key;
use crate::model::ConnectionKey;
use crate::oauth2;
use crate::policy;
use crate::provider::{AuthMode, BodyFormat, Provider};
use crate::secret::Secret;
use crate::store::{ConnectionRow, IntegrationRow, OAuthSessionRow};
use crate::template::encode_component;
use crate::transport::{HttpRequest, HttpResponse};

/// The integration `custom` key with the client name that a sign-in server
/// shows to the end user. The default is `San Mateo`.
pub const ATPROTO_CLIENT_NAME: &str = "atproto_client_name";

/// The integration `custom` key with the directory of `did:plc` documents.
/// The default is [`atproto::PLC_DIRECTORY`].
pub const ATPROTO_PLC_URL: &str = "atproto_plc_url";

/// The integration `custom` key with the DNS-over-HTTPS resolver of the
/// handles. It must give JSON replies. The default is
/// [`atproto::DNS_RESOLVER`].
pub const ATPROTO_DNS_URL: &str = "atproto_dns_url";

/// The connection config key with the handle, the DID or the server that the
/// end user gives.
const HANDLE: &str = "handle";
/// The connection config key with the DID of the account.
const DID: &str = "did";
/// The start of the client id of a development client.
const LOOPBACK_CLIENT: &str = "http://localhost";
/// The life of a client assertion.
const ASSERTION_LIFE_S: i64 = 60;
/// How long a nonce of a server stays in memory. A server refuses an old
/// nonce and gives a new one, so the value is not critical.
const NONCE_TTL_MIN: i64 = 5;
/// The longest nonce that goes into a proof.
const MAX_NONCE_LEN: usize = 1024;

/// The secrets of a flow between the start and the callback.
#[derive(Serialize, Deserialize)]
struct AtprotoFlow {
    verifier: Secret,
    dpop_key: Secret,
    issuer: String,
    token_endpoint: String,
    client_id: String,
    /// The account of the flow. `None`: the end user gave a server.
    did: Option<Did>,
}

/// Where an account is now.
struct Account {
    /// The origin of its PDS.
    pds: String,
    /// The issuer of its sign-in server.
    issuer: String,
}

/// The endpoints of a sign-in server that passed the checks.
struct SignInServer {
    issuer: String,
    authorization_endpoint: String,
    par_endpoint: String,
    token_endpoint: String,
}

/// The client of a flow or of a connection.
struct Client {
    id: String,
    /// The key of the client assertions. `None` for a development client.
    key: Option<Es256Key>,
}

/// Refuses wrong values of [`ATPROTO_PLC_URL`] and [`ATPROTO_DNS_URL`].
pub(super) fn check_custom(custom: &BTreeMap<String, String>) -> Result<()> {
    for key in [ATPROTO_PLC_URL, ATPROTO_DNS_URL] {
        let Some(value) = custom.get(key) else {
            continue;
        };
        let ok = Url::parse(value).is_ok_and(|u| {
            // `http` is for a server on the computer of the developer. The
            // discovery refuses it unless the proxy settings permit it.
            let local = matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
            (u.scheme() == "https" || (u.scheme() == "http" && local))
                && u.fragment().is_none()
                && (key == ATPROTO_DNS_URL || u.query().is_none())
        });
        if !ok {
            return Err(invalid(format!("custom {key} must be an https URL")));
        }
    }
    Ok(())
}

/// Returns `custom[key]`, or `default` for a missing value.
fn custom<'a>(integration: &'a IntegrationRow, key: &str, default: &'a str) -> &'a str {
    integration.custom.get(key).map_or(default, String::as_str)
}

/// Gives a failure of the discovery the code of the call that needed it.
fn with_code(e: Error, code: &'static str) -> Error {
    match e {
        Error::Provider {
            status, message, ..
        } => Error::Provider {
            code,
            status,
            message,
        },
        other => other,
    }
}

/// Returns the error of an `ATPROTO_*` verdict that is not an accept.
fn session_error(verdict: u8, code: &'static str) -> Error {
    let message = match verdict {
        policy::ATPROTO_NOT_DPOP => "the token of the server is not a DPoP token",
        policy::ATPROTO_NO_SCOPE => "the token of the server has no atproto scope",
        policy::ATPROTO_WRONG_ACCOUNT => "the token of the server is for another account",
        _ => "the server that gave the token is not the sign-in server of the account",
    };
    Error::Provider {
        code,
        status: None,
        message: message.to_owned(),
    }
}

/// Returns `true` when an error reply of a token endpoint or a PAR endpoint
/// asks for a nonce.
fn form_wants_nonce(reply: &HttpResponse) -> bool {
    matches!(reply.status, 400 | 401)
        && oauth2::reply_error(&reply.body)
            .is_some_and(|e| e.split(':').next() == Some(USE_DPOP_NONCE))
}

impl SanMateo {
    /// The last nonce of the server of `url`.
    fn dpop_nonce(&self, url: &str) -> Option<String> {
        let origin = Url::parse(url).ok()?.origin().ascii_serialization();
        cache_get(&self.inner.dpop_nonces, &origin, self.now())
    }

    /// Keeps the nonce of a reply for the next proof. `true` when the reply
    /// has one.
    fn keep_dpop_nonce(&self, url: &str, reply: &HttpResponse) -> bool {
        let nonce = reply
            .header_value(DPOP_NONCE_HEADER)
            .filter(|n| (1..=MAX_NONCE_LEN).contains(&n.len()));
        let (Some(nonce), Ok(url)) = (nonce, Url::parse(url)) else {
            return false;
        };
        cache_put(
            &self.inner.dpop_nonces,
            url.origin().ascii_serialization(),
            self.now() + chrono::Duration::minutes(NONCE_TTL_MIN),
            nonce.to_owned(),
        );
        true
    }

    fn dpop_key(&self, secret: &Secret) -> Result<DpopKey> {
        DpopKey::from_p256(secret, self.inner.clock.clone(), self.inner.entropy.clone())
    }

    /// Adds the DPoP proof of an `ATPROTO_OAUTH2` connection to a proxy
    /// call. It replaces a `dpop` header of the caller. Other credentials
    /// change nothing.
    pub(super) fn dpop_sign(
        &self,
        credentials: &Credentials,
        mut request: HttpRequest,
    ) -> Result<HttpRequest> {
        let Credentials::AtprotoOAuth2(c) = credentials else {
            return Ok(request);
        };
        let proof = self.dpop_key(&c.dpop_key)?.proof_with(
            &request.method,
            &request.url,
            Some(c.access_token.expose()),
            self.dpop_nonce(&request.url).as_deref(),
        )?;
        request
            .headers
            .retain(|(name, _)| !name.eq_ignore_ascii_case(DPOP_HEADER));
        Ok(request.header("dpop", proof))
    }

    /// Reads the nonce of a proxy reply. `true` when the server refused the
    /// call because its proof has no good nonce, and gave a new one.
    pub(super) fn dpop_retry(
        &self,
        credentials: &Credentials,
        url: &str,
        reply: &HttpResponse,
    ) -> bool {
        matches!(credentials, Credentials::AtprotoOAuth2(_))
            && self.keep_dpop_nonce(url, reply)
            && reply.status == 401
            && crate::discovery::challenge_error(&reply.headers, "dpop").as_deref()
                == Some(USE_DPOP_NONCE)
    }

    /// Finds the DID of a handle: first DNS, then HTTPS. A handle with more
    /// than one DID in DNS has none.
    async fn resolve_handle(&self, integration: &IntegrationRow, handle: &str) -> Result<Did> {
        let resolver = custom(integration, ATPROTO_DNS_URL, atproto::DNS_RESOLVER);
        if let Some(url) = atproto::txt_url(resolver, handle) {
            let request = HttpRequest::new("GET", url).header("accept", "application/dns-json");
            // A failure of the resolver is not the end: the handle can use
            // HTTPS. The DID document must name the handle in each case.
            let found = self
                .send_discovery(request)
                .await?
                .ok()
                .filter(|r| r.status == 200 && r.body.len() <= MAX_DOC_BYTES)
                .and_then(|r| serde_json::from_slice(&r.body).ok())
                .map_or(TxtDid::Missing, |v| atproto::txt_did(&v));
            match found {
                TxtDid::Found(did) => return Ok(did),
                TxtDid::Conflict => {
                    return Err(discovery_error(format!(
                        "the DNS records of {handle} name more than one account"
                    )));
                }
                TxtDid::Missing => {}
            }
        }
        self.send_discovery(HttpRequest::new("GET", atproto::handle_url(handle)))
            .await?
            .ok()
            .filter(|r| r.status == 200)
            .and_then(|r| Did::parse(std::str::from_utf8(&r.body).ok()?.trim()))
            .ok_or_else(|| {
                discovery_error(format!("the handle {handle} has no AT Protocol account"))
            })
    }

    /// Reads the DID document of an account.
    async fn did_document(&self, integration: &IntegrationRow, did: &Did) -> Result<DidDocument> {
        let directory = custom(integration, ATPROTO_PLC_URL, atproto::PLC_DIRECTORY);
        self.first_document::<Value>(&[did.document_url(directory)])
            .await
            .and_then(|doc| DidDocument::read(&doc, did))
            .ok_or_else(|| discovery_error(format!("no valid DID document for {did}")))
    }

    /// Returns the issuer that the server `pds` names. `None` when the
    /// server has no resource metadata.
    async fn pds_issuer(&self, pds: &Url) -> Result<Option<String>> {
        let Some(meta) = self.resource_metadata(pds, None).await? else {
            return Ok(None);
        };
        match meta.authorization_servers.unwrap_or_default().as_slice() {
            [one] => Ok(Some(one.clone())),
            _ => Err(discovery_error(format!(
                "{pds} does not name exactly one authorization server"
            ))),
        }
    }

    /// Finds the server of an account and its sign-in server.
    async fn atproto_account(&self, did: &Did, doc: DidDocument) -> Result<Account> {
        let pds = doc
            .pds
            .ok_or_else(|| discovery_error(format!("the DID document of {did} has no server")))?;
        let url = Url::parse(&pds)
            .map_err(|_| discovery_error(format!("the server of {did} is not a URL")))?;
        let issuer = self.pds_issuer(&url).await?.ok_or_else(|| {
            discovery_error(format!("{pds} does not name its authorization server"))
        })?;
        Ok(Account { pds, issuer })
    }

    /// Reads and checks the metadata of a sign-in server.
    async fn atproto_server(&self, issuer: &str) -> Result<SignInServer> {
        let server = self.auth_server(issuer).await?;
        let meta = &server.meta;
        if let Some(problem) = atproto::server_problem(meta) {
            return Err(discovery_error(format!("{issuer} {problem}")));
        }
        let par_endpoint = meta
            .pushed_authorization_request_endpoint
            .clone()
            .filter(|u| self.check_discovered(u).is_ok())
            .ok_or_else(|| {
                discovery_error(format!(
                    "the pushed_authorization_request_endpoint of {issuer} is missing or is not a \
                     public https URL"
                ))
            })?;
        Ok(SignInServer {
            issuer: meta.issuer.clone(),
            authorization_endpoint: server.authorization_endpoint.clone(),
            par_endpoint,
            token_endpoint: server.token_endpoint.clone(),
        })
    }

    /// The key of the client assertions of an integration. It comes from the
    /// key ring, so each process has the same key and no row holds it.
    fn atproto_client_key(&self, integration: &IntegrationRow) -> Result<Es256Key> {
        let (env, key) = (&integration.environment, &integration.unique_key);
        Es256Key::first(|i| {
            let data = crate::crypto::aad(&[env, key, &i.to_string()]);
            let mut out = [0; 32];
            // The hash has 64 hex characters, so the decode does not fail.
            // All zeros is not a key, so a failure would give no key.
            let _ = hex::decode_to_slice(
                self.inner.keys.keyed_hash("atproto-client-key", &data),
                &mut out,
            );
            out
        })
    }

    /// The URL of the client document. It is the client id.
    fn atproto_document_url(&self, integration: &IntegrationRow) -> String {
        format!(
            "{}/oauth/client/{}/{}",
            self.inner.config.server_url.trim_end_matches('/'),
            encode_component(&integration.environment),
            encode_component(&integration.unique_key),
        )
    }

    /// Returns the client for a new sign-in.
    ///
    /// With a public `server_url`, it is the published document. On the
    /// computer of a developer, it is the client that each sign-in server
    /// knows with no document.
    fn atproto_client(
        &self,
        integration: &IntegrationRow,
        redirect_uri: &str,
        scopes: &[String],
    ) -> Result<Client> {
        let server = Url::parse(&self.inner.config.server_url).ok();
        let named = server
            .as_ref()
            .is_some_and(|u| u.port().is_none() && matches!(u.host(), Some(Host::Domain(_))));
        if named && self.has_public_url() {
            return Ok(Client {
                id: self.atproto_document_url(integration),
                key: Some(self.atproto_client_key(integration)?),
            });
        }
        let loopback = Url::parse(redirect_uri).is_ok_and(|u| {
            u.scheme() == "http"
                && match u.host() {
                    Some(Host::Ipv4(ip)) => ip.is_loopback(),
                    Some(Host::Ipv6(ip)) => ip.is_loopback(),
                    _ => false,
                }
        });
        if loopback {
            return Ok(Client {
                id: format!(
                    "{LOOPBACK_CLIENT}?redirect_uri={}&scope={}",
                    encode_component(redirect_uri),
                    encode_component(&scopes.join(" ")),
                ),
                key: None,
            });
        }
        Err(invalid(
            "an AT Protocol sign-in needs a public server_url: https, a host name and no port. \
             For development, use http://127.0.0.1 with a port (not localhost)",
        ))
    }

    /// Returns the client of a connection. An import can name any client,
    /// and the key of this integration is only for its own one.
    fn atproto_stored_client(&self, integration: &IntegrationRow, id: &str) -> Result<Client> {
        let key = if id.starts_with(LOOPBACK_CLIENT) {
            None
        } else if id == self.atproto_document_url(integration) {
            Some(self.atproto_client_key(integration)?)
        } else {
            return Err(invalid(format!(
                "the connection is from the OAuth client {id}, which is not the client of this \
                 integration: connect again"
            )));
        };
        Ok(Client {
            id: id.to_owned(),
            key,
        })
    }

    /// Returns the published client document of an `ATPROTO_OAUTH2`
    /// integration (`GET /oauth/client/{env}/{key}`).
    ///
    /// # Errors
    ///
    /// [`Error::UnknownIntegration`] also for an unknown environment and for
    /// an integration of another auth mode.
    pub async fn atproto_client_document(&self, env: &str, key: &str) -> Result<ClientMetadata> {
        let unknown = || Error::UnknownIntegration(key.to_owned());
        if self.environment(env).is_err() {
            return Err(unknown());
        }
        let integration = self.integration_row(env, key).await?;
        let provider = self.catalog().require(&integration.provider)?;
        if provider.auth_mode != AuthMode::AtprotoOAuth2 {
            return Err(unknown());
        }
        let name = Some(custom(&integration, ATPROTO_CLIENT_NAME, "").trim())
            .filter(|n| !n.is_empty())
            .unwrap_or("San Mateo");
        let mut doc = ClientMetadata::new(
            name,
            &self.inner.config.server_url,
            self.redirect_uri(&integration)?,
        );
        let client_key = self.atproto_client_key(&integration)?;
        let mut jwk = client_key.jwk().clone();
        jwk["kid"] = client_key.thumbprint().into();
        jwk["use"] = "sig".into();
        jwk["alg"] = "ES256".into();
        let scopes = atproto::with_atproto(Self::requested_scopes(&integration, &provider));
        doc.client_id = Some(self.atproto_document_url(&integration));
        doc.scope = Some(scopes.join(" "));
        doc.token_endpoint_auth_method = ClientAuthMethod::PrivateKeyJwt;
        doc.token_endpoint_auth_signing_alg = Some("ES256");
        doc.dpop_bound_access_tokens = Some(true);
        doc.jwks = Some(json!({ "keys": [jwk] }));
        Ok(doc)
    }

    /// Makes the assertion that proves the client to `issuer` (RFC 7523).
    fn client_assertion(&self, client_id: &str, key: &Es256Key, issuer: &str) -> Result<String> {
        let now = self.now().timestamp();
        key.sign(
            json!({"typ": "JWT", "kid": key.thumbprint()}),
            &json!({
                "iss": client_id,
                "sub": client_id,
                "aud": issuer,
                "jti": self.random_token(16),
                "iat": now,
                "exp": now + ASSERTION_LIFE_S,
            }),
        )
    }

    /// Sends a form with the client and a DPoP proof to a sign-in server.
    ///
    /// When the server asks for a nonce, the form goes one more time. The
    /// server refused the first one before it used the code or the refresh
    /// token, so this is safe.
    async fn atproto_form(
        &self,
        to: &str,
        issuer: &str,
        client: &Client,
        dpop_key: &Secret,
        params: &[(String, String)],
        code: &'static str,
    ) -> Result<HttpResponse> {
        let dpop_key = self.dpop_key(dpop_key)?;
        let mut again = true;
        loop {
            let mut form = params.to_vec();
            if let Some(key) = &client.key {
                form.push((
                    "client_assertion_type".to_owned(),
                    CLIENT_ASSERTION_TYPE.to_owned(),
                ));
                form.push((
                    "client_assertion".to_owned(),
                    self.client_assertion(&client.id, key, issuer)?,
                ));
            }
            let proof = dpop_key.proof_with("POST", to, None, self.dpop_nonce(to).as_deref())?;
            let request = oauth2::client_request(to, false, BodyFormat::Form, &client.id, "", form)
                .header("dpop", proof);
            let reply = self
                .inner
                .transport
                .send(request)
                .await
                .map_err(|e| Error::Provider {
                    code,
                    status: None,
                    message: e.to_string(),
                })?;
            if self.keep_dpop_nonce(to, &reply) && again && form_wants_nonce(&reply) {
                again = false;
                continue;
            }
            return Ok(reply);
        }
    }

    /// Finds the account and the sign-in server of the text of the end user.
    /// `None` for the account when the text is the URL of a server.
    async fn atproto_find(
        &self,
        integration: &IntegrationRow,
        who: &Identifier,
    ) -> Result<(Option<Did>, String)> {
        let did = match who {
            Identifier::Server(url) => {
                self.check_discovered(url.as_str())?;
                // The URL can be the sign-in server itself.
                let issuer = self
                    .pds_issuer(url)
                    .await?
                    .unwrap_or_else(|| url.origin().ascii_serialization());
                return Ok((None, issuer));
            }
            Identifier::Did(did) => did.clone(),
            Identifier::Handle(handle) => self.resolve_handle(integration, handle).await?,
        };
        let doc = self.did_document(integration, &did).await?;
        // A host can name any DID. Only the DID document makes it true.
        if let Identifier::Handle(handle) = who
            && doc.handle.as_ref() != Some(handle)
        {
            return Err(discovery_error(format!(
                "the account {did} does not claim the handle {handle}"
            )));
        }
        let issuer = self.atproto_account(&did, doc).await?.issuer;
        Ok((Some(did), issuer))
    }

    /// Returns the extra parameters and the scopes of a flow. The client
    /// document has the scopes of the integration, so a session can only ask
    /// for fewer.
    fn atproto_params(
        t: &Target,
        cfg: &Map<String, Value>,
        user_params: BTreeMap<String, String>,
    ) -> Result<(BTreeMap<String, String>, Vec<String>)> {
        let mut scopes = atproto::with_atproto(Self::requested_scopes(&t.integration, &t.provider));
        let mut params = t.provider.render_params(
            &t.provider.authorization_params,
            &json!({ "connectionConfig": cfg }),
        )?;
        params.extend(user_params);
        params.extend(t.defaults.authorization_params.clone());
        if let Some(asked) = params.get("scope") {
            let asked =
                atproto::with_atproto(asked.split_whitespace().map(str::to_owned).collect());
            if let Some(s) = asked.iter().find(|s| !scopes.contains(s)) {
                return Err(invalid(format!(
                    "the scope {s} is not in the scopes of the integration, and the client \
                     document has only these"
                )));
            }
            scopes = asked;
        }
        Ok((params, scopes))
    }

    /// Starts the flow of an `ATPROTO_OAUTH2` integration: a pushed
    /// authorization request (RFC 9126), then the URL for the browser.
    pub(super) async fn atproto_start(
        &self,
        t: &Target,
        cfg: Map<String, Value>,
        user_params: BTreeMap<String, String>,
    ) -> Result<OAuthStart> {
        const CODE: &str = "authorization_failed";
        let integration = &t.integration;
        let text = cfg.get(HANDLE).and_then(Value::as_str).unwrap_or_default();
        let who = Identifier::parse(text).ok_or_else(|| {
            invalid(
                "connection config handle must be a handle (alice.bsky.social), a DID or the URL \
                 of a server",
            )
        })?;
        let (mut params, scopes) = Self::atproto_params(t, &cfg, user_params)?;
        let redirect_uri = self.redirect_uri(integration)?;
        let client = self.atproto_client(integration, &redirect_uri, &scopes)?;
        let (did, issuer) = self.atproto_find(integration, &who).await?;
        let server = self.atproto_server(&issuer).await?;

        let state = self.random_token(32);
        let state_hash = self.inner.keys.lookup_hash(&state);
        let verifier = self.random_token(32);
        let key = Es256Key::first(|_| {
            let mut d = [0; 32];
            self.inner.entropy.fill(&mut d);
            d
        })?;
        // The values of San Mateo come last: no parameter replaces them.
        params.remove("client_id");
        for (name, value) in [
            ("response_type", "code"),
            ("redirect_uri", &redirect_uri),
            ("scope", &scopes.join(" ")),
            ("state", &state),
            ("code_challenge", &oauth2::pkce_challenge(&verifier)),
            ("code_challenge_method", "S256"),
        ] {
            params.insert(name.to_owned(), value.to_owned());
        }
        match &who {
            Identifier::Handle(h) => params.insert("login_hint".to_owned(), h.clone()),
            Identifier::Did(d) => params.insert("login_hint".to_owned(), d.to_string()),
            Identifier::Server(_) => None,
        };
        let params: Vec<(String, String)> = params.into_iter().collect();
        let reply = self
            .atproto_form(
                &server.par_endpoint,
                &server.issuer,
                &client,
                key.secret(),
                &params,
                CODE,
            )
            .await?;
        let request_uri = Some(&reply)
            .filter(|r| (200..300).contains(&r.status))
            .and_then(|r| serde_json::from_slice::<Value>(&r.body).ok())
            .and_then(|v| v.get("request_uri")?.as_str().map(str::to_owned))
            .ok_or_else(|| Error::Provider {
                code: CODE,
                status: Some(reply.status),
                message: oauth2::reply_error(&reply.body)
                    .unwrap_or_else(|| format!("HTTP {} with no request_uri", reply.status)),
            })?;
        let mut to = Url::parse(&server.authorization_endpoint)
            .map_err(|_| discovery_error("the authorization_endpoint is not a URL"))?;
        to.query_pairs_mut()
            .append_pair("client_id", &client.id)
            .append_pair("request_uri", &request_uri);
        let flow = AtprotoFlow {
            verifier: Secret::new(verifier),
            dpop_key: key.secret().clone(),
            issuer: server.issuer,
            token_endpoint: server.token_endpoint,
            client_id: client.id,
            did,
        };
        let sealed = self
            .inner
            .keys
            .seal_json(&flow, &Self::atproto_flow_aad(&state_hash))?;
        self.insert_flow(t, state_hash, Some(sealed), cfg, redirect_uri)
            .await?;
        Ok(OAuthStart {
            url: to.into(),
            browser_binding: self
                .oauth_browser_binding(&BTreeMap::from([("state".to_owned(), state)])),
        })
    }

    /// Not the AAD of an `OAUTH2` verifier: a catalog change during a flow
    /// must not send this value to a token endpoint as a verifier.
    fn atproto_flow_aad(state_hash: &str) -> Vec<u8> {
        crate::crypto::aad(&["atproto_oauth", state_hash])
    }

    /// Ends the flow of an `ATPROTO_OAUTH2` integration.
    pub(super) async fn atproto_callback(
        &self,
        row: &OAuthSessionRow,
        integration: &IntegrationRow,
        provider: &Provider,
        query: &BTreeMap<String, String>,
        session: Option<&ConnectSession>,
    ) -> Result<Connection> {
        const CODE: &str = "token_exchange_failed";
        let sealed = row.code_verifier.as_deref().ok_or(Error::Crypto)?;
        let flow: AtprotoFlow = self
            .inner
            .keys
            .open_json(sealed, &Self::atproto_flow_aad(&row.state_hash))?;
        // First of all: an error text of another server is not for the
        // person. Each AT Protocol server sends `iss`.
        let iss = query.get("iss");
        if !policy::iss_accepted(true, iss.is_some(), iss.is_some_and(|i| *i == flow.issuer)) {
            tracing::warn!(
                integration = %row.provider_config_key,
                "an OAuth callback has no iss, or the iss of another issuer"
            );
            return Err(Error::InvalidOAuthState);
        }
        if let Some(e) = super::modes::redirect_error(query) {
            return Err(e);
        }
        let code = query
            .get("code")
            .filter(|c| !c.is_empty())
            .ok_or_else(|| invalid("the callback has no authorization code"))?;
        let params = oauth2::code_exchange_params(
            code,
            &row.redirect_uri,
            Some(flow.verifier.expose()),
            &BTreeMap::new(),
        );
        let client = self.atproto_stored_client(integration, &flow.client_id)?;
        let reply = self
            .atproto_form(
                &flow.token_endpoint,
                &flow.issuer,
                &client,
                &flow.dpop_key,
                &params,
                CODE,
            )
            .await?;
        let reply = self.token_reply(&reply, provider, CODE)?;
        // The server says which account signed in. Only the identity of the
        // account says that the server can speak for it.
        let sub = reply_did(&reply.raw);
        let check = |own_server| {
            let expected = flow.did.is_some() || sub.is_none();
            let same = sub.is_some() && flow.did == sub;
            session_check(&reply.raw, expected, same, own_server)
        };
        let verdict = check(true);
        let Some(did) = sub.as_ref().filter(|_| verdict == policy::ATPROTO_ACCEPT) else {
            return Err(session_error(verdict, CODE));
        };
        let doc = self.did_document(integration, did).await?;
        let account = self.atproto_account(did, doc).await?;
        let verdict = check(same_issuer(&account.issuer, &flow.issuer));
        if verdict != policy::ATPROTO_ACCEPT {
            return Err(session_error(verdict, CODE));
        }
        let mut cfg = match &row.connection_config {
            Value::Object(m) => m.clone(),
            _ => Map::new(),
        };
        cfg.insert(DID.to_owned(), json!(did.as_str()));
        let creds = Credentials::AtprotoOAuth2(AtprotoCredentials {
            access_token: reply.access_token,
            refresh_token: reply.refresh_token,
            expires_at: reply.expires_at,
            raw: reply.raw.clone(),
            did: did.clone(),
            pds_url: account.pds,
            issuer: flow.issuer.clone(),
            client_id: client.id,
            dpop_key: flow.dpop_key.clone(),
        });
        let key = ConnectionKey::new(&row.provider_config_key, &row.connection_id);
        self.save_connection(&row.environment, &key, provider, creds, cfg, session, None)
            .await
    }

    /// Asks the sign-in server of a connection for a new token.
    ///
    /// The identity of the account comes first. When the account is at
    /// another sign-in server now, or when nobody can tell, the refresh
    /// token does not go out, so it stays good.
    pub(super) async fn atproto_refresh_credentials(
        &self,
        row: &ConnectionRow,
        provider: &Provider,
        old: &AtprotoCredentials,
    ) -> Result<Credentials> {
        const CODE: &str = "refresh_failed";
        let refresh_token = old
            .refresh_token
            .as_ref()
            .ok_or_else(|| invalid("the connection has no refresh token"))?;
        let did = &old.did;
        let integration = self
            .integration_row(&row.environment, &row.provider_config_key)
            .await?;
        let client = self.atproto_stored_client(&integration, &old.client_id)?;
        let found = async {
            let doc = self.did_document(&integration, did).await?;
            let account = self.atproto_account(did, doc).await?;
            let server = self.atproto_server(&account.issuer).await?;
            Ok((account, server))
        };
        let (account, server) = found.await.map_err(|e| with_code(e, CODE))?;
        if !same_issuer(&server.issuer, &old.issuer) {
            return Err(Error::Provider {
                code: CODE,
                status: None,
                message: format!(
                    "the account moved to the sign-in server {}: connect again",
                    server.issuer
                ),
            });
        }
        let params =
            oauth2::refresh_params(refresh_token.expose(), &BTreeMap::new(), &BTreeMap::new());
        let reply = self
            .atproto_form(
                &server.token_endpoint,
                &server.issuer,
                &client,
                &old.dpop_key,
                &params,
                CODE,
            )
            .await?;
        let reply = self.token_reply(&reply, provider, CODE)?;
        let same = reply_did(&reply.raw).is_some_and(|sub| sub == *did);
        let verdict = session_check(&reply.raw, true, same, true);
        if verdict != policy::ATPROTO_ACCEPT {
            return Err(session_error(verdict, CODE));
        }
        Ok(Credentials::AtprotoOAuth2(AtprotoCredentials {
            access_token: reply.access_token,
            // A server that does not rotate the refresh token gives none.
            refresh_token: reply.refresh_token.or_else(|| old.refresh_token.clone()),
            expires_at: reply.expires_at,
            raw: reply.raw,
            pds_url: account.pds,
            ..old.clone()
        }))
    }
}

/// The account of a token reply.
fn reply_did(raw: &Value) -> Option<Did> {
    raw.get("sub").and_then(Value::as_str).and_then(Did::parse)
}

/// Checks a token reply with [`policy::atproto_session_check`].
fn session_check(raw: &Value, expected: bool, same_account: bool, own_server: bool) -> u8 {
    let text = |name: &str| raw.get(name).and_then(Value::as_str);
    policy::atproto_session_check(
        text("token_type").is_some_and(|t| t.eq_ignore_ascii_case("dpop")),
        atproto::has_atproto(text("scope")),
        expected,
        same_account,
        own_server,
    )
}
