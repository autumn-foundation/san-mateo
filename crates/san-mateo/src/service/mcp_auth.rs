//! MCP sign-in: San Mateo is the OAuth server of `/mcp` and `/grant/mcp`
//! (ADR 0018).
//!
//! An MCP client sends the browser to [`SanMateo::mcp_authorize`]. San Mateo
//! checks the client metadata document and stores the request. The app
//! signs in the person, reads the request and approves or denies it. The
//! client then changes the code for a token in [`SanMateo::mcp_token`].
//! A token for `/mcp` is an API key with an expiry. A token for
//! `/grant/mcp` is a grant token.
//!
//! The store keeps only the lookup hash of each code. A code works one time
//! and for [`MCP_CODE_TTL_MS`]. Each client is a public client, so each
//! request needs PKCE S256.

use std::collections::HashMap;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::grants::{check_integrations, check_ttl};
use super::{API_KEY_PREFIX, GrantSpec, Principal, SanMateo, invalid};
use crate::crypto::constant_time_eq;
use crate::error::{Error, Result};
use crate::scopes::ScopeSet;
use crate::store::{
    ApiKeyRow, ApprovalMode, GrantIntegration, McpAuthDecision, McpAuthRequestRow,
    McpRefreshFamilyRow, McpRefreshRotation,
};
use crate::transport::HttpRequest;

/// The prefix of an authorization code.
pub const MCP_CODE_PREFIX: &str = "smc_";
/// The prefix of a refresh token.
pub const MCP_REFRESH_PREFIX: &str = "smr_";
/// The time that the app has to decide a request: 10 minutes.
pub const MCP_REQUEST_TTL_MS: i64 = 10 * 60 * 1000;
/// The life of an authorization code: 60 seconds.
pub const MCP_CODE_TTL_MS: i64 = 60 * 1000;
/// The life of a cached client metadata document: 5 minutes.
pub const CLIENT_DOC_TTL_MS: i64 = 5 * 60 * 1000;
/// The largest client metadata document: 64 KiB.
pub const MAX_CLIENT_DOC_BYTES: usize = 64 * 1024;
/// The most cached client metadata documents. A full cache starts again.
const MAX_CACHED_CLIENTS: usize = 256;
/// The scope that a token for `/mcp` must have.
pub(super) const MCP_SCOPE: &str = "environment:mcp";

/// The cache of client metadata documents, by client id.
pub(crate) type ClientCache = std::sync::Mutex<HashMap<String, (DateTime<Utc>, ClientDoc)>>;

/// The fields of a client metadata document that San Mateo reads.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ClientDoc {
    client_id: String,
    pub(super) client_name: String,
    redirect_uris: Vec<String>,
    #[serde(default)]
    grant_types: Vec<String>,
    /// The public keys of a `private_key_jwt` client, inline (ADR 0021).
    #[serde(default)]
    pub(super) jwks: Option<serde_json::Value>,
    /// The URL of the public keys of a `private_key_jwt` client.
    #[serde(default)]
    pub(super) jwks_uri: Option<String>,
}

/// The MCP endpoint of a sign-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpEndpoint {
    /// `/mcp`: the token is an API key.
    Management,
    /// `/grant/mcp`: the token is a grant token.
    Grant,
}

impl McpEndpoint {
    /// The name in the API: `mcp` or `grant`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Management => "mcp",
            Self::Grant => "grant",
        }
    }

    /// The path of the endpoint.
    #[must_use]
    pub const fn path(self) -> &'static str {
        match self {
            Self::Management => "/mcp",
            Self::Grant => "/grant/mcp",
        }
    }
}

/// The parameters of an authorization request, as the client sent them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct McpAuthorizeRequest {
    /// `response_type`. Only `code`.
    pub response_type: Option<String>,
    /// `client_id`: the URL of the client metadata document.
    pub client_id: Option<String>,
    /// `redirect_uri`.
    pub redirect_uri: Option<String>,
    /// `code_challenge`.
    pub code_challenge: Option<String>,
    /// `code_challenge_method`. Only `S256`.
    pub code_challenge_method: Option<String>,
    /// `resource` (RFC 8707): the URL of one MCP endpoint.
    pub resource: Option<String>,
    /// `scope`.
    pub scope: Option<String>,
    /// `state`.
    pub state: Option<String>,
}

/// Where the browser goes after an authorization request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpAuthorizeOutcome {
    /// To the login page of the app, with `request_id`.
    Login(String),
    /// Back to the client, with an OAuth error.
    ClientError(String),
}

/// The state of a sign-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpSignInStatus {
    /// It waits for the app.
    Pending,
    /// The app approved it.
    Approved,
    /// The app denied it.
    Denied,
    /// The app did not decide in time.
    Expired,
}

impl McpSignInStatus {
    /// The name in the API.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Expired => "expired",
        }
    }
}

/// A sign-in, as the app reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpSignIn {
    /// The id.
    pub id: Uuid,
    /// The client id.
    pub client_id: String,
    /// The name of the client, from its metadata document.
    pub client_name: String,
    /// The redirect URI.
    pub redirect_uri: String,
    /// The host of the redirect URI. Show it to the person.
    pub redirect_host: String,
    /// The MCP endpoint URL.
    pub resource: String,
    /// The MCP endpoint.
    pub endpoint: McpEndpoint,
    /// The scope that the client asked for.
    pub scope: Option<String>,
    /// Creation time.
    pub created_at: DateTime<Utc>,
    /// The app must decide before this time.
    pub expires_at: DateTime<Utc>,
    /// The state.
    pub status: McpSignInStatus,
    /// `true` when the client can use a refresh token. The approval then
    /// can name `refresh_for_ms`.
    pub refresh: bool,
}

/// The approval of the app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum McpApproval {
    /// For `/mcp`: an API key with these scopes. They must include
    /// `environment:mcp`, and the approver must have each one.
    Mcp {
        /// The scopes of the key.
        scopes: Vec<String>,
        /// The life of the key, in milliseconds.
        expires_in_ms: u64,
        /// The life of the whole sign-in, in milliseconds. `None`: no
        /// refresh token.
        #[serde(default)]
        refresh_for_ms: Option<u64>,
    },
    /// For `/grant/mcp`: a root grant. The approver needs
    /// `environment:grants:create`.
    Grant {
        /// The end user whose connections the grant reaches.
        end_user_id: String,
        /// The integrations, each with its access class.
        integrations: Vec<GrantIntegration>,
        /// The life of the grant, in milliseconds.
        expires_in_ms: u64,
        /// The most calls of the whole sign-in. A refresh does not reset
        /// the count. `None`: no limit.
        max_uses: Option<u64>,
        /// The life of the whole sign-in, in milliseconds. `None`: no
        /// refresh token.
        #[serde(default)]
        refresh_for_ms: Option<u64>,
        /// The grant refuses a call with no goal or no intent (ADR 0023).
        /// A refresh keeps it, because each new grant comes from this
        /// approval.
        #[serde(default)]
        require_purpose: bool,
        /// The calls that wait until a person approves them (ADR 0050). A
        /// refresh keeps the mode.
        #[serde(default)]
        approval: ApprovalMode,
    },
}

impl McpApproval {
    const fn expires_in_ms(&self) -> u64 {
        match self {
            Self::Mcp { expires_in_ms, .. } | Self::Grant { expires_in_ms, .. } => *expires_in_ms,
        }
    }

    const fn refresh_for_ms(&self) -> Option<u64> {
        match self {
            Self::Mcp { refresh_for_ms, .. } | Self::Grant { refresh_for_ms, .. } => {
                *refresh_for_ms
            }
        }
    }

    /// Cuts each life of the approval to the expiry of the approver key,
    /// so an approval cannot give access that lives longer than the
    /// approver.
    fn within(mut self, principal: &Principal, now: DateTime<Utc>) -> Self {
        match &mut self {
            Self::Mcp {
                expires_in_ms,
                refresh_for_ms,
                ..
            }
            | Self::Grant {
                expires_in_ms,
                refresh_for_ms,
                ..
            } => {
                *expires_in_ms = principal.life_within(now, *expires_in_ms);
                *refresh_for_ms = refresh_for_ms.map(|ms| principal.life_within(now, ms));
            }
        }
        self
    }

    const fn endpoint(&self) -> McpEndpoint {
        match self {
            Self::Mcp { .. } => McpEndpoint::Management,
            Self::Grant { .. } => McpEndpoint::Grant,
        }
    }
}

/// An OAuth error of the token endpoint (RFC 6749, section 5.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpTokenError {
    /// The `error` code.
    pub error: &'static str,
    /// The `error_description`.
    pub description: String,
}

pub(super) fn token_error(error: &'static str, description: impl Into<String>) -> McpTokenError {
    McpTokenError {
        error,
        description: description.into(),
    }
}

/// A token for an MCP endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpToken {
    /// The access token.
    pub access_token: crate::Secret,
    /// The life of the token, in seconds.
    pub expires_in: u64,
    /// The id of the access token: an API key id or a grant id.
    pub access_id: Uuid,
    /// The scopes of an API key, with spaces between them.
    pub scope: Option<String>,
    /// The refresh token, when the sign-in has one.
    pub refresh_token: Option<crate::Secret>,
    /// The integrations of a grant token as RFC 9396 authorization
    /// details (ADR 0047). `None` for an API key.
    pub authorization_details: Option<Vec<super::AuthorizationDetail>>,
    /// The DPoP key thumbprint that the access token is bound to (ADR
    /// 0046). The token type is then `DPoP`, else `Bearer`.
    pub dpop_jkt: Option<String>,
    /// The `issued_token_type` of a token exchange reply (RFC 8693).
    /// `None` for each other grant type.
    pub issued_token_type: Option<&'static str>,
}

/// The parameters of a token request, as the client sent them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct McpTokenRequest {
    /// `grant_type`: `authorization_code`, `refresh_token`, the JWT
    /// bearer grant with an ID-JAG or a workload assertion, or token
    /// exchange.
    pub grant_type: Option<String>,
    /// `code`.
    pub code: Option<String>,
    /// `code_verifier`.
    pub code_verifier: Option<String>,
    /// `client_id`.
    pub client_id: Option<String>,
    /// `redirect_uri`.
    pub redirect_uri: Option<String>,
    /// `resource`.
    pub resource: Option<String>,
    /// `refresh_token`, for `grant_type=refresh_token`.
    pub refresh_token: Option<String>,
    /// `assertion`: the ID-JAG, for the JWT bearer grant (ADR 0021).
    pub assertion: Option<String>,
    /// `client_assertion`: the `private_key_jwt` of the client.
    pub client_assertion: Option<String>,
    /// `client_assertion_type`.
    pub client_assertion_type: Option<String>,
    /// The `DPoP` header: a proof of the client key (RFC 9449, ADR 0046).
    /// A good proof binds the new tokens to the key.
    pub dpop_proof: Option<String>,
    /// The URLs of the token endpoint that a proof can name, each
    /// normalized with [`crate::dpop::normalize_htu`]. Read only with a
    /// `dpop_proof`.
    pub dpop_urls: Vec<String>,
    /// `scope`: for token exchange and the workload JWT bearer grant, the
    /// integrations or scopes to keep (ADR 0048).
    pub scope: Option<String>,
    /// `subject_token`, for token exchange (RFC 8693).
    pub subject_token: Option<String>,
    /// `subject_token_type`.
    pub subject_token_type: Option<String>,
    /// `actor_token`: a workload assertion.
    pub actor_token: Option<String>,
    /// `actor_token_type`.
    pub actor_token_type: Option<String>,
    /// `requested_token_type`.
    pub requested_token_type: Option<String>,
    /// `audience`: as `resource`.
    pub audience: Option<String>,
}

/// Returns `true` for a PKCE value: 43 to 128 characters of
/// `[A-Za-z0-9-._~]` (RFC 7636, section 4.1).
fn pkce_text_ok(v: &str) -> bool {
    (43..=128).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// Returns `true` for a redirect URI that a client can use: `https`, or
/// `http` to this computer (MCP 2026-07-28, "Communication Security").
///
/// Any person can be a client, and the app sends the browser to this URI
/// after its decision. So the list has the permitted schemes only. With a
/// `javascript:` URI, the client runs a script in the page of the app.
fn redirect_uri_ok(uri: &str) -> bool {
    let Ok(url) = url::Url::parse(uri) else {
        return false;
    };
    match url.scheme() {
        "https" => true,
        "http" => match url.host() {
            Some(url::Host::Domain(d)) => d == "localhost",
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        },
        _ => false,
    }
}

/// Adds query pairs to a URL.
fn with_query(base: &str, pairs: &[(&str, &str)]) -> Result<String> {
    let mut url = url::Url::parse(base).map_err(|_| invalid("the URL is not valid"))?;
    url.query_pairs_mut().extend_pairs(pairs);
    Ok(url.into())
}

/// Cuts a text to `max` characters.
fn cut(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

impl SanMateo {
    /// The issuer of the MCP sign-in of an environment.
    #[must_use]
    pub fn mcp_issuer(&self, env: &str) -> String {
        format!(
            "{}/oauth2/{env}",
            self.inner.config.server_url.trim_end_matches('/')
        )
    }

    /// The URL of an MCP endpoint of this server.
    #[must_use]
    pub fn mcp_resource(&self, endpoint: McpEndpoint) -> String {
        format!(
            "{}{}",
            self.inner.config.server_url.trim_end_matches('/'),
            endpoint.path()
        )
    }

    /// The environments with MCP sign-in, in the order of the
    /// configuration.
    #[must_use]
    pub fn mcp_sign_in_environments(&self) -> Vec<String> {
        self.inner
            .config
            .environments
            .iter()
            .filter(|e| e.has_token_endpoint())
            .map(|e| e.id.clone())
            .collect()
    }

    /// Returns the login page of an environment with MCP sign-in.
    fn login_page(&self, env: &str) -> Result<String> {
        self.environment(env)
            .ok()
            .and_then(|e| e.oauth_login_url.clone())
            .ok_or_else(|| Error::UnknownSignIn(env.to_owned()))
    }

    /// Returns `Ok` when the environment has MCP sign-in: a login page, a
    /// trusted ID-JAG issuer (ADR 0021) or a trusted workload issuer (ADR
    /// 0048).
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSignIn`] otherwise.
    pub fn require_mcp_sign_in(&self, env: &str) -> Result<()> {
        if self.accepts_id_jag(env) || self.accepts_workloads(env) {
            return Ok(());
        }
        self.login_page(env).map(|_| ())
    }

    /// `true` when the environment has a login page for MCP sign-in.
    #[must_use]
    pub fn has_mcp_login(&self, env: &str) -> bool {
        self.login_page(env).is_ok()
    }

    pub(super) fn endpoint_of(&self, resource: &str) -> Option<McpEndpoint> {
        [McpEndpoint::Management, McpEndpoint::Grant]
            .into_iter()
            .find(|e| self.mcp_resource(*e) == resource)
    }

    /// Checks a client id: an `https` URL in normal form, with a path, no
    /// user info, no fragment, and a public host.
    fn check_client_id(&self, client_id: &str) -> Result<()> {
        let bad = || invalid("client_id must be the https URL of a client metadata document");
        let url = url::Url::parse(client_id).map_err(|_| bad())?;
        if url.scheme() != "https"
            || url.as_str() != client_id
            || url.path() == "/"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            return Err(bad());
        }
        crate::proxy::check_upstream(client_id, None, false, &self.inner.config.proxy)
            .map_err(|_| bad())
    }

    /// Returns the metadata document of a client, from the cache or the
    /// network. The fetch follows no redirect.
    pub(super) async fn client_doc(&self, client_id: &str) -> Result<ClientDoc> {
        self.check_client_id(client_id)?;
        let now = self.now();
        {
            let cache = self
                .inner
                .client_docs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((until, doc)) = cache.get(client_id)
                && *until > now
            {
                return Ok(doc.clone());
            }
        }
        let bad = |why: &str| invalid(format!("the client metadata document {why}"));
        let reply = self
            .inner
            .transport
            .send(HttpRequest {
                method: "GET".to_owned(),
                url: client_id.to_owned(),
                headers: vec![("accept".to_owned(), "application/json".to_owned())],
                body: Vec::new(),
            })
            .await
            .map_err(|_| bad("could not be fetched"))?;
        if reply.status != 200 {
            return Err(bad("could not be fetched"));
        }
        if reply.body.len() > MAX_CLIENT_DOC_BYTES {
            return Err(bad("is too large"));
        }
        let doc: ClientDoc =
            serde_json::from_slice(&reply.body).map_err(|_| bad("is not valid"))?;
        if doc.client_id != client_id {
            return Err(bad("names another client_id"));
        }
        if doc.client_name.trim().is_empty() {
            return Err(bad("has no client_name"));
        }
        self.cache_client_doc(client_id, now, &doc);
        Ok(doc)
    }

    fn cache_client_doc(&self, client_id: &str, now: DateTime<Utc>, doc: &ClientDoc) {
        let mut cache = self
            .inner
            .client_docs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if cache.len() >= MAX_CACHED_CLIENTS {
            cache.clear();
        }
        cache.insert(
            client_id.to_owned(),
            (now + Duration::milliseconds(CLIENT_DOC_TTL_MS), doc.clone()),
        );
    }

    /// Starts an MCP sign-in (`GET /oauth2/{env}/authorize`).
    ///
    /// A bad client or redirect URI is an error: the browser must not go
    /// to that URI. Other bad parameters send the browser back to the
    /// client with an OAuth error, `state` and `iss`.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSignIn`] when the environment has no MCP sign-in,
    /// [`Error::Invalid`] for a bad client or redirect URI.
    pub async fn mcp_authorize(
        &self,
        env: &str,
        request: McpAuthorizeRequest,
    ) -> Result<McpAuthorizeOutcome> {
        let login = self.login_page(env)?;
        let client_id = request
            .client_id
            .ok_or_else(|| invalid("client_id is required"))?;
        let redirect_uri = request
            .redirect_uri
            .ok_or_else(|| invalid("redirect_uri is required"))?;
        let doc = self.client_doc(&client_id).await?;
        if !doc.redirect_uris.contains(&redirect_uri) {
            return Err(invalid(
                "redirect_uri is not in the client metadata document",
            ));
        }
        if !redirect_uri_ok(&redirect_uri) {
            return Err(invalid(
                "redirect_uri must be an https URL, or an http URL of localhost or a loopback address",
            ));
        }
        let iss = self.mcp_issuer(env);
        let back = |error: &str| {
            let mut pairs = vec![("error", error)];
            if let Some(s) = &request.state {
                pairs.push(("state", s));
            }
            pairs.push(("iss", &iss));
            with_query(&redirect_uri, &pairs).map(McpAuthorizeOutcome::ClientError)
        };
        if request.response_type.as_deref() != Some("code") {
            return back("unsupported_response_type");
        }
        let challenge = match (request.code_challenge, request.code_challenge_method) {
            (Some(c), Some(m)) if m == "S256" && c.len() == 43 && pkce_text_ok(&c) => c,
            _ => return back("invalid_request"),
        };
        let Some(resource) = request.resource.filter(|r| self.endpoint_of(r).is_some()) else {
            return back("invalid_target");
        };
        let client_refresh = doc.grant_types.iter().any(|g| g == "refresh_token")
            || request
                .scope
                .as_deref()
                .is_some_and(|s| s.split(' ').any(|x| x == "offline_access"));
        let now = self.now();
        let row = McpAuthRequestRow {
            id: self.inner.entropy.uuid(),
            environment: env.to_owned(),
            client_id,
            client_name: cut(doc.client_name.trim(), 255),
            redirect_uri,
            code_challenge: challenge,
            resource,
            scope: request.scope.map(|s| cut(&s, 1024)),
            state: request.state.map(|s| cut(&s, 1024)),
            created_at: now,
            expires_at: now + Duration::milliseconds(MCP_REQUEST_TTL_MS),
            decided_at: None,
            approval: None,
            code_hash: None,
            code_expires_at: None,
            code_used_at: None,
            client_refresh,
        };
        let id = row.id.to_string();
        self.inner.store.insert_mcp_auth_request(row).await?;
        with_query(&login, &[("request_id", &id)]).map(McpAuthorizeOutcome::Login)
    }

    async fn sign_in_row(&self, env: &str, id: Uuid) -> Result<McpAuthRequestRow> {
        self.require_mcp_sign_in(env)?;
        self.inner
            .store
            .get_mcp_auth_request(env, id)
            .await?
            .ok_or_else(|| Error::UnknownSignIn(id.to_string()))
    }

    /// Reads an MCP sign-in, for the consent page of the app.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSignIn`] when it does not exist.
    pub async fn get_mcp_sign_in(&self, env: &str, id: Uuid) -> Result<McpSignIn> {
        let row = self.sign_in_row(env, id).await?;
        let now = self.now();
        let status = match (&row.decided_at, &row.approval) {
            (Some(_), Some(_)) => McpSignInStatus::Approved,
            (Some(_), None) => McpSignInStatus::Denied,
            (None, _) if row.expires_at <= now => McpSignInStatus::Expired,
            (None, _) => McpSignInStatus::Pending,
        };
        let endpoint = self
            .endpoint_of(&row.resource)
            .ok_or_else(|| Error::UnknownSignIn(id.to_string()))?;
        Ok(McpSignIn {
            id: row.id,
            redirect_host: crate::proxy::host_of(&row.redirect_uri).unwrap_or_default(),
            client_id: row.client_id,
            client_name: row.client_name,
            redirect_uri: row.redirect_uri,
            resource: row.resource,
            endpoint,
            scope: row.scope,
            created_at: row.created_at,
            expires_at: row.expires_at,
            status,
            refresh: row.client_refresh,
        })
    }

    /// Checks an approval against the request and the approver.
    async fn check_approval(
        &self,
        principal: &Principal,
        row: &McpAuthRequestRow,
        approval: &McpApproval,
    ) -> Result<()> {
        if self.endpoint_of(&row.resource) != Some(approval.endpoint()) {
            return Err(invalid(format!(
                "the request is for {}: send the approval for that endpoint",
                row.resource
            )));
        }
        if let Some(ms) = approval.refresh_for_ms()
            && (ms == 0 || ms > super::MAX_GRANT_TTL_MS)
        {
            return Err(invalid("refresh_for_ms must be 1 to 31622400000"));
        }
        match approval {
            McpApproval::Mcp {
                scopes,
                expires_in_ms,
                ..
            } => {
                check_ttl(*expires_in_ms)?;
                if scopes.is_empty() {
                    return Err(invalid("scopes must not be empty"));
                }
                let set = ScopeSet::parse(scopes)?;
                if set.require(MCP_SCOPE).is_err() {
                    return Err(invalid(format!("scopes must include {MCP_SCOPE}")));
                }
                // An approver cannot give more than it has.
                for s in scopes {
                    principal.scopes.require(s)?;
                }
            }
            McpApproval::Grant {
                end_user_id,
                integrations,
                expires_in_ms,
                ..
            } => {
                principal.scopes.require("environment:grants:create")?;
                if end_user_id.is_empty() {
                    return Err(invalid("end_user_id must not be empty"));
                }
                check_ttl(*expires_in_ms)?;
                check_integrations(integrations.clone())?;
                for i in integrations {
                    self.inner
                        .store
                        .get_integration(&row.environment, &i.key)
                        .await?
                        .ok_or_else(|| Error::UnknownIntegration(i.key.clone()))?;
                }
            }
        }
        Ok(())
    }

    /// Records one decision, in time. Returns `Conflict` otherwise.
    async fn decide(
        &self,
        row: &McpAuthRequestRow,
        decision: McpAuthDecision,
        now: DateTime<Utc>,
    ) -> Result<()> {
        let done = self
            .inner
            .store
            .decide_mcp_auth_request(&row.environment, row.id, decision, now)
            .await?;
        if done {
            Ok(())
        } else {
            Err(Error::Conflict(
                "the sign-in has a decision or is expired".to_owned(),
            ))
        }
    }

    fn redirect_back(&self, row: &McpAuthRequestRow, first: (&str, &str)) -> Result<String> {
        let iss = self.mcp_issuer(&row.environment);
        let mut pairs = vec![first];
        if let Some(s) = &row.state {
            pairs.push(("state", s));
        }
        pairs.push(("iss", &iss));
        with_query(&row.redirect_uri, &pairs)
    }

    /// Approves an MCP sign-in. Returns the URL for the browser: the
    /// redirect URI with `code`, `state` and `iss`.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSignIn`], [`Error::Invalid`] for an approval that
    /// does not fit the request, [`Error::Forbidden`] when the approver
    /// lacks a scope, [`Error::UnknownIntegration`], and
    /// [`Error::Conflict`] when the request has a decision or is expired.
    pub async fn approve_mcp_sign_in(
        &self,
        principal: &Principal,
        id: Uuid,
        approval: McpApproval,
    ) -> Result<String> {
        let row = self.sign_in_row(&principal.environment, id).await?;
        self.check_approval(principal, &row, &approval).await?;
        let code = format!("{MCP_CODE_PREFIX}{}", self.random_token(32));
        let now = self.now();
        // The exchange can come up to the code life later, and each life
        // starts at the exchange. So the lives end at the approver expiry
        // also for the last exchange.
        let approval = approval.within(principal, now + Duration::milliseconds(MCP_CODE_TTL_MS));
        let approval =
            serde_json::to_value(&approval).map_err(|e| Error::Internal(e.to_string()))?;
        self.decide(
            &row,
            McpAuthDecision {
                approval: Some(approval),
                code_hash: Some(self.inner.keys.lookup_hash(&code)),
                code_expires_at: Some(now + Duration::milliseconds(MCP_CODE_TTL_MS)),
            },
            now,
        )
        .await?;
        self.redirect_back(&row, ("code", &code))
    }

    /// Denies an MCP sign-in. Returns the URL for the browser: the
    /// redirect URI with `error=access_denied`, `state` and `iss`.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSignIn`], and [`Error::Conflict`] when the request
    /// has a decision or is expired.
    pub async fn deny_mcp_sign_in(&self, env: &str, id: Uuid) -> Result<String> {
        let row = self.sign_in_row(env, id).await?;
        let now = self.now();
        self.decide(
            &row,
            McpAuthDecision {
                approval: None,
                code_hash: None,
                code_expires_at: None,
            },
            now,
        )
        .await?;
        self.redirect_back(&row, ("error", "access_denied"))
    }

    /// Changes an authorization code for a token
    /// (`POST /oauth2/{env}/token`).
    ///
    /// # Errors
    ///
    /// The outer error: [`Error::UnknownSignIn`] when the environment has
    /// no MCP sign-in, or a store error. The inner error: an OAuth error
    /// for the client.
    pub async fn mcp_token(
        &self,
        env: &str,
        request: McpTokenRequest,
    ) -> Result<std::result::Result<McpToken, McpTokenError>> {
        self.require_mcp_sign_in(env)?;
        let jkt = match self.token_endpoint_key(&request).await? {
            Ok(jkt) => jkt,
            Err(e) => return Ok(Err(e)),
        };
        match request.grant_type.as_deref() {
            Some("authorization_code") => {}
            Some("refresh_token") => return self.mcp_refresh(env, request, jkt).await,
            Some(super::id_jag::JWT_BEARER_GRANT) => {
                return self.jwt_bearer(env, request, jkt).await;
            }
            Some(super::workload::TOKEN_EXCHANGE_GRANT) => {
                return self.token_exchange(env, request, jkt).await;
            }
            _ => {
                return Ok(Err(token_error(
                    "unsupported_grant_type",
                    "only authorization_code, refresh_token, the JWT bearer grant and \
                     token exchange are supported",
                )));
            }
        }
        let (Some(code), Some(verifier), Some(client_id), Some(redirect_uri)) = (
            request.code,
            request.code_verifier,
            request.client_id,
            request.redirect_uri,
        ) else {
            return Ok(Err(token_error(
                "invalid_request",
                "code, code_verifier, client_id and redirect_uri are required",
            )));
        };
        if !pkce_text_ok(&verifier) {
            return Ok(Err(token_error(
                "invalid_request",
                "code_verifier is not valid",
            )));
        }
        let now = self.now();
        let hash = self.inner.keys.lookup_hash(&code);
        let Some(row) = self.inner.store.take_mcp_auth_code(&hash, now).await? else {
            return Ok(Err(token_error("invalid_grant", "the code is not valid")));
        };
        let grant_error = || Ok(Err(token_error("invalid_grant", "the code is not valid")));
        if row.environment != env || row.client_id != client_id || row.redirect_uri != redirect_uri
        {
            return grant_error();
        }
        if request
            .resource
            .as_ref()
            .is_some_and(|r| *r != row.resource)
        {
            return Ok(Err(token_error(
                "invalid_target",
                "resource is not the resource of the code",
            )));
        }
        let challenge = crate::oauth2::pkce_challenge(&verifier);
        if !constant_time_eq(challenge.as_bytes(), row.code_challenge.as_bytes()) {
            return grant_error();
        }
        let Some(approval) = row
            .approval
            .clone()
            .and_then(|a| serde_json::from_value::<McpApproval>(a).ok())
        else {
            return grant_error();
        };
        let refresh_for = approval.refresh_for_ms().filter(|_| row.client_refresh);
        // An access token never outlives the sign-in.
        let full = approval.expires_in_ms();
        let access_life = refresh_for.map_or(full, |r| full.min(r));
        let mut token = self
            .mint(
                &row.environment,
                &row.client_name,
                &approval,
                access_life,
                now,
                jkt.as_deref(),
            )
            .await?;
        if let Some(life) = refresh_for {
            let refresh = self
                .start_refresh_family(row, token.access_id, life, now, jkt)
                .await?;
            token.refresh_token = Some(refresh);
        }
        Ok(Ok(token))
    }

    /// Starts the refresh family of a sign-in from its code. The family
    /// lives `life_ms` and keeps the DPoP key `jkt` of the sign-in.
    /// Returns the first refresh token.
    ///
    /// # Errors
    ///
    /// Store errors.
    async fn start_refresh_family(
        &self,
        code: McpAuthRequestRow,
        access_id: Uuid,
        life_ms: u64,
        now: DateTime<Utc>,
        jkt: Option<String>,
    ) -> Result<crate::Secret> {
        let refresh = format!("{MCP_REFRESH_PREFIX}{}", self.random_token(32));
        let family = McpRefreshFamilyRow {
            id: self.inner.entropy.uuid(),
            environment: code.environment,
            client_id: code.client_id,
            client_name: code.client_name,
            resource: code.resource,
            approval: code.approval.unwrap_or_default(),
            access_id: Some(access_id),
            created_at: now,
            expires_at: now + Duration::milliseconds(i64::try_from(life_ms).unwrap_or(i64::MAX)),
            revoked_at: None,
            dpop_jkt: jkt,
        };
        self.inner
            .store
            .insert_mcp_refresh_family(family, &self.inner.keys.lookup_hash(&refresh))
            .await?;
        Ok(crate::Secret::new(refresh))
    }

    /// The key of the DPoP proof of a token request, or `None` with no
    /// proof. RFC 9449, section 5: a proof at the token endpoint names
    /// `POST` and the endpoint, and no access token. Its key binds the new
    /// tokens.
    ///
    /// # Errors
    ///
    /// Store errors. `invalid_dpop_proof` is the inner error.
    async fn token_endpoint_key(
        &self,
        request: &McpTokenRequest,
    ) -> Result<std::result::Result<Option<String>, McpTokenError>> {
        let Some(proof) = &request.dpop_proof else {
            return Ok(Ok(None));
        };
        Ok(self
            .fresh_proof(proof, "POST", &request.dpop_urls, None)
            .await?
            .map(|checked| Some(checked.jkt))
            .ok_or_else(|| token_error("invalid_dpop_proof", "the DPoP proof is not valid")))
    }

    /// Removes the current access token of a family: deletes the API key,
    /// or revokes the grant.
    async fn drop_access(&self, family: &McpRefreshFamilyRow, now: DateTime<Utc>) -> Result<()> {
        let Some(id) = family.access_id else {
            return Ok(());
        };
        match self.endpoint_of(&family.resource) {
            Some(McpEndpoint::Management) => {
                self.inner
                    .store
                    .delete_api_key(&family.environment, id)
                    .await?;
            }
            Some(McpEndpoint::Grant) => {
                self.inner
                    .store
                    .revoke_grant(&family.environment, id, now)
                    .await?;
            }
            None => {}
        }
        Ok(())
    }

    /// `true` when the current access token of a grant sign-in is a
    /// revoked grant. A refresh revokes the grant that it replaces only
    /// after this check, so a revoked current grant was revoked by someone
    /// else.
    async fn current_grant_revoked(&self, family: &McpRefreshFamilyRow) -> Result<bool> {
        let (Some(id), Some(McpEndpoint::Grant)) =
            (family.access_id, self.endpoint_of(&family.resource))
        else {
            return Ok(false);
        };
        Ok(self
            .inner
            .store
            .get_grant(&family.environment, id)
            .await?
            .is_some_and(|g| g.revoked_at.is_some()))
    }

    /// The approval for the next access token of `family`. A grant approval
    /// with `max_uses` keeps only the calls that the old grant has left, so
    /// a refresh gives no new calls. Call it after [`Self::drop_access`]:
    /// the store charges no call to a revoked grant, so the count is final.
    /// With no old grant, no call is left.
    ///
    /// # Errors
    ///
    /// Store errors.
    async fn calls_left(
        &self,
        family: &McpRefreshFamilyRow,
        mut approval: McpApproval,
    ) -> Result<McpApproval> {
        if let McpApproval::Grant {
            max_uses: Some(max),
            ..
        } = &mut approval
        {
            let old = match family.access_id {
                Some(id) => self.inner.store.get_grant(&family.environment, id).await?,
                None => None,
            };
            *max = old.map_or(0, |g| {
                g.max_uses
                    .map_or(*max, |m| m.min(*max).saturating_sub(g.uses))
            });
        }
        Ok(approval)
    }

    /// Changes a refresh token for new tokens (`grant_type=refresh_token`).
    /// The refresh token rotates. A used token, another client or another
    /// resource revokes the sign-in. A sign-in bound to a DPoP key needs a
    /// proof of that key (`jkt`), else the sign-in is revoked. A bearer
    /// sign-in with a proof gets a bound access token, and its refresh
    /// token stays a bearer token.
    ///
    /// # Errors
    ///
    /// Store errors. An OAuth error is the inner error.
    async fn mcp_refresh(
        &self,
        env: &str,
        request: McpTokenRequest,
        jkt: Option<String>,
    ) -> Result<std::result::Result<McpToken, McpTokenError>> {
        let (Some(old), Some(client_id)) = (request.refresh_token, request.client_id) else {
            return Ok(Err(token_error(
                "invalid_request",
                "refresh_token and client_id are required",
            )));
        };
        let bad = || {
            Ok(Err(token_error(
                "invalid_grant",
                "the refresh token is not valid",
            )))
        };
        let now = self.now();
        let new = format!("{MCP_REFRESH_PREFIX}{}", self.random_token(32));
        let new_hash = self.inner.keys.lookup_hash(&new);
        let rotation = self
            .inner
            .store
            .rotate_mcp_refresh_token(env, &self.inner.keys.lookup_hash(&old), &new_hash, now)
            .await?;
        let family = match rotation {
            McpRefreshRotation::Unknown => return bad(),
            McpRefreshRotation::Reused(f) => {
                tracing::warn!(family = %f.id, "a used MCP refresh token came back: the sign-in is revoked");
                self.drop_access(&f, now).await?;
                return bad();
            }
            McpRefreshRotation::Rotated(f) => f,
        };
        // A revoked current grant ends the sign-in: the owner, the holder
        // or a security event (ADR 0044) took it back, so a refresh must
        // not give a new one.
        if self.current_grant_revoked(&family).await? {
            tracing::info!(family = %family.id, "the grant of an MCP sign-in is revoked: the sign-in ends");
            self.inner
                .store
                .revoke_mcp_refresh_family(env, &new_hash, now)
                .await?;
            return Ok(Err(token_error(
                "invalid_grant",
                "the grant of the sign-in is revoked",
            )));
        }
        let wrong_client = family.client_id != client_id;
        let wrong_resource = request
            .resource
            .as_ref()
            .is_some_and(|r| *r != family.resource);
        let wrong_key = family
            .dpop_jkt
            .as_ref()
            .is_some_and(|bound| jkt.as_ref() != Some(bound));
        let approval = serde_json::from_value::<McpApproval>(family.approval.clone()).ok();
        let (false, false, false, Some(approval)) =
            (wrong_client, wrong_resource, wrong_key, approval)
        else {
            self.inner
                .store
                .revoke_mcp_refresh_family(env, &new_hash, now)
                .await?;
            self.drop_access(&family, now).await?;
            if wrong_client {
                return bad();
            }
            if wrong_key {
                tracing::warn!(family = %family.id, "a DPoP-bound MCP refresh token came without its key: the sign-in is revoked");
                return Ok(Err(token_error(
                    "invalid_dpop_proof",
                    "the refresh token needs a DPoP proof of its key",
                )));
            }
            if wrong_resource {
                return Ok(Err(token_error(
                    "invalid_target",
                    "resource is not the resource of the sign-in",
                )));
            }
            return bad();
        };
        let left = u64::try_from((family.expires_at - now).num_milliseconds()).unwrap_or(0);
        let life = approval.expires_in_ms().min(left).max(1);
        self.drop_access(&family, now).await?;
        let approval = self.calls_left(&family, approval).await?;
        let key = family.dpop_jkt.as_deref().or(jkt.as_deref());
        let mut token = self
            .mint(env, &family.client_name, &approval, life, now, key)
            .await?;
        self.inner
            .store
            .set_mcp_refresh_access(family.id, token.access_id)
            .await?;
        token.refresh_token = Some(crate::Secret::new(new));
        Ok(Ok(token))
    }

    /// Revokes a sign-in by one of its refresh tokens
    /// (`POST /oauth2/{env}/revoke`, RFC 7009). An unknown token is not an
    /// error.
    ///
    /// # Errors
    ///
    /// The outer error: [`Error::UnknownSignIn`] when the environment has
    /// no MCP sign-in, or a store error. The inner error: an OAuth error
    /// for the client.
    pub async fn mcp_revoke(
        &self,
        env: &str,
        token: Option<String>,
    ) -> Result<std::result::Result<(), McpTokenError>> {
        self.require_mcp_sign_in(env)?;
        let Some(token) = token.filter(|t| !t.is_empty()) else {
            return Ok(Err(token_error("invalid_request", "token is required")));
        };
        let now = self.now();
        if let Some(family) = self
            .inner
            .store
            .revoke_mcp_refresh_family(env, &self.inner.keys.lookup_hash(&token), now)
            .await?
        {
            self.drop_access(&family, now).await?;
        }
        Ok(Ok(()))
    }

    /// Makes an access token: an API key for `/mcp`, a root grant for
    /// `/grant/mcp`. It lives `life_ms`. With `jkt`, the token is bound to
    /// that DPoP key (ADR 0046).
    pub(super) async fn mint(
        &self,
        env: &str,
        client_name: &str,
        approval: &McpApproval,
        life_ms: u64,
        now: DateTime<Utc>,
        jkt: Option<&str>,
    ) -> Result<McpToken> {
        self.mint_as(env, client_name, approval, life_ms, now, None, jkt)
            .await
    }

    /// As [`Self::mint`]. A grant records `actor` as its holder.
    #[allow(
        clippy::too_many_arguments,
        reason = "one argument for each part of the token"
    )]
    pub(super) async fn mint_as(
        &self,
        env: &str,
        client_name: &str,
        approval: &McpApproval,
        life_ms: u64,
        now: DateTime<Utc>,
        actor: Option<crate::store::GrantActor>,
        jkt: Option<&str>,
    ) -> Result<McpToken> {
        match approval {
            McpApproval::Mcp { scopes, .. } => {
                let ttl = i64::try_from(life_ms).unwrap_or(i64::MAX);
                let secret = format!("{API_KEY_PREFIX}{}", self.inner.entropy.hex(32));
                let id = self.inner.entropy.uuid();
                let short = id.simple().to_string();
                let name = format!(
                    "MCP sign-in: {} ({})",
                    cut(client_name, 200),
                    short.get(..8).unwrap_or_default()
                );
                self.inner
                    .store
                    .insert_api_key(ApiKeyRow {
                        id,
                        environment: env.to_owned(),
                        display_name: name,
                        key_hash: self.inner.keys.lookup_hash(&secret),
                        scopes: scopes.clone(),
                        created_at: now,
                        last_used_at: None,
                        expires_at: Some(now + Duration::milliseconds(ttl)),
                        dpop_jkt: jkt.map(str::to_owned),
                    })
                    .await?;
                Ok(McpToken {
                    access_token: crate::Secret::new(secret),
                    access_id: id,
                    expires_in: life_ms / 1000,
                    scope: Some(scopes.join(" ")),
                    refresh_token: None,
                    authorization_details: None,
                    dpop_jkt: jkt.map(str::to_owned),
                    issued_token_type: None,
                })
            }
            McpApproval::Grant {
                end_user_id,
                integrations,
                max_uses,
                require_purpose,
                approval,
                ..
            } => {
                let created = self
                    .create_grant_with(
                        env,
                        GrantSpec {
                            display_name: cut(client_name, 255),
                            end_user_id: end_user_id.clone(),
                            integrations: integrations.clone(),
                            expires_in_ms: life_ms,
                            max_uses: *max_uses,
                            require_purpose: *require_purpose,
                            approval: *approval,
                            require_dpop: jkt.is_some(),
                            dpop_jkt: jkt.map(str::to_owned),
                        },
                        actor,
                    )
                    .await?;
                Ok(McpToken {
                    access_token: created.token,
                    access_id: created.grant.id,
                    expires_in: life_ms / 1000,
                    scope: None,
                    refresh_token: None,
                    authorization_details: Some(super::to_authorization_details(
                        &created.grant.integrations,
                    )),
                    dpop_jkt: jkt.map(str::to_owned),
                    issued_token_type: None,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_text_has_a_length_and_an_alphabet() {
        assert!(pkce_text_ok(&"a".repeat(43)));
        assert!(pkce_text_ok(&"a-._~".repeat(25)));
        assert!(!pkce_text_ok(&"a".repeat(42)));
        assert!(!pkce_text_ok(&"a".repeat(129)));
        assert!(!pkce_text_ok(&format!("{}+", "a".repeat(43))));
    }

    #[test]
    fn approvals_keep_their_kind() {
        let a = McpApproval::Mcp {
            scopes: vec!["environment:mcp".to_owned()],
            expires_in_ms: 5,
            refresh_for_ms: Some(10),
        };
        let v = serde_json::to_value(&a).unwrap_or_default();
        assert_eq!(v["kind"], "mcp");
        assert_eq!(serde_json::from_value::<McpApproval>(v).ok(), Some(a));
    }

    #[test]
    fn a_stored_grant_approval_with_no_purpose_rule_asks_for_none() {
        // A sign-in stored before ADR 0023 has no `require_purpose` key.
        let v = serde_json::json!({
            "kind": "grant",
            "end_user_id": "u1",
            "integrations": [],
            "expires_in_ms": 5,
            "max_uses": null,
        });
        let Ok(McpApproval::Grant {
            require_purpose, ..
        }) = serde_json::from_value::<McpApproval>(v)
        else {
            panic!("a grant approval");
        };
        assert!(!require_purpose);
    }
}
