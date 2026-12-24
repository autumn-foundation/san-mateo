//! Enterprise sign-in with an ID-JAG (ADR 0021).
//!
//! An MCP client gets an Identity Assertion JWT Authorization Grant from the
//! identity provider of a company. It sends the ID-JAG to the token endpoint of an
//! environment with the JWT bearer grant (RFC 7523). The client
//! authenticates with `private_key_jwt`: the keys come from its client
//! metadata document (ADR 0018).
//!
//! The environment lists the issuers that it trusts, each with the most
//! access that it can give. The `scope` claim can narrow that access and
//! can never widen it. [`crate::policy::assertion_check`] decides the
//! checks of each assertion. The store keeps each used `jti` until the
//! assertion expires, so an assertion works one time.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::grant_rules::{AuthorizationDetail, from_authorization_details};
use super::grants::narrow_integrations;
use super::mcp_auth::{ClientDoc, MCP_SCOPE, token_error};
use super::{McpApproval, McpEndpoint, McpToken, McpTokenError, McpTokenRequest, SanMateo};
use crate::error::{Error, Result};
use crate::jwt::{Jwks, Jwt};
use crate::policy::{
    ASSERTION_ACCEPT, ASSERTION_EXPIRED, ASSERTION_NOT_YET_VALID, ASSERTION_TOO_LONG,
    ASSERTION_UNTRUSTED, ASSERTION_WRONG_AUDIENCE, ASSERTION_WRONG_CLIENT, assertion_check,
};
use crate::scopes::ScopeSet;
use crate::store::{ApprovalMode, GrantIntegration};
use crate::transport::HttpRequest;

/// The `grant_type` of the JWT bearer grant (RFC 7523).
pub const JWT_BEARER_GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
/// The `client_assertion_type` of `private_key_jwt` (RFC 7523).
pub const CLIENT_ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/// The `typ` header of an ID-JAG.
pub const ID_JAG_TYP: &str = "oauth-id-jag+jwt";
/// The grant profile in the server metadata.
pub const ID_JAG_PROFILE: &str = "urn:ietf:params:oauth:grant-profile:id-jag";
/// The longest life of an assertion (`exp - iat`): 10 minutes.
pub const MAX_ASSERTION_LIFE_MS: u64 = 10 * 60 * 1000;
/// The clock skew for `iat`: 60 seconds.
pub const ASSERTION_SKEW_MS: u64 = 60 * 1000;
/// The life of a fetched key set: 5 minutes.
pub const KEY_SET_TTL_MS: i64 = 5 * 60 * 1000;
/// An unknown `kid` fetches a key set again only after this time: 30
/// seconds. So a flood of bad tokens cannot flood the identity provider.
pub const KEY_SET_REFETCH_MS: i64 = 30 * 1000;
/// The default life of an access token from an ID-JAG: 1 hour.
pub const DEFAULT_ID_JAG_TOKEN_TTL_MS: u64 = 60 * 60 * 1000;
/// The most cached key sets. A full cache starts again.
const MAX_CACHED_KEY_SETS: usize = 256;

/// The cache of fetched key sets, by URL: (fetch time, key set).
pub(crate) type KeySetCache =
    std::sync::Mutex<std::collections::HashMap<String, (DateTime<Utc>, Jwks)>>;

/// The ID-JAG claim that names the end user of a grant.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum EndUserClaim {
    /// `sub`: the id of the person at the identity provider.
    #[default]
    Sub,
    /// `aud_sub`: the id of the person at this server, when the identity provider knows
    /// it.
    AudSub,
    /// `email`.
    Email,
}

impl EndUserClaim {
    const fn name(self) -> &'static str {
        match self {
            Self::Sub => "sub",
            Self::AudSub => "aud_sub",
            Self::Email => "email",
        }
    }
}

/// An identity provider that an environment trusts to issue ID-JAGs, with the most
/// access that its ID-JAGs can give.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedIssuer {
    /// The exact `iss` of its ID-JAGs.
    pub issuer: String,
    /// The `https` URL of its key set. San Mateo fetches it with the SSRF
    /// checks of the proxy.
    pub jwks_uri: Option<String>,
    /// Its key set, inline. Use this or `jwks_uri`.
    pub jwks: Option<Value>,
    /// The tenant. When set, each ID-JAG must have this `tenant` claim.
    pub tenant: Option<String>,
    /// The client ids that it can name. Empty: each client.
    pub clients: Vec<String>,
    /// The claim that names the end user of a grant.
    pub end_user: EndUserClaim,
    /// The text before the end user id, to keep the end users of two
    /// issuers apart. Default empty.
    pub end_user_prefix: String,
    /// The most scopes of a token for `/mcp`. Empty: no `/mcp` token. Each
    /// token needs `environment:mcp`.
    pub mcp_scopes: Vec<String>,
    /// The most integrations of a grant for `/grant/mcp`. Empty: no grant.
    pub integrations: Vec<GrantIntegration>,
    /// The life of each access token, in milliseconds.
    pub expires_in_ms: u64,
    /// The most calls of each grant. `None`: no limit.
    pub max_uses: Option<u64>,
    /// Each grant refuses a call with no goal or no intent (ADR 0023).
    /// Default `false`.
    pub require_purpose: bool,
    /// The calls of each grant that wait until a person approves them
    /// (ADR 0050). Default [`ApprovalMode::None`].
    pub approval: ApprovalMode,
}

impl TrustedIssuer {
    /// An issuer with an inline key set and no access. Add `mcp_scopes`
    /// or `integrations`.
    #[must_use]
    pub fn new(issuer: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into(),
            jwks_uri: None,
            jwks: None,
            tenant: None,
            clients: Vec::new(),
            end_user: EndUserClaim::Sub,
            end_user_prefix: String::new(),
            mcp_scopes: Vec::new(),
            integrations: Vec::new(),
            expires_in_ms: DEFAULT_ID_JAG_TOKEN_TTL_MS,
            max_uses: None,
            require_purpose: false,
            approval: ApprovalMode::None,
        }
    }

    /// Checks the settings.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a bad issuer, key source, scope, integration
    /// list or life.
    pub fn validate(&self) -> Result<()> {
        let bad = |why: &str| Error::Invalid(format!("trusted issuer {}: {why}", self.issuer));
        if self.issuer.trim().is_empty() {
            return Err(Error::Invalid(
                "a trusted issuer needs an issuer".to_owned(),
            ));
        }
        if let Some(why) = key_source_fault(self.jwks_uri.as_deref(), self.jwks.as_ref()) {
            return Err(bad(why));
        }
        if self.mcp_scopes.is_empty() && self.integrations.is_empty() {
            return Err(bad("give mcp_scopes or integrations"));
        }
        if !self.mcp_scopes.is_empty() {
            let set = ScopeSet::parse(&self.mcp_scopes)?;
            if set.require(MCP_SCOPE).is_err() {
                return Err(bad("mcp_scopes must include environment:mcp"));
            }
        }
        if !self.integrations.is_empty() {
            super::grants::check_integrations(self.integrations.clone())?;
        }
        super::grants::check_ttl(self.expires_in_ms)?;
        Ok(())
    }
}

/// Checks the key source of an issuer: exactly one of an `https`
/// `jwks_uri` and an inline `jwks` with an RS256 or ES256 signing key.
/// Returns the fault, or `None` for a good pair. Clone class "issuer key
/// source": see [`SanMateo::issuer_keys`].
pub(super) fn key_source_fault(
    jwks_uri: Option<&str>,
    jwks: Option<&Value>,
) -> Option<&'static str> {
    match (jwks_uri, jwks) {
        (Some(uri), None) => (!url::Url::parse(uri).is_ok_and(|u| u.scheme() == "https"))
            .then_some("jwks_uri must be an https URL"),
        (None, Some(set)) => (!Jwks::from_value(set).is_ok_and(|k| !k.is_empty()))
            .then_some("jwks has no RS256 or ES256 signing key"),
        _ => Some("set jwks_uri or jwks, not both"),
    }
}

/// The access of an accepted ID-JAG: [`id_jag_approval`] with its claims.
fn id_jag_access(
    issuer: &TrustedIssuer,
    endpoint: McpEndpoint,
    jwt: &Jwt,
) -> std::result::Result<McpApproval, McpTokenError> {
    let scopes = jwt.scopes();
    let details = id_jag_details(jwt)?;
    let end_user = jwt.claim_str(issuer.end_user.name());
    id_jag_approval(
        issuer,
        endpoint,
        scopes.as_deref(),
        details.as_deref(),
        end_user,
    )
    .ok_or_else(|| {
        token_error(
            "access_denied",
            "the ID-JAG gives no access to this resource",
        )
    })
}

/// The integrations that the RFC 9396 `authorization_details` claim of an
/// ID-JAG asks for, with their rules in stored form. `None` with no claim.
fn id_jag_details(jwt: &Jwt) -> std::result::Result<Option<Vec<GrantIntegration>>, McpTokenError> {
    let Some(value) = jwt.claim("authorization_details") else {
        return Ok(None);
    };
    let bad = |why: String| {
        token_error(
            "invalid_authorization_details",
            format!("ID-JAG: authorization_details: {why}"),
        )
    };
    let details: Vec<AuthorizationDetail> =
        serde_json::from_value(value.clone()).map_err(|e| bad(e.to_string()))?;
    let asked = from_authorization_details(&details).map_err(|e| bad(e.to_string()))?;
    super::grants::check_integrations(asked)
        .map(Some)
        .map_err(|e| bad(e.to_string()))
}

fn client_error(why: impl Into<String>) -> McpTokenError {
    token_error("invalid_client", why)
}

pub(super) fn grant_error(why: impl Into<String>) -> McpTokenError {
    token_error("invalid_grant", why)
}

/// The reason of a verdict, for `error_description`.
const fn verdict_text(verdict: u8) -> &'static str {
    match verdict {
        ASSERTION_UNTRUSTED => "the issuer, the type or the signature is not valid",
        ASSERTION_WRONG_AUDIENCE => "the audience is not this server",
        ASSERTION_WRONG_CLIENT => "the assertion is for another client",
        ASSERTION_NOT_YET_VALID => "the assertion is issued in the future",
        ASSERTION_EXPIRED => "the assertion is expired",
        ASSERTION_TOO_LONG => "the assertion lives too long",
        _ => "the assertion is not valid",
    }
}

/// The scope text of the integrations of a grant.
pub(super) fn integration_scopes(list: &[GrantIntegration]) -> String {
    list.iter()
        .map(|i| {
            format!(
                "integration:{}:{}",
                i.key,
                if i.write { "write" } else { "read" }
            )
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The integrations that the `scope` claim asks for:
/// `integration:<key>:read` and `integration:<key>:write`.
pub(super) fn asked_integrations(scopes: &[String]) -> Vec<GrantIntegration> {
    let mut out: Vec<GrantIntegration> = Vec::new();
    for s in scopes {
        let Some(rest) = s.strip_prefix("integration:") else {
            continue;
        };
        let (key, write) = if let Some(k) = rest.strip_suffix(":write") {
            (k, true)
        } else if let Some(k) = rest.strip_suffix(":read") {
            (k, false)
        } else {
            continue;
        };
        match out.iter_mut().find(|i| i.key == key) {
            Some(i) => i.write |= write,
            None => out.push(GrantIntegration::new(key, write)),
        }
    }
    out
}

/// The access of an ID-JAG: the trust of its issuer, narrowed by its
/// `scope` claim and then by its RFC 9396 `authorization_details` claim
/// (ADR 0047). `None` when the result gives no access.
fn id_jag_approval(
    issuer: &TrustedIssuer,
    endpoint: McpEndpoint,
    scopes: Option<&[String]>,
    details: Option<&[GrantIntegration]>,
    end_user: Option<&str>,
) -> Option<McpApproval> {
    match endpoint {
        McpEndpoint::Management => {
            if issuer.mcp_scopes.is_empty() {
                return None;
            }
            let trust = ScopeSet::parse(&issuer.mcp_scopes).ok()?;
            let mut granted: Vec<String> = scopes.map_or_else(
                || issuer.mcp_scopes.clone(),
                |asked| {
                    asked
                        .iter()
                        .filter(|s| trust.require(s).is_ok())
                        .cloned()
                        .collect()
                },
            );
            granted.dedup();
            let set = ScopeSet::parse(&granted).ok()?;
            set.require(MCP_SCOPE).ok()?;
            Some(McpApproval::Mcp {
                scopes: granted,
                expires_in_ms: issuer.expires_in_ms,
                refresh_for_ms: None,
            })
        }
        McpEndpoint::Grant => {
            let end_user = end_user.filter(|u| !u.is_empty())?;
            let integrations = scopes.map_or_else(
                || issuer.integrations.clone(),
                |asked| narrow_integrations(&issuer.integrations, &asked_integrations(asked)),
            );
            let integrations = match details {
                Some(asked) => narrow_integrations(&integrations, asked),
                None => integrations,
            };
            if integrations.is_empty() {
                return None;
            }
            Some(McpApproval::Grant {
                end_user_id: format!("{}{end_user}", issuer.end_user_prefix),
                integrations,
                expires_in_ms: issuer.expires_in_ms,
                max_uses: issuer.max_uses,
                refresh_for_ms: None,
                require_purpose: issuer.require_purpose,
                approval: issuer.approval,
            })
        }
    }
}

impl SanMateo {
    /// The trusted issuers of an environment.
    fn trusted_issuers(&self, env: &str) -> &[TrustedIssuer] {
        self.environment(env)
            .map(|e| e.trusted_issuers.as_slice())
            .unwrap_or_default()
    }

    /// `true` when the environment accepts ID-JAGs.
    #[must_use]
    pub fn accepts_id_jag(&self, env: &str) -> bool {
        !self.trusted_issuers(env).is_empty()
    }

    /// Returns the keys of an issuer from its key source: the inline
    /// `jwks` if set, else the key set at `jwks_uri` (see [`Self::key_set`]),
    /// else no key. Clone class "issuer key source": a trusted issuer
    /// (ADR 0021), a signal issuer (ADR 0044) and a trusted workload
    /// (ADR 0048) use this one rule. [`key_source_fault`] checks the pair.
    pub(super) async fn issuer_keys(
        &self,
        jwks: Option<&Value>,
        jwks_uri: Option<&str>,
        kid: Option<&str>,
    ) -> Result<Jwks> {
        match (jwks, jwks_uri) {
            (Some(set), _) => Jwks::from_value(set),
            (None, Some(uri)) => self.key_set(uri, kid).await,
            (None, None) => Ok(Jwks::default()),
        }
    }

    /// Returns a key set from the cache or the network. An unknown `kid`
    /// fetches the set again, at most one time each
    /// [`KEY_SET_REFETCH_MS`]. The fetch follows no redirect.
    pub(super) async fn key_set(&self, uri: &str, kid: Option<&str>) -> Result<Jwks> {
        let now = self.now();
        let cached = {
            let cache = self
                .inner
                .key_sets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cache.get(uri).cloned()
        };
        if let Some((at, set)) = &cached {
            let age = (now - *at).num_milliseconds();
            let knows = kid.is_none_or(|k| set.has_kid(k));
            if age < KEY_SET_TTL_MS && (knows || age < KEY_SET_REFETCH_MS) {
                return Ok(set.clone());
            }
        }
        let bad = || Error::Invalid("the key set could not be fetched".to_owned());
        crate::proxy::check_upstream(uri, None, false, &self.inner.config.proxy)
            .map_err(|_| bad())?;
        let reply = self
            .inner
            .transport
            .send(HttpRequest {
                method: "GET".to_owned(),
                url: uri.to_owned(),
                headers: vec![("accept".to_owned(), "application/json".to_owned())],
                body: Vec::new(),
            })
            .await
            .map_err(|_| bad())?;
        if reply.status != 200 {
            return Err(bad());
        }
        let set = Jwks::parse(&reply.body)?;
        {
            let mut cache = self
                .inner
                .key_sets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if cache.len() >= MAX_CACHED_KEY_SETS {
                cache.clear();
            }
            cache.insert(uri.to_owned(), (now, set.clone()));
        }
        Ok(set)
    }

    /// The keys of a client from its metadata document: `jwks`, or
    /// `jwks_uri`.
    async fn client_keys(&self, doc: &ClientDoc, kid: Option<&str>) -> Result<Jwks> {
        match (&doc.jwks, &doc.jwks_uri) {
            (Some(set), None) => Jwks::from_value(set),
            (None, Some(uri)) => self.key_set(uri, kid).await,
            _ => Err(Error::Invalid(
                "the client metadata document needs jwks or jwks_uri".to_owned(),
            )),
        }
    }

    /// Records one use of an assertion. `false` when it was used before.
    pub(super) async fn first_use(
        &self,
        parts: &[&str],
        exp_ms: u64,
        now: DateTime<Utc>,
    ) -> Result<bool> {
        let key = self.inner.keys.lookup_hash(&parts.join("\n"));
        let exp = crate::clock::from_ms(exp_ms);
        self.inner.store.use_assertion(&key, exp, now).await
    }

    /// Authenticates the client of a token request with `private_key_jwt`.
    /// Returns the client id and its metadata document.
    async fn authenticate_client(
        &self,
        env: &str,
        request: &McpTokenRequest,
        now: DateTime<Utc>,
    ) -> Result<std::result::Result<(String, ClientDoc), McpTokenError>> {
        if request.client_assertion_type.as_deref() != Some(CLIENT_ASSERTION_TYPE) {
            return Ok(Err(client_error(format!(
                "the client must authenticate with private_key_jwt \
                 (client_assertion_type {CLIENT_ASSERTION_TYPE})"
            ))));
        }
        let Some(jwt) = request
            .client_assertion
            .as_deref()
            .and_then(|a| Jwt::parse(a).ok())
        else {
            return Ok(Err(client_error("client_assertion is not a valid JWT")));
        };
        let Some(client_id) = jwt.claim_str("iss").map(str::to_owned) else {
            return Ok(Err(client_error("the client assertion has no iss")));
        };
        if request.client_id.as_ref().is_some_and(|c| *c != client_id) {
            return Ok(Err(client_error(
                "client_id is not the client of the assertion",
            )));
        }
        let Ok(doc) = self.client_doc(&client_id).await else {
            return Ok(Err(client_error(
                "the client metadata document is not valid",
            )));
        };
        let Ok(keys) = self.client_keys(&doc, jwt.header_str("kid")).await else {
            return Ok(Err(client_error("the keys of the client are not valid")));
        };
        let issuer = self.mcp_issuer(env);
        let endpoint = format!("{issuer}/token");
        let now_ms = crate::clock::to_ms(now);
        let (Some(exp), Some(jti)) = (jwt.time_ms("exp"), jwt.claim_str("jti")) else {
            return Ok(Err(client_error("the client assertion needs exp and jti")));
        };
        let verdict = assertion_check(
            keys.verify(&jwt),
            jwt.audience_in(&[issuer.as_str(), endpoint.as_str()]),
            jwt.claim_str("sub") == Some(client_id.as_str()),
            now_ms,
            jwt.time_ms("iat").unwrap_or(now_ms),
            exp,
            MAX_ASSERTION_LIFE_MS,
            ASSERTION_SKEW_MS,
        );
        if verdict != ASSERTION_ACCEPT {
            return Ok(Err(client_error(format!(
                "client assertion: {}",
                verdict_text(verdict)
            ))));
        }
        if !self
            .first_use(&["client", env, &client_id, jti], exp, now)
            .await?
        {
            return Ok(Err(client_error("the client assertion was used before")));
        }
        Ok(Ok((client_id, doc)))
    }

    /// The JWT bearer grant with an ID-JAG (ADR 0021). `jkt` is the key
    /// of the DPoP proof of the request. An ID-JAG with `cnf.jkt` needs a
    /// proof of that key (ADR 0046). The new token is bound to the key of
    /// the proof.
    ///
    /// # Errors
    ///
    /// Store errors. An OAuth error is the inner error.
    pub(super) async fn id_jag_token(
        &self,
        env: &str,
        request: McpTokenRequest,
        jkt: Option<String>,
    ) -> Result<std::result::Result<McpToken, McpTokenError>> {
        if !self.accepts_id_jag(env) {
            return Ok(Err(token_error(
                "unsupported_grant_type",
                "this environment trusts no ID-JAG issuer",
            )));
        }
        let now = self.now();
        let (client_id, doc) = match self.authenticate_client(env, &request, now).await? {
            Ok(c) => c,
            Err(e) => return Ok(Err(e)),
        };
        let Some(jwt) = request
            .assertion
            .as_deref()
            .and_then(|a| Jwt::parse(a).ok())
        else {
            return Ok(Err(grant_error("assertion is not a valid JWT")));
        };
        let Some(issuer) = jwt
            .claim_str("iss")
            .and_then(|iss| self.trusted_issuers(env).iter().find(|t| t.issuer == iss))
        else {
            return Ok(Err(grant_error(verdict_text(ASSERTION_UNTRUSTED))));
        };
        if let Err(e) = cnf_check(&jwt, jkt.as_deref()) {
            return Ok(Err(e));
        }
        let (true, Some(jti), Some(iat), Some(exp)) = (
            jwt.has_claim("sub"),
            jwt.claim_str("jti"),
            jwt.time_ms("iat"),
            jwt.time_ms("exp"),
        ) else {
            return Ok(Err(grant_error("the ID-JAG needs sub, jti, iat and exp")));
        };
        let keys = self
            .issuer_keys(
                issuer.jwks.as_ref(),
                issuer.jwks_uri.as_deref(),
                jwt.header_str("kid"),
            )
            .await;
        let tenant_ok = issuer
            .tenant
            .as_deref()
            .is_none_or(|t| jwt.claim_str("tenant") == Some(t));
        let trusted = jwt.header_str("typ") == Some(ID_JAG_TYP)
            && tenant_ok
            && keys.is_ok_and(|k| k.verify(&jwt));
        let named = jwt.claim_str("client_id");
        let client_ok = named == Some(client_id.as_str())
            && (issuer.clients.is_empty() || issuer.clients.contains(&client_id));
        let verdict = assertion_check(
            trusted,
            jwt.audience_is(&self.mcp_issuer(env)),
            client_ok,
            crate::clock::to_ms(now),
            iat,
            exp,
            MAX_ASSERTION_LIFE_MS,
            ASSERTION_SKEW_MS,
        );
        if verdict != ASSERTION_ACCEPT {
            return Ok(Err(grant_error(format!(
                "ID-JAG: {}",
                verdict_text(verdict)
            ))));
        }
        let endpoint = match self.id_jag_resource(&jwt, request.resource.as_deref()) {
            Ok(e) => e,
            Err(e) => return Ok(Err(e)),
        };
        let approval = match id_jag_access(issuer, endpoint, &jwt) {
            Ok(a) => a,
            Err(e) => return Ok(Err(e)),
        };
        if !self
            .first_use(&["id-jag", env, &issuer.issuer, jti], exp, now)
            .await?
        {
            return Ok(Err(grant_error("the ID-JAG was used before")));
        }
        tracing::info!(env, client = %client_id, issuer = %issuer.issuer, "ID-JAG accepted");
        let (name, life, key) = (&doc.client_name, issuer.expires_in_ms, jkt.as_deref());
        let mut token = self.mint(env, name, &approval, life, now, key).await?;
        if let McpApproval::Grant { integrations, .. } = &approval {
            token.scope = Some(integration_scopes(integrations));
        }
        Ok(Ok(token))
    }
}

/// Checks the `cnf` claim of an ID-JAG against `jkt`, the key of the DPoP
/// proof of the request (ADR 0046). An ID-JAG with no `cnf` passes. A
/// `cnf` needs a `jkt` member and a proof of that key.
fn cnf_check(jwt: &Jwt, jkt: Option<&str>) -> std::result::Result<(), McpTokenError> {
    let Some(cnf) = jwt.claim("cnf") else {
        return Ok(());
    };
    match (cnf.get("jkt").and_then(serde_json::Value::as_str), jkt) {
        (Some(bound), Some(key)) if bound == key => Ok(()),
        (Some(_), None) => Err(grant_error(
            "the ID-JAG is bound to a DPoP key: send a DPoP proof of it",
        )),
        (Some(_), Some(_)) => Err(grant_error(
            "the DPoP proof is not of the key of the ID-JAG",
        )),
        (None, _) => Err(grant_error("cnf of the ID-JAG has no jkt")),
    }
}

/// The MCP endpoint of an ID-JAG: its `resource` claim, or the `resource`
/// parameter. When both are present they must be the same.
impl SanMateo {
    pub(super) fn id_jag_resource(
        &self,
        jwt: &Jwt,
        param: Option<&str>,
    ) -> std::result::Result<McpEndpoint, McpTokenError> {
        let target = |why: &str| token_error("invalid_target", why);
        let resource = match (jwt.claim_str("resource"), param) {
            (Some(a), Some(b)) if a != b => {
                return Err(target("resource is not the resource of the ID-JAG"));
            }
            (Some(r), _) | (None, Some(r)) => r,
            (None, None) => {
                return Err(target("the ID-JAG or the request must name the resource"));
            }
        };
        self.endpoint_of(resource)
            .ok_or_else(|| target("resource is not an MCP endpoint of this server"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gi(key: &str, write: bool) -> GrantIntegration {
        GrantIntegration::new(key, write)
    }

    fn issuer() -> TrustedIssuer {
        let mut t = TrustedIssuer::new("https://idp.example.com");
        t.jwks = Some(crate::jwt::testing::SigningKey::p256("k").jwks());
        t.mcp_scopes = vec![
            "environment:mcp".to_owned(),
            "environment:connections:read".to_owned(),
        ];
        t.integrations = vec![gi("github", true), gi("slack", false)];
        t.end_user_prefix = "acme:".to_owned();
        t
    }

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn a_missing_scope_claim_gives_the_whole_trust() {
        let t = issuer();
        let Some(McpApproval::Mcp { scopes, .. }) =
            id_jag_approval(&t, McpEndpoint::Management, None, None, None)
        else {
            panic!("an approval for /mcp");
        };
        assert_eq!(scopes, t.mcp_scopes);
        let Some(McpApproval::Grant {
            end_user_id,
            integrations,
            ..
        }) = id_jag_approval(&t, McpEndpoint::Grant, None, None, Some("u1"))
        else {
            panic!("a grant");
        };
        assert_eq!(end_user_id, "acme:u1");
        assert_eq!(integrations, t.integrations);
    }

    #[test]
    fn a_scope_claim_narrows_and_never_widens() {
        let t = issuer();
        let asked = strings(&[
            "environment:mcp",
            "environment:*",
            "environment:connections:write",
            "environment:connections:read",
        ]);
        let Some(McpApproval::Mcp { scopes, .. }) =
            id_jag_approval(&t, McpEndpoint::Management, Some(&asked), None, None)
        else {
            panic!("an approval for /mcp");
        };
        assert_eq!(
            scopes,
            strings(&["environment:mcp", "environment:connections:read"])
        );
        // Write on slack is asked, but the issuer gives read only. Jira is
        // not in the trust.
        let asked = strings(&[
            "integration:slack:write",
            "integration:jira:write",
            "integration:github:read",
            "other",
            "integration:x",
        ]);
        let Some(McpApproval::Grant { integrations, .. }) =
            id_jag_approval(&t, McpEndpoint::Grant, Some(&asked), None, Some("u1"))
        else {
            panic!("a grant");
        };
        assert_eq!(integrations, vec![gi("slack", false), gi("github", false)]);
        assert_eq!(
            integration_scopes(&integrations),
            "integration:slack:read integration:github:read"
        );
    }

    #[test]
    fn no_access_is_no_approval() {
        let t = issuer();
        let none = strings(&["environment:connections:read"]);
        assert!(id_jag_approval(&t, McpEndpoint::Management, Some(&none), None, None).is_none());
        assert!(id_jag_approval(&t, McpEndpoint::Grant, Some(&none), None, Some("u1")).is_none());
        assert!(id_jag_approval(&t, McpEndpoint::Grant, None, None, None).is_none());
        assert!(id_jag_approval(&t, McpEndpoint::Grant, None, None, Some("")).is_none());
        let mut mcp_only = t.clone();
        mcp_only.integrations.clear();
        assert!(id_jag_approval(&mcp_only, McpEndpoint::Grant, None, None, Some("u1")).is_none());
        let mut grant_only = t;
        grant_only.mcp_scopes.clear();
        assert!(id_jag_approval(&grant_only, McpEndpoint::Management, None, None, None).is_none());
    }

    #[test]
    fn authorization_details_narrow_the_grant_of_an_id_jag() {
        let mut t = issuer();
        t.integrations = vec![GrantIntegration {
            methods: Some(vec!["GET".to_owned(), "POST".to_owned()]),
            ..gi("crm", true)
        }];
        let asked = vec![
            GrantIntegration {
                methods: Some(vec!["GET".to_owned()]),
                paths: Some(vec!["/contacts/**".to_owned()]),
                ..gi("crm", true)
            },
            gi("mail", true),
        ];
        let Some(McpApproval::Grant { integrations, .. }) =
            id_jag_approval(&t, McpEndpoint::Grant, None, Some(&asked), Some("u1"))
        else {
            panic!("no grant");
        };
        assert_eq!(integrations.len(), 1);
        assert_eq!(integrations[0].methods, Some(vec!["GET".to_owned()]));
        assert_eq!(integrations[0].paths, Some(vec!["/contacts/**".to_owned()]));
        assert!(
            id_jag_approval(
                &t,
                McpEndpoint::Grant,
                None,
                Some(&[gi("mail", true)]),
                Some("u1")
            )
            .is_none()
        );
    }

    #[test]
    fn asked_integrations_merge_read_and_write() {
        let asked = asked_integrations(&strings(&[
            "integration:a:read",
            "integration:a:write",
            "integration:b:read",
            "integration:b:read",
        ]));
        assert_eq!(asked, vec![gi("a", true), gi("b", false)]);
    }

    /// Characterization of the key source rule (clone class "issuer key
    /// source"): the exact message for each bad pair of `jwks_uri` and
    /// `jwks`.
    #[test]
    fn key_source_messages_are_fixed() {
        let set = || Some(crate::jwt::testing::SigningKey::p256("k").jwks());
        let uri = |u: &str| Some(u.to_owned());
        let cases = [
            (uri("https://idp.example.com/keys"), None, None),
            (None, set(), None),
            (
                uri("http://idp.example.com/keys"),
                None,
                Some("jwks_uri must be an https URL"),
            ),
            (
                uri("not a url"),
                None,
                Some("jwks_uri must be an https URL"),
            ),
            (
                None,
                Some(serde_json::json!({"keys": []})),
                Some("jwks has no RS256 or ES256 signing key"),
            ),
            (
                None,
                Some(serde_json::json!("text")),
                Some("jwks has no RS256 or ES256 signing key"),
            ),
            (
                uri("https://idp.example.com/keys"),
                set(),
                Some("set jwks_uri or jwks, not both"),
            ),
            (None, None, Some("set jwks_uri or jwks, not both")),
        ];
        for (jwks_uri, jwks, want) in cases {
            let mut t = issuer();
            t.jwks_uri = jwks_uri;
            t.jwks = jwks;
            let got = match t.validate() {
                Ok(()) => None,
                Err(Error::Invalid(m)) => Some(m),
                Err(e) => panic!("not Invalid: {e}"),
            };
            assert_eq!(
                got,
                want.map(|w| format!("trusted issuer {}: {w}", t.issuer))
            );
        }
    }

    #[test]
    fn issuer_settings_are_checked() {
        assert!(issuer().validate().is_ok());
        let mut t = issuer();
        t.issuer = " ".to_owned();
        assert!(t.validate().is_err());
        let mut t = issuer();
        t.jwks_uri = Some("https://idp.example.com/keys".to_owned());
        assert!(t.validate().is_err(), "both key sources");
        t.jwks = None;
        assert!(t.validate().is_ok());
        t.jwks_uri = Some("http://idp.example.com/keys".to_owned());
        assert!(t.validate().is_err(), "http");
        let mut t = issuer();
        t.jwks = Some(serde_json::json!({"keys": []}));
        assert!(t.validate().is_err());
        let mut t = issuer();
        t.mcp_scopes = strings(&["environment:connections:read"]);
        assert!(t.validate().is_err());
        t.mcp_scopes = strings(&["nope"]);
        assert!(t.validate().is_err());
        t.mcp_scopes.clear();
        assert!(t.validate().is_ok());
        t.integrations.clear();
        assert!(t.validate().is_err());
        let mut t = issuer();
        t.integrations.push(gi("github", false));
        assert!(t.validate().is_err());
        let mut t = issuer();
        t.expires_in_ms = 0;
        assert!(t.validate().is_err());
    }

    #[test]
    fn each_verdict_has_a_reason() {
        for v in 1..=7 {
            assert!(!verdict_text(v).is_empty());
        }
        assert_eq!(EndUserClaim::AudSub.name(), "aud_sub");
        assert_eq!(EndUserClaim::Email.name(), "email");
    }
}
