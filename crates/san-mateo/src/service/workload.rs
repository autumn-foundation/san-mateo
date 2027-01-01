//! Workload identity and token exchange (ADR 0048).
//!
//! A workload is a program with an identity of its own, for example an agent
//! with a SPIFFE JWT-SVID from SPIRE, or a job with an OIDC token from its
//! cloud. An environment lists the workload issuers that it trusts, each
//! with the most access that its workloads can get.
//!
//! The token endpoint takes a workload assertion in two forms:
//!
//! - the JWT bearer grant (RFC 7523) with the assertion in `assertion`. The
//!   MCP workload identity federation extension uses this form. The
//!   workload gets a root grant or an API key, as with an ID-JAG, and it
//!   needs no client authentication.
//! - token exchange (RFC 8693). The subject is a grant token, and the actor
//!   is a workload assertion. The result is a child grant that the workload
//!   holds. The subject can also be a workload assertion with no actor:
//!   then it is the same as the JWT bearer grant.
//!
//! [`crate::policy::exchange_access`] gives the access of each integration
//! of an exchanged grant. It is never more than the parent grant, the trust
//! of the actor or the request.

use chrono::{DateTime, Utc};

use super::grant_rules::narrow_rules;
use super::id_jag::{asked_integrations, grant_error, integration_scopes, key_source_fault};
use super::mcp_auth::{MCP_SCOPE, token_error};
use super::{
    GRANT_TOKEN_PREFIX, McpApproval, McpEndpoint, McpToken, McpTokenError, McpTokenRequest,
    NarrowSpec, SanMateo, TokenUse,
};
use crate::error::{Error, Result};
use crate::jwt::Jwt;
use crate::policy::{
    ASSERTION_ACCEPT, ASSERTION_EXPIRED, ASSERTION_NOT_YET_VALID, ASSERTION_TOO_LONG,
    ASSERTION_UNTRUSTED, ASSERTION_WRONG_AUDIENCE, ASSERTION_WRONG_CLIENT, FIT_DROP, FIT_READ,
    FIT_WRITE, SENDER_ALLOW, assertion_check, exchange_access,
};
use crate::scopes::ScopeSet;
use crate::store::{ApprovalMode, GrantActor, GrantIntegration, GrantRow};

/// The `grant_type` of token exchange (RFC 8693).
pub const TOKEN_EXCHANGE_GRANT: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
/// The token type of an access token (RFC 8693, section 3). A grant token
/// has this type.
pub const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
/// The token type of a JWT (RFC 8693, section 3). A workload assertion has
/// this type.
pub const JWT_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:jwt";
/// The default longest life of a workload assertion (`exp - iat`): 10
/// minutes.
pub const DEFAULT_WORKLOAD_ASSERTION_LIFE_MS: u64 = 10 * 60 * 1000;
/// The highest value of `max_assertion_life_ms`: 24 hours.
pub const MAX_WORKLOAD_ASSERTION_LIFE_MS: u64 = 24 * 60 * 60 * 1000;
/// The life of an exchanged grant with no actor: 1 hour, or less when the
/// parent expires first.
pub const DEFAULT_EXCHANGE_TTL_MS: u64 = 60 * 60 * 1000;

/// A workload issuer that an environment trusts, with the most access that
/// its workloads can get.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedWorkload {
    /// The exact `iss` of its assertions.
    pub issuer: String,
    /// The `https` URL of its key set. San Mateo fetches it with the SSRF
    /// checks of the proxy.
    pub jwks_uri: Option<String>,
    /// Its key set, inline. Use this or `jwks_uri`.
    pub jwks: Option<serde_json::Value>,
    /// The SPIFFE trust domain. When set, each `sub` must be a SPIFFE id in
    /// it: `spiffe://<trust_domain>/<path>`.
    pub trust_domain: Option<String>,
    /// The exact subjects that it can name. Empty: each subject.
    pub subjects: Vec<String>,
    /// The end user of each root grant. `None`: the `sub` of the
    /// assertion, after `end_user_prefix`.
    pub end_user_id: Option<String>,
    /// The text before the `sub` when it is the end user. Default empty.
    pub end_user_prefix: String,
    /// The most scopes of a token for `/mcp`. Empty: no `/mcp` token. Each
    /// token needs `environment:mcp`.
    pub mcp_scopes: Vec<String>,
    /// The most integrations of a grant, root or exchanged. Empty: no grant.
    pub integrations: Vec<GrantIntegration>,
    /// The life of each access token, in milliseconds.
    pub expires_in_ms: u64,
    /// The most calls of each grant. `None`: no limit.
    pub max_uses: Option<u64>,
    /// Each grant refuses a call with no goal or no intent (ADR 0023).
    pub require_purpose: bool,
    /// The calls of each grant that wait until a person approves them
    /// (ADR 0050). A token exchange keeps the stricter mode of this trust
    /// and of the subject grant.
    pub approval: ApprovalMode,
    /// The longest life of an assertion (`exp - iat`), in milliseconds.
    /// With no `iat`, the time to `exp`.
    pub max_assertion_life_ms: u64,
    /// Each assertion needs a `jti` and works one time. Default `true`.
    /// Set `false` for a source that reuses an assertion until it expires,
    /// such as a SPIFFE JWT-SVID: then a `jti` is not checked.
    pub single_use: bool,
}

impl TrustedWorkload {
    /// An issuer with no key set and no access. Add a key source and
    /// `mcp_scopes` or `integrations`.
    #[must_use]
    pub fn new(issuer: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into(),
            jwks_uri: None,
            jwks: None,
            trust_domain: None,
            subjects: Vec::new(),
            end_user_id: None,
            end_user_prefix: String::new(),
            mcp_scopes: Vec::new(),
            integrations: Vec::new(),
            expires_in_ms: DEFAULT_EXCHANGE_TTL_MS,
            max_uses: None,
            require_purpose: false,
            approval: ApprovalMode::None,
            max_assertion_life_ms: DEFAULT_WORKLOAD_ASSERTION_LIFE_MS,
            single_use: true,
        }
    }

    /// Checks the settings.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a bad issuer, key source, trust domain,
    /// subject, end user, scope, integration list or life.
    pub fn validate(&self) -> Result<()> {
        let bad = |why: &str| Error::Invalid(format!("trusted workload {}: {why}", self.issuer));
        if self.issuer.trim().is_empty() {
            return Err(Error::Invalid(
                "a trusted workload needs an issuer".to_owned(),
            ));
        }
        if let Some(why) = key_source_fault(self.jwks_uri.as_deref(), self.jwks.as_ref()) {
            return Err(bad(why));
        }
        if let Some(domain) = &self.trust_domain
            && !trust_domain_ok(domain)
        {
            return Err(bad(
                "trust_domain must be lower-case letters, digits, '.', '-' and '_'",
            ));
        }
        for s in &self.subjects {
            if s.is_empty() || !self.subject_ok(s) {
                return Err(bad("each subject must be in the trust domain"));
            }
        }
        if self.end_user_id.as_ref().is_some_and(String::is_empty) {
            return Err(bad("end_user_id must not be empty"));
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
        if self.max_assertion_life_ms == 0
            || self.max_assertion_life_ms > MAX_WORKLOAD_ASSERTION_LIFE_MS
        {
            return Err(bad("max_assertion_life_ms must be 1 to 86400000"));
        }
        Ok(())
    }

    /// Checks each issuer of an environment, and that no issuer is listed
    /// twice.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] as [`Self::validate`], or for an issuer listed
    /// twice.
    pub fn validate_all(list: &[Self]) -> Result<()> {
        let mut seen = std::collections::BTreeSet::new();
        for t in list {
            t.validate()?;
            if !seen.insert(t.issuer.as_str()) {
                return Err(Error::Invalid(
                    "a trusted workload issuer is listed twice".to_owned(),
                ));
            }
        }
        Ok(())
    }

    /// `true` when this issuer can name `sub`: it is in the trust domain,
    /// and in `subjects` when that list is not empty. The match is exact.
    #[must_use]
    pub fn subject_ok(&self, sub: &str) -> bool {
        let in_domain = self
            .trust_domain
            .as_deref()
            .is_none_or(|d| spiffe_path(sub, d).is_some_and(|p| !p.is_empty()));
        in_domain && (self.subjects.is_empty() || self.subjects.iter().any(|s| s == sub))
    }

    /// The end user of a root grant of `sub`.
    fn end_user(&self, sub: &str) -> String {
        self.end_user_id
            .clone()
            .unwrap_or_else(|| format!("{}{sub}", self.end_user_prefix))
    }

    /// The access class of `key` in the trust of this issuer.
    fn class_of(&self, key: &str) -> u8 {
        class_in(&self.integrations, key)
    }
}

/// `true` for a SPIFFE trust domain: lower-case letters, digits, `.`, `-`
/// and `_`, not empty.
fn trust_domain_ok(domain: &str) -> bool {
    !domain.is_empty()
        && domain.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
        })
}

/// The path of a SPIFFE id in `domain`, with no leading `/`. `None` when
/// `sub` is not a SPIFFE id in that domain, or has a query, a fragment, an
/// empty segment, or a `.` or `..` segment.
fn spiffe_path<'a>(sub: &'a str, domain: &str) -> Option<&'a str> {
    let rest = sub.strip_prefix("spiffe://")?;
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    if host != domain {
        return None;
    }
    let segment_ok = |s: &str| {
        !s.is_empty()
            && s != "."
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    };
    if !path.is_empty() && !path.split('/').all(segment_ok) {
        return None;
    }
    Some(path)
}

/// The access class of `key` in `list`: `FIT_DROP`, `FIT_READ` or
/// `FIT_WRITE`.
fn class_in(list: &[GrantIntegration], key: &str) -> u8 {
    match list.iter().find(|i| i.key == key) {
        None => FIT_DROP,
        Some(i) if i.write => FIT_WRITE,
        Some(_) => FIT_READ,
    }
}

/// The integrations of an exchanged grant. Each key is a key of the
/// request, or of the parent when the request has no `scope`. Its class is
/// [`exchange_access`] of the parent, the actor and the request. A key with
/// `FIT_DROP` is left out.
fn exchanged_integrations(
    parent: &[GrantIntegration],
    actor: Option<&TrustedWorkload>,
    asked: Option<&[GrantIntegration]>,
) -> Vec<GrantIntegration> {
    asked
        .unwrap_or(parent)
        .iter()
        .map(|i| i.key.as_str())
        .filter_map(|key| {
            let class = exchange_access(
                class_in(parent, key),
                actor.map_or(FIT_WRITE, |a| a.class_of(key)),
                asked.map_or(FIT_WRITE, |q| class_in(q, key)),
            );
            (class != FIT_DROP).then(|| {
                // The finer rules of the parent hold, and the rules of the
                // actor narrow them (ADR 0047).
                let base = parent
                    .iter()
                    .find(|i| i.key == key)
                    .cloned()
                    .unwrap_or_else(|| GrantIntegration::new(key, true));
                let held = match actor.and_then(|a| a.integrations.iter().find(|i| i.key == key)) {
                    Some(rules) => narrow_rules(&base, rules),
                    None => base,
                };
                // The class can be lower than the access of both, because
                // the request can ask for less.
                narrow_rules(&held, &GrantIntegration::new(key, class == FIT_WRITE))
            })
        })
        .collect()
}

/// The reason of a verdict on a workload assertion.
const fn verdict_text(verdict: u8) -> &'static str {
    match verdict {
        ASSERTION_UNTRUSTED => "the issuer, the type or the signature is not valid",
        ASSERTION_WRONG_AUDIENCE => "the audience is not this server",
        ASSERTION_WRONG_CLIENT => "the subject is not a trusted workload",
        ASSERTION_NOT_YET_VALID => "the assertion is issued in the future",
        ASSERTION_EXPIRED => "the assertion is expired",
        ASSERTION_TOO_LONG => "the assertion lives too long",
        _ => "the assertion is not valid",
    }
}

/// A workload assertion that passed each check but the replay check.
struct Workload<'a> {
    /// The trusted issuer.
    trust: &'a TrustedWorkload,
    /// The parsed assertion.
    jwt: Jwt,
    /// The `sub`.
    subject: String,
    /// The `jti` and the `exp`, when the issuer is single use.
    replay_key: Option<(String, u64)>,
}

impl Workload<'_> {
    fn actor(&self) -> GrantActor {
        GrantActor {
            issuer: self.trust.issuer.clone(),
            subject: self.subject.clone(),
        }
    }
}

/// `true` for a `typ` that a workload assertion can have: none, or `JWT`.
/// A typed token of another kind, such as an ID-JAG or an access token,
/// is refused, so it cannot pass as a workload assertion.
fn workload_typ_ok(typ: Option<&str>) -> bool {
    typ.is_none_or(|t| t.eq_ignore_ascii_case("jwt"))
}

/// The access of a workload for a root grant or an API key, narrowed by
/// `scopes`. `None` when the result gives no access.
fn workload_approval(
    trust: &TrustedWorkload,
    endpoint: McpEndpoint,
    scopes: Option<&[String]>,
    sub: &str,
) -> Option<McpApproval> {
    match endpoint {
        McpEndpoint::Management => {
            if trust.mcp_scopes.is_empty() {
                return None;
            }
            let set = ScopeSet::parse(&trust.mcp_scopes).ok()?;
            let mut granted: Vec<String> = scopes.map_or_else(
                || trust.mcp_scopes.clone(),
                |asked| {
                    asked
                        .iter()
                        .filter(|s| set.require(s).is_ok())
                        .cloned()
                        .collect()
                },
            );
            granted.dedup();
            ScopeSet::parse(&granted).ok()?.require(MCP_SCOPE).ok()?;
            Some(McpApproval::Mcp {
                scopes: granted,
                expires_in_ms: trust.expires_in_ms,
                refresh_for_ms: None,
            })
        }
        McpEndpoint::Grant => {
            let asked = scopes.map(asked_integrations);
            let integrations = exchanged_integrations(&trust.integrations, None, asked.as_deref());
            if integrations.is_empty() {
                return None;
            }
            Some(McpApproval::Grant {
                end_user_id: trust.end_user(sub),
                integrations,
                expires_in_ms: trust.expires_in_ms,
                max_uses: trust.max_uses,
                refresh_for_ms: None,
                require_purpose: trust.require_purpose,
                approval: trust.approval,
            })
        }
    }
}

/// The spec of the child of a token exchange. The child takes the trust of
/// the actor: its life, its call limit, its purpose rule and its approval
/// mode (ADR 0050). [`SanMateo::narrow_from`] keeps the stricter rules of
/// the parent.
fn exchange_spec(
    actor: Option<&Workload>,
    integrations: Vec<GrantIntegration>,
    jkt: Option<&str>,
) -> NarrowSpec {
    NarrowSpec {
        display_name: actor
            .map(|w| w.subject.chars().take(255).collect())
            .unwrap_or_default(),
        integrations: Some(integrations),
        expires_in_ms: Some(actor.map_or(DEFAULT_EXCHANGE_TTL_MS, |w| w.trust.expires_in_ms)),
        max_uses: actor.and_then(|w| w.trust.max_uses),
        require_purpose: actor.is_some_and(|w| w.trust.require_purpose),
        approval: actor.map_or(ApprovalMode::None, |w| w.trust.approval),
        require_dpop: jkt.is_some(),
        dpop_jkt: jkt.map(str::to_owned),
    }
}

/// The scopes of the `scope` parameter, split at spaces.
fn scope_param(request: &McpTokenRequest) -> Option<Vec<String>> {
    request
        .scope
        .as_deref()
        .map(|s| s.split_whitespace().map(str::to_owned).collect())
}

fn request_error(why: impl Into<String>) -> McpTokenError {
    token_error("invalid_request", why)
}

impl SanMateo {
    /// The trusted workload issuers of an environment.
    fn trusted_workloads(&self, env: &str) -> &[TrustedWorkload] {
        self.environment(env)
            .map(|e| e.trusted_workloads.as_slice())
            .unwrap_or_default()
    }

    /// `true` when the environment accepts workload assertions.
    #[must_use]
    pub fn accepts_workloads(&self, env: &str) -> bool {
        !self.trusted_workloads(env).is_empty()
    }

    /// Checks a workload assertion: issuer, type, key, audience, subject
    /// and times. The caller records the `jti` with [`Self::record_use`]
    /// after each other check of the request passes. The inner error is the
    /// reason, for `error_description`.
    async fn check_workload(
        &self,
        env: &str,
        assertion: Option<&str>,
        now: DateTime<Utc>,
    ) -> std::result::Result<Workload<'_>, String> {
        let jwt = assertion
            .and_then(|a| Jwt::parse(a).ok())
            .ok_or_else(|| "the assertion is not a valid JWT".to_owned())?;
        let Some(trust) = jwt
            .claim_str("iss")
            .and_then(|iss| self.trusted_workloads(env).iter().find(|t| t.issuer == iss))
        else {
            return Err(verdict_text(ASSERTION_UNTRUSTED).to_owned());
        };
        if jwt.has_claim("cnf") {
            return Err("a sender-constrained assertion is not supported".to_owned());
        }
        let (Some(subject), Some(exp)) = (jwt.claim_str("sub"), jwt.time_ms("exp")) else {
            return Err("the assertion needs sub and exp".to_owned());
        };
        let subject = subject.to_owned();
        let replay_key = if trust.single_use {
            let Some(jti) = jwt.claim_str("jti") else {
                return Err("the assertion needs a jti".to_owned());
            };
            Some((jti.to_owned(), exp))
        } else {
            None
        };
        let keys = self
            .issuer_keys(
                trust.jwks.as_ref(),
                trust.jwks_uri.as_deref(),
                jwt.header_str("kid"),
            )
            .await;
        let trusted = workload_typ_ok(jwt.header_str("typ")) && keys.is_ok_and(|k| k.verify(&jwt));
        let issuer = self.mcp_issuer(env);
        let endpoint = format!("{issuer}/token");
        let now_ms = crate::clock::to_ms(now);
        let verdict = assertion_check(
            trusted,
            jwt.audience_in(&[issuer.as_str(), endpoint.as_str()]),
            trust.subject_ok(&subject),
            now_ms,
            jwt.time_ms("iat").unwrap_or(now_ms),
            exp,
            trust.max_assertion_life_ms,
            super::ASSERTION_SKEW_MS,
        );
        if verdict != ASSERTION_ACCEPT {
            return Err(verdict_text(verdict).to_owned());
        }
        Ok(Workload {
            trust,
            jwt,
            subject,
            replay_key,
        })
    }

    /// Records one use of a single-use workload assertion. `false` when it
    /// was used before.
    async fn record_use(&self, env: &str, w: &Workload<'_>, now: DateTime<Utc>) -> Result<bool> {
        match &w.replay_key {
            Some((jti, exp)) => {
                self.first_use(&["workload", env, &w.trust.issuer, jti], *exp, now)
                    .await
            }
            None => Ok(true),
        }
    }

    /// The JWT bearer grant: a workload assertion (ADR 0048) or an ID-JAG
    /// (ADR 0021). `jkt` is the key of the DPoP proof of the request: the
    /// new token is bound to it (ADR 0046).
    ///
    /// # Errors
    ///
    /// Store errors. An OAuth error is the inner error.
    pub(super) async fn jwt_bearer(
        &self,
        env: &str,
        request: McpTokenRequest,
        jkt: Option<String>,
    ) -> Result<std::result::Result<McpToken, McpTokenError>> {
        if self.is_workload_assertion(env, &request) {
            self.workload_token(env, request, jkt).await
        } else {
            self.id_jag_token(env, request, jkt).await
        }
    }

    /// `true` when the JWT bearer assertion of `request` is a workload
    /// assertion: its `iss` is a trusted workload issuer, and it is not an
    /// ID-JAG.
    fn is_workload_assertion(&self, env: &str, request: &McpTokenRequest) -> bool {
        let Some(jwt) = request
            .assertion
            .as_deref()
            .and_then(|a| Jwt::parse(a).ok())
        else {
            return false;
        };
        jwt.header_str("typ") != Some(super::ID_JAG_TYP)
            && jwt
                .claim_str("iss")
                .is_some_and(|iss| self.trusted_workloads(env).iter().any(|t| t.issuer == iss))
    }

    /// The JWT bearer grant with a workload assertion (ADR 0048). No client
    /// authentication.
    ///
    /// # Errors
    ///
    /// Store errors. An OAuth error is the inner error.
    pub(super) async fn workload_token(
        &self,
        env: &str,
        request: McpTokenRequest,
        jkt: Option<String>,
    ) -> Result<std::result::Result<McpToken, McpTokenError>> {
        let now = self.now();
        let w = match self
            .check_workload(env, request.assertion.as_deref(), now)
            .await
        {
            Ok(w) => w,
            Err(why) => return Ok(Err(grant_error(format!("workload: {why}")))),
        };
        let scopes = scope_param(&request).or_else(|| w.jwt.scopes());
        let root = Root {
            resource: request.resource.as_deref(),
            scopes,
            exchange: false,
            jkt: jkt.as_deref(),
        };
        self.workload_root(env, &w, root, now).await
    }

    /// A root grant or an API key for a checked workload.
    async fn workload_root(
        &self,
        env: &str,
        w: &Workload<'_>,
        root: Root<'_>,
        now: DateTime<Utc>,
    ) -> Result<std::result::Result<McpToken, McpTokenError>> {
        let Root {
            resource,
            scopes,
            exchange,
            jkt,
        } = root;
        let endpoint = match self.id_jag_resource(&w.jwt, resource) {
            Ok(e) => e,
            Err(e) => return Ok(Err(e)),
        };
        let Some(approval) = workload_approval(w.trust, endpoint, scopes.as_deref(), &w.subject)
        else {
            return Ok(Err(token_error(
                "access_denied",
                "the workload has no access to this resource",
            )));
        };
        if !self.record_use(env, w, now).await? {
            return Ok(Err(if exchange {
                request_error("subject_token: the assertion was used before")
            } else {
                grant_error("workload: the assertion was used before")
            }));
        }
        tracing::info!(env, issuer = %w.trust.issuer, subject = %w.subject, "workload accepted");
        let actor = w.actor();
        let mut token = self
            .mint_as(
                env,
                &w.subject,
                &approval,
                w.trust.expires_in_ms,
                now,
                Some(actor),
                jkt,
            )
            .await?;
        if let McpApproval::Grant { integrations, .. } = &approval {
            token.scope = Some(integration_scopes(integrations));
        }
        if exchange {
            token.issued_token_type = Some(ACCESS_TOKEN_TYPE);
        }
        Ok(Ok(token))
    }

    /// Token exchange (RFC 8693, ADR 0048).
    ///
    /// - A grant token subject, with an optional workload actor, gives a
    ///   child grant. The actor holds it.
    /// - A workload assertion subject, with no actor, gives what the JWT
    ///   bearer grant gives.
    ///
    /// # Errors
    ///
    /// Store errors. An OAuth error is the inner error.
    pub(super) async fn token_exchange(
        &self,
        env: &str,
        request: McpTokenRequest,
        jkt: Option<String>,
    ) -> Result<std::result::Result<McpToken, McpTokenError>> {
        if request
            .requested_token_type
            .as_deref()
            .is_some_and(|t| t != ACCESS_TOKEN_TYPE)
        {
            return Ok(Err(request_error(format!(
                "requested_token_type must be {ACCESS_TOKEN_TYPE}"
            ))));
        }
        let resource = match (request.resource.as_deref(), request.audience.as_deref()) {
            (Some(r), Some(a)) if r != a => {
                return Ok(Err(token_error(
                    "invalid_target",
                    "resource and audience name different resources",
                )));
            }
            (Some(r), _) | (None, Some(r)) => Some(r.to_owned()),
            (None, None) => None,
        };
        let Some(subject) = request.subject_token.as_deref() else {
            return Ok(Err(request_error(
                "subject_token and subject_token_type are required",
            )));
        };
        let now = self.now();
        match request.subject_token_type.as_deref() {
            Some(ACCESS_TOKEN_TYPE) if subject.starts_with(GRANT_TOKEN_PREFIX) => {
                let target = (resource.as_deref(), jkt.as_deref());
                self.exchange_grant(env, &request, subject, target, now)
                    .await
            }
            Some(JWT_TOKEN_TYPE) => {
                if request.actor_token.is_some() {
                    return Ok(Err(request_error(
                        "an actor_token needs a grant token as the subject",
                    )));
                }
                let w = match self.check_workload(env, Some(subject), now).await {
                    Ok(w) => w,
                    Err(why) => {
                        return Ok(Err(request_error(format!("subject_token: {why}"))));
                    }
                };
                let root = Root {
                    resource: resource.as_deref(),
                    scopes: scope_param(&request),
                    exchange: true,
                    jkt: jkt.as_deref(),
                };
                self.workload_root(env, &w, root, now).await
            }
            Some(ACCESS_TOKEN_TYPE) => Ok(Err(request_error(
                "an access token subject must be a grant token",
            ))),
            _ => Ok(Err(request_error(format!(
                "subject_token_type must be {ACCESS_TOKEN_TYPE} or {JWT_TOKEN_TYPE}"
            )))),
        }
    }

    /// The checked actor of a token exchange. `None` with no
    /// `actor_token`.
    async fn exchange_actor(
        &self,
        env: &str,
        request: &McpTokenRequest,
        now: DateTime<Utc>,
    ) -> std::result::Result<Option<Workload<'_>>, McpTokenError> {
        let Some(token) = request.actor_token.as_deref() else {
            return Ok(None);
        };
        if request.actor_token_type.as_deref() != Some(JWT_TOKEN_TYPE) {
            return Err(request_error(format!(
                "actor_token_type must be {JWT_TOKEN_TYPE}"
            )));
        }
        self.check_workload(env, Some(token), now)
            .await
            .map(Some)
            .map_err(|why| request_error(format!("actor_token: {why}")))
    }

    /// Checks the DPoP key of a token exchange against its subject grant
    /// (ADR 0046), and binds a subject grant that requires DPoP and has no
    /// key, as each holder route does. `None`: the proof is absent or of
    /// another key. A subject grant that does not require DPoP takes a
    /// request with or without a proof: that proof is for the child only.
    async fn subject_sender(
        &self,
        parent: GrantRow,
        jkt: Option<&str>,
    ) -> Result<Option<GrantRow>> {
        if !parent.require_dpop {
            return Ok(Some(parent));
        }
        let (parent, v) = self.check_or_bind(parent, jkt.is_some(), jkt).await?;
        Ok((v == SENDER_ALLOW).then_some(parent))
    }

    /// Token exchange with a grant token as the subject. `target` is the
    /// resource and the key of the DPoP proof of the request. A subject
    /// grant that requires DPoP needs a proof of its key, so a stolen bound
    /// token does not become an unbound child (ADR 0046). The first good
    /// proof binds a subject grant with no key. The child is bound to the
    /// key of the proof.
    async fn exchange_grant(
        &self,
        env: &str,
        request: &McpTokenRequest,
        subject: &str,
        (resource, jkt): (Option<&str>, Option<&str>),
        now: DateTime<Utc>,
    ) -> Result<std::result::Result<McpToken, McpTokenError>> {
        if let Some(r) = resource
            && self.endpoint_of(r) != Some(McpEndpoint::Grant)
        {
            return Ok(Err(token_error(
                "invalid_target",
                "a grant token can only be exchanged for the grant MCP endpoint",
            )));
        }
        let parent: Option<GrantRow> = self
            .inner
            .store
            .get_grant_by_hash(&self.inner.keys.lookup_hash(subject))
            .await?
            .filter(|g| {
                let path = format!("/oauth2/{env}/token");
                let used = TokenUse {
                    method: "POST",
                    path: &path,
                };
                !self.trips_decoy(g, used) && g.environment == env
            });
        let Some(parent) = parent else {
            return Ok(Err(request_error("subject_token is not valid")));
        };
        let Some(parent) = self.subject_sender(parent, jkt).await? else {
            return Ok(Err(token_error(
                "invalid_dpop_proof",
                "the subject grant needs a DPoP proof of its key",
            )));
        };
        let actor = match self.exchange_actor(env, request, now).await {
            Ok(a) => a,
            Err(e) => return Ok(Err(e)),
        };
        let scopes = scope_param(request);
        let asked = scopes.as_deref().map(asked_integrations);
        let integrations = exchanged_integrations(
            &parent.integrations,
            actor.as_ref().map(|w| w.trust),
            asked.as_deref(),
        );
        if integrations.is_empty() {
            return Ok(Err(if asked.is_some() {
                token_error(
                    "invalid_scope",
                    "the subject grant and the actor allow none of these integrations",
                )
            } else {
                token_error(
                    "access_denied",
                    "the actor has no access to the integrations of the subject grant",
                )
            }));
        }
        if let Some(w) = &actor
            && !self.record_use(env, w, now).await?
        {
            return Ok(Err(request_error(
                "actor_token: the assertion was used before",
            )));
        }
        let spec = exchange_spec(actor.as_ref(), integrations, jkt);
        let holder = actor.as_ref().map(Workload::actor);
        let created = match self.narrow_from(parent, spec, holder).await {
            Ok(c) => c,
            Err(Error::GrantRefused(_)) => {
                return Ok(Err(request_error(
                    "the subject grant is revoked or expired",
                )));
            }
            Err(Error::Invalid(why)) => return Ok(Err(request_error(why))),
            Err(e) => return Err(e),
        };
        if let Some(w) = &actor {
            tracing::info!(
                env,
                parent = ?created.grant.parent_id,
                grant = %created.grant.id,
                issuer = %w.trust.issuer,
                subject = %w.subject,
                "token exchange: a workload holds a child grant"
            );
        }
        Ok(Ok(exchange_reply(created, now)))
    }
}

/// The token reply of a token exchange: the new child grant as an access
/// token of the type [`ACCESS_TOKEN_TYPE`].
fn exchange_reply(created: super::GrantCreated, now: DateTime<Utc>) -> McpToken {
    let left_ms = (created.grant.expires_at - now).num_milliseconds();
    McpToken {
        access_token: created.token,
        expires_in: u64::try_from(left_ms).unwrap_or(0) / 1000,
        access_id: created.grant.id,
        scope: Some(integration_scopes(&created.grant.integrations)),
        refresh_token: None,
        issued_token_type: Some(ACCESS_TOKEN_TYPE),
        authorization_details: Some(super::to_authorization_details(&created.grant.integrations)),
        dpop_jkt: created.grant.dpop_jkt,
    }
}

/// What a workload root token is for: the resource, the scopes to keep,
/// a token exchange (`true`) or the JWT bearer grant, and the key of the
/// DPoP proof of the request.
struct Root<'a> {
    resource: Option<&'a str>,
    scopes: Option<Vec<String>>,
    exchange: bool,
    jkt: Option<&'a str>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gi(key: &str, write: bool) -> GrantIntegration {
        GrantIntegration::new(key, write)
    }

    fn spire() -> TrustedWorkload {
        let mut t = TrustedWorkload::new("https://spire.example.org");
        t.jwks = Some(crate::jwt::testing::SigningKey::p256("k").jwks());
        t.trust_domain = Some("example.org".to_owned());
        t.integrations = vec![gi("github", true), gi("slack", false)];
        t
    }

    #[test]
    fn a_spiffe_subject_must_be_in_the_trust_domain() {
        let t = spire();
        assert!(t.subject_ok("spiffe://example.org/ns/agents/sa/planner"));
        for bad in [
            "spiffe://example.org",
            "spiffe://example.org/",
            "spiffe://evil.org/ns/agents",
            "spiffe://example.org.evil.org/a",
            "spiffe://example.org/a//b",
            "spiffe://example.org/a/../b",
            "spiffe://example.org/a?x=1",
            "spiffe://example.org/a#f",
            "https://example.org/a",
            "agent-1",
        ] {
            assert!(!t.subject_ok(bad), "{bad}");
        }
        let mut open = spire();
        open.trust_domain = None;
        assert!(open.subject_ok("agent-1"), "no trust domain: each subject");
    }

    #[test]
    fn a_subject_list_is_an_exact_match() {
        let mut t = spire();
        t.subjects = vec!["spiffe://example.org/agent".to_owned()];
        assert!(t.subject_ok("spiffe://example.org/agent"));
        assert!(!t.subject_ok("spiffe://example.org/agent/sub"));
        assert!(!t.subject_ok("spiffe://example.org/agen"));
    }

    #[test]
    fn a_read_exchange_drops_the_methods_that_write() {
        let methods = |m: &[&str]| Some(m.iter().map(|m| (*m).to_owned()).collect());
        let parent = vec![GrantIntegration {
            methods: methods(&["GET", "POST"]),
            ..gi("github", true)
        }];
        let read = vec![GrantIntegration {
            methods: methods(&["GET"]),
            ..gi("github", false)
        }];
        // The scope asks for read access.
        let asked = [gi("github", false)];
        assert_eq!(
            exchanged_integrations(&parent, None, Some(&asked)),
            read,
            "no actor"
        );
        let mut actor = spire();
        assert_eq!(
            exchanged_integrations(&parent, Some(&actor), Some(&asked)),
            read
        );
        // The trust of the actor gives read access.
        actor.integrations = vec![gi("github", false)];
        assert_eq!(exchanged_integrations(&parent, Some(&actor), None), read);
    }

    #[test]
    fn an_exchange_never_widens_the_parent_or_the_actor() {
        let parent = vec![gi("github", true), gi("slack", true), gi("jira", false)];
        let actor = spire();
        // No scope: the keys of the parent, cut to the actor.
        assert_eq!(
            exchanged_integrations(&parent, Some(&actor), None),
            vec![gi("github", true), gi("slack", false)]
        );
        // A scope narrows, and a key outside the parent is dropped.
        let asked = vec![gi("github", false), gi("notion", true), gi("slack", true)];
        assert_eq!(
            exchanged_integrations(&parent, Some(&actor), Some(&asked)),
            vec![gi("github", false), gi("slack", false)]
        );
        // No actor: only the parent and the request limit it.
        assert_eq!(
            exchanged_integrations(&parent, None, Some(&asked)),
            vec![gi("github", false), gi("slack", true)]
        );
        assert!(exchanged_integrations(&[], Some(&actor), None).is_empty());
    }

    #[test]
    fn an_exchange_keeps_the_finer_rules_of_the_parent_and_the_actor() {
        let s = |v: &[&str]| Some(v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>());
        let parent = vec![GrantIntegration {
            methods: s(&["GET", "POST"]),
            paths: s(&["/repos/**"]),
            ..gi("github", true)
        }];
        let mut actor = spire();
        actor.integrations = vec![GrantIntegration {
            methods: s(&["GET"]),
            ..gi("github", true)
        }];
        let out = exchanged_integrations(&parent, Some(&actor), None);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].methods, s(&["GET"]));
        assert_eq!(out[0].paths, s(&["/repos/**"]));
        assert!(out[0].write);
        // Without an actor, the rules of the parent hold as they are.
        let out = exchanged_integrations(&parent, None, None);
        assert_eq!(out[0].methods, s(&["GET", "POST"]));
    }

    #[test]
    fn the_end_user_is_fixed_or_the_subject() {
        let mut t = spire();
        t.end_user_prefix = "wl:".to_owned();
        assert_eq!(
            t.end_user("spiffe://example.org/a"),
            "wl:spiffe://example.org/a"
        );
        t.end_user_id = Some("acme-bot".to_owned());
        assert_eq!(t.end_user("spiffe://example.org/a"), "acme-bot");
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
            let mut t = spire();
            t.jwks_uri = jwks_uri;
            t.jwks = jwks;
            let got = match t.validate() {
                Ok(()) => None,
                Err(Error::Invalid(m)) => Some(m),
                Err(e) => panic!("not Invalid: {e}"),
            };
            assert_eq!(
                got,
                want.map(|w| format!("trusted workload {}: {w}", t.issuer))
            );
        }
    }

    #[test]
    fn workload_settings_are_checked() {
        assert!(spire().validate().is_ok());
        let mut t = spire();
        t.issuer = " ".to_owned();
        assert!(t.validate().is_err());
        let mut t = spire();
        t.jwks_uri = Some("https://spire.example.org/keys".to_owned());
        assert!(t.validate().is_err(), "both key sources");
        t.jwks = None;
        assert!(t.validate().is_ok());
        t.jwks_uri = Some("http://spire.example.org/keys".to_owned());
        assert!(t.validate().is_err(), "http");
        let mut t = spire();
        t.trust_domain = Some("Example.org".to_owned());
        assert!(t.validate().is_err(), "upper case");
        let mut t = spire();
        t.subjects = vec!["spiffe://other.org/a".to_owned()];
        assert!(t.validate().is_err(), "a subject outside the trust domain");
        let mut t = spire();
        t.end_user_id = Some(String::new());
        assert!(t.validate().is_err());
        let mut t = spire();
        t.integrations.clear();
        assert!(t.validate().is_err(), "no access");
        t.mcp_scopes = vec!["environment:connections:read".to_owned()];
        assert!(t.validate().is_err(), "no environment:mcp");
        t.mcp_scopes = vec!["environment:mcp".to_owned()];
        assert!(t.validate().is_ok());
        let mut t = spire();
        t.max_assertion_life_ms = 0;
        assert!(t.validate().is_err());
        t.max_assertion_life_ms = MAX_WORKLOAD_ASSERTION_LIFE_MS + 1;
        assert!(t.validate().is_err());
        let mut t = spire();
        t.expires_in_ms = 0;
        assert!(t.validate().is_err());
    }

    #[test]
    fn a_typed_token_of_another_kind_is_not_a_workload_assertion() {
        assert!(workload_typ_ok(None));
        assert!(workload_typ_ok(Some("JWT")));
        assert!(workload_typ_ok(Some("jwt")));
        assert!(!workload_typ_ok(Some("oauth-id-jag+jwt")));
        assert!(!workload_typ_ok(Some("at+jwt")));
        assert!(!workload_typ_ok(Some("txntoken+jwt")));
    }

    #[test]
    fn the_root_approval_narrows_by_scope() {
        let t = spire();
        let Some(McpApproval::Grant {
            end_user_id,
            integrations,
            ..
        }) = workload_approval(&t, McpEndpoint::Grant, None, "spiffe://example.org/a")
        else {
            panic!("a grant");
        };
        assert_eq!(end_user_id, "spiffe://example.org/a");
        assert_eq!(integrations, t.integrations);
        let asked = vec!["integration:slack:write".to_owned()];
        let Some(McpApproval::Grant { integrations, .. }) =
            workload_approval(&t, McpEndpoint::Grant, Some(&asked), "s")
        else {
            panic!("a grant");
        };
        assert_eq!(integrations, vec![gi("slack", false)]);
        assert!(workload_approval(&t, McpEndpoint::Management, None, "s").is_none());
        let none = vec!["integration:jira:read".to_owned()];
        assert!(workload_approval(&t, McpEndpoint::Grant, Some(&none), "s").is_none());
    }

    #[test]
    fn each_verdict_has_a_reason() {
        for v in 1..=7 {
            assert!(!verdict_text(v).is_empty());
        }
    }
}
