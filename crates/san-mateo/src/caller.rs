//! Calls to a provider for the end user of a grant, in the same way for an
//! embedded and a hosted San Mateo.
//!
//! An agent holds a grant token (`smg_...`). It calls a provider through a
//! [`ProviderCaller`]:
//!
//! - [`GrantCaller`] calls a [`SanMateo`] in the same process. An app that
//!   embeds San Mateo uses it.
//! - [`RemoteClient`] calls the `/grant/proxy` route of a hosted San Mateo.
//!   A client of a server uses it.
//!
//! Both callers send the call through the same grant check and the same
//! call log. A reply of the provider is an `Ok`, also with a 4xx or a 5xx
//! status. A refusal of San Mateo is an `Err` with the same [`Error`] kind
//! from each caller, so the agent code does not change when the app moves
//! from embedded to hosted.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;
use uuid::Uuid;

use crate::dpop::{DPOP_HEADER, DpopKey};
use crate::error::{Error, Result};
use crate::policy;
use crate::proxy::{ProxyRequest, ProxyResponse};
use crate::secret::Secret;
use crate::service::{
    ApprovalStatus, ApprovalTicket, GrantApproval, MAX_APPROVAL_POLL_MS, NarrowSpec, SanMateo,
};
use crate::settings::RemoteSettings;
use crate::transport::{HttpRequest, HttpTransport};

/// The response header that marks a refusal of San Mateo. Its value is the
/// error code. A provider reply never has it.
pub const ERROR_HEADER: &str = "san-mateo-error";

/// The prefix of a header that the grant proxy sends to the provider.
const FORWARD_PREFIX: &str = "san-mateo-proxy-";

/// Calls a provider for the end user of one grant.
#[async_trait]
pub trait ProviderCaller: Send + Sync {
    /// Calls `integration` with `request`.
    ///
    /// # Errors
    ///
    /// A refusal of San Mateo: [`Error::GrantRefused`],
    /// [`Error::UnknownGrant`], [`Error::Unauthorized`],
    /// [`Error::RefreshExhausted`], [`Error::Invalid`] and others. A failed
    /// token refresh is [`Error::Provider`] with `refresh_failed`. A network
    /// failure to the provider or to the remote is [`Error::Upstream`].
    async fn call(&self, integration: &str, request: ProxyRequest) -> Result<ProxyResponse>;

    /// Makes a child grant that narrows this grant, and returns a caller
    /// that uses the child token. Give the child caller to a sub-agent.
    ///
    /// # Errors
    ///
    /// The errors of [`SanMateo::narrow_grant`].
    async fn narrow(&self, spec: NarrowSpec) -> Result<Arc<dyn ProviderCaller>>;

    /// The grant token. Give it to a process that makes its own caller.
    fn token(&self) -> &Secret;

    /// The page where the end user of the grant connects `integration`.
    ///
    /// It is `Some` only when the grant lists `integration`, the end user
    /// has no working connection to it, the grant chain is active, and the
    /// environment has a grant connect URL. A call to such an integration
    /// fails with the code `unknown_provider_config`. Show the page to the
    /// end user, then call again. See [`needs_connection`].
    ///
    /// # Errors
    ///
    /// [`Error::Unauthorized`] for a token that is not valid. A network
    /// failure to the remote is [`Error::Upstream`].
    async fn connect_link(&self, integration: &str) -> Result<Option<String>>;

    /// Reads the approval request `id` of this grant (ADR 0050). A pending
    /// request is read again until a person decides it, its time ends, or
    /// `wait` (at most 25 seconds) passes.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownApproval`] for a request of another grant and an
    /// unknown id, [`Error::Unauthorized`] for a token that is not valid. A
    /// network failure to the remote is [`Error::Upstream`].
    async fn approval(&self, id: Uuid, wait: Duration) -> Result<GrantApproval>;
}

/// Calls `integration` with `request`, and when a grant of the chain holds
/// the call, waits up to about `wait` for a person to approve it, then sends
/// the same call again (ADR 0050).
///
/// The wait reads the approval request with long polls of at most 25
/// seconds. The time is the sum of the polls, so a remote that answers
/// early can end the wait early. A call that a person approves goes through
/// once.
///
/// # Errors
///
/// [`Error::ApprovalPending`] when nobody decided in `wait` or the request
/// expired, [`Error::GrantRefused`] with
/// [`policy::GRANT_APPROVAL_DENIED`] when a person denied the call, and the
/// errors of [`ProviderCaller::call`] and [`ProviderCaller::approval`].
pub async fn call_when_approved(
    caller: &dyn ProviderCaller,
    integration: &str,
    request: ProxyRequest,
    wait: Duration,
) -> Result<ProxyResponse> {
    let budget = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX);
    let mut waited: u64 = 0;
    loop {
        let ticket = match caller.call(integration, request.clone()).await {
            Err(Error::ApprovalPending(ticket)) => ticket,
            other => return other,
        };
        loop {
            if waited >= budget {
                return Err(Error::ApprovalPending(ticket));
            }
            let step = (budget - waited).min(MAX_APPROVAL_POLL_MS);
            let seen = caller
                .approval(ticket.id, Duration::from_millis(step))
                .await?;
            match seen.status {
                ApprovalStatus::Approved => break,
                ApprovalStatus::Denied => {
                    return Err(Error::GrantRefused(policy::GRANT_APPROVAL_DENIED));
                }
                ApprovalStatus::Expired => return Err(Error::ApprovalPending(ticket)),
                // Another holder of the token used the approval first. Ask
                // again for this call.
                ApprovalStatus::Used => {
                    waited = waited.saturating_add(step.min(1_000));
                    break;
                }
                ApprovalStatus::Pending => waited = waited.saturating_add(step),
            }
        }
    }
}

/// Whether `error` from [`ProviderCaller::call`] can mean a missing
/// connection.
///
/// The grant check gives one code for a missing
/// integration and for a missing connection, so a caller cannot learn which
/// connections exist. Ask [`ProviderCaller::connect_link`] to tell them
/// apart.
#[must_use]
pub fn needs_connection(error: &Error) -> bool {
    matches!(error, Error::GrantRefused(_)) && error.code() == "unknown_provider_config"
}

/// A [`ProviderCaller`] for a [`SanMateo`] in the same process.
#[derive(Clone)]
pub struct GrantCaller {
    san: SanMateo,
    token: Secret,
}

impl GrantCaller {
    /// Makes a caller for the grant with `token`.
    #[must_use]
    pub const fn new(san: SanMateo, token: Secret) -> Self {
        Self { san, token }
    }
}

impl fmt::Debug for GrantCaller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrantCaller")
            .field("token", &self.token)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl ProviderCaller for GrantCaller {
    async fn call(&self, integration: &str, request: ProxyRequest) -> Result<ProxyResponse> {
        if request.base_url_override.is_some() {
            return Err(no_override());
        }
        self.san
            .grant_proxy(self.token.expose(), integration, request)
            .await
    }

    async fn narrow(&self, spec: NarrowSpec) -> Result<Arc<dyn ProviderCaller>> {
        let child = self.san.narrow_grant(self.token.expose(), spec).await?;
        Ok(Arc::new(Self::new(self.san.clone(), child.token)))
    }

    fn token(&self) -> &Secret {
        &self.token
    }

    async fn connect_link(&self, integration: &str) -> Result<Option<String>> {
        let view = self.san.grant_view(self.token.expose()).await?;
        Ok(view
            .integrations
            .into_iter()
            .find(|i| i.key == integration && !i.connected)
            .and_then(|i| i.connect_url))
    }

    async fn approval(&self, id: Uuid, wait: Duration) -> Result<GrantApproval> {
        let wait_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX);
        self.san
            .grant_approval(self.token.expose(), id, wait_ms)
            .await
    }
}

/// A [`ProviderCaller`] for a hosted San Mateo. It sends each call to
/// `<url>/grant/proxy/<integration><endpoint>` with the grant token.
///
/// With [`RemoteClient::with_dpop`], each request sends
/// `Authorization: DPoP` and a fresh DPoP proof of the key (ADR 0046).
#[derive(Clone)]
pub struct RemoteClient {
    base: String,
    token: Secret,
    transport: Arc<dyn HttpTransport>,
    dpop: Option<DpopKey>,
}

impl fmt::Debug for RemoteClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteClient")
            .field("base", &self.base)
            .field("token", &self.token)
            .field("dpop", &self.dpop)
            .finish_non_exhaustive()
    }
}

impl RemoteClient {
    /// Makes a client for the San Mateo API at `url`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `url` is not an `https` URL with a host, or
    /// has a user, a password, a query or a fragment.
    pub fn new(url: &str, token: Secret, transport: Arc<dyn HttpTransport>) -> Result<Self> {
        RemoteSettings {
            url: url.to_owned(),
            token_env: "TOKEN".to_owned(),
        }
        .validate()?;
        Ok(Self {
            base: url.trim_end_matches('/').to_owned(),
            token,
            transport,
            dpop: None,
        })
    }

    /// Sends each request with a DPoP proof of `key`, for a grant that
    /// requires DPoP. A grant narrowed through this client keeps the key.
    #[must_use]
    pub fn with_dpop(mut self, key: DpopKey) -> Self {
        self.dpop = Some(key);
        self
    }

    /// Makes a client from the `remote` settings. `get` reads the variable
    /// of the token, for example `|k| std::env::var(k).ok()`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] that names the variable when it is unset or empty,
    /// and the errors of [`RemoteClient::new`].
    pub fn from_settings(
        settings: &RemoteSettings,
        get: impl Fn(&str) -> Option<String>,
        transport: Arc<dyn HttpTransport>,
    ) -> Result<Self> {
        settings.validate()?;
        let token = get(&settings.token_env)
            .map(|t| t.trim().to_owned())
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                Error::Invalid(format!(
                    "san_mateo.remote: the variable {} is unset",
                    settings.token_env
                ))
            })?;
        Self::new(&settings.url, Secret::new(token), transport)
    }

    async fn send(&self, request: HttpRequest) -> Result<ProxyResponse> {
        let reply = self
            .transport
            .send(request)
            .await
            .map_err(|e| Error::Upstream(format!("san mateo remote: {e}")))?;
        let refusal = reply
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(ERROR_HEADER))
            .map(|(_, v)| v.clone());
        match refusal {
            Some(code) => Err(remote_error(reply.status, &code, &reply.body)),
            None => Ok(ProxyResponse {
                status: reply.status,
                headers: reply.headers,
                body: reply.body,
            }),
        }
    }

    /// Checks that `url` is below the proxy route of `integration`.
    ///
    /// The endpoint is untrusted text of an agent, and the request has the
    /// grant token. An HTTP client resolves `..` segments, also `%2e%2e`
    /// and `\`, before it sends. So this compares the path after the same
    /// parse, not the text.
    fn check_route(&self, integration: &str, url: &str) -> Result<()> {
        let path_of = |u: &str| url::Url::parse(u).map(|u| u.path().to_owned());
        let inside = path_of(&self.base)
            .and_then(|base| Ok((base, path_of(url)?)))
            .is_ok_and(|(base, path)| {
                let base = base.trim_end_matches('/');
                path.starts_with(&format!("{base}/grant/proxy/{integration}/"))
            });
        if inside {
            Ok(())
        } else {
            Err(Error::Invalid(
                "the endpoint must stay below its integration".to_owned(),
            ))
        }
    }

    /// The headers that present the grant token for one request:
    /// `Authorization: Bearer`, or `Authorization: DPoP` and a proof.
    fn auth(&self, method: &str, url: &str) -> Result<Vec<(String, String)>> {
        let token = self.token.expose();
        Ok(match &self.dpop {
            None => vec![("authorization".to_owned(), format!("Bearer {token}"))],
            Some(key) => vec![
                ("authorization".to_owned(), format!("DPoP {token}")),
                (
                    DPOP_HEADER.to_ascii_lowercase(),
                    key.proof(method, url, token)?,
                ),
            ],
        })
    }
}

#[async_trait]
impl ProviderCaller for RemoteClient {
    async fn call(&self, integration: &str, request: ProxyRequest) -> Result<ProxyResponse> {
        if request.base_url_override.is_some() {
            return Err(no_override());
        }
        if !is_key(integration) {
            return Err(Error::Invalid(
                "the integration key must be 1 to 100 of A-Z a-z 0-9 . _ -".to_owned(),
            ));
        }
        if !request.endpoint.starts_with('/') || request.endpoint.starts_with("//") {
            return Err(Error::Invalid(
                "the endpoint must be a path that starts with one /".to_owned(),
            ));
        }
        let url = crate::proxy::add_query(
            &format!(
                "{}/grant/proxy/{integration}{}",
                self.base, request.endpoint
            ),
            &request.params,
        )?;
        self.check_route(integration, &url)?;
        let method = request.method.to_ascii_uppercase();
        let mut headers = self.auth(&method, &url)?;
        for (k, v) in request.headers {
            let k = k.to_ascii_lowercase();
            if k == "content-type" {
                headers.push((k, v));
            } else {
                headers.push((format!("{FORWARD_PREFIX}{k}"), v));
            }
        }
        if request.retries > 0 {
            headers.push(("retries".to_owned(), request.retries.to_string()));
        }
        if !request.retry_on.is_empty() {
            let list: Vec<String> = request.retry_on.iter().map(u16::to_string).collect();
            headers.push(("retry-on".to_owned(), list.join(",")));
        }
        headers.extend(request.purpose.headers());
        self.send(HttpRequest {
            method,
            url,
            headers,
            body: request.body,
        })
        .await
    }

    async fn narrow(&self, spec: NarrowSpec) -> Result<Arc<dyn ProviderCaller>> {
        #[derive(Deserialize)]
        struct Created {
            data: CreatedData,
        }
        #[derive(Deserialize)]
        struct CreatedData {
            token: String,
        }
        let body = serde_json::json!({
            "display_name": spec.display_name,
            "integrations": spec.integrations,
            "expires_in_ms": spec.expires_in_ms,
            "max_uses": spec.max_uses,
            "require_purpose": spec.require_purpose,
            "approval": spec.approval,
            "require_dpop": spec.require_dpop,
            "dpop_jkt": spec.dpop_jkt,
        });
        let url = format!("{}/grants/narrow", self.base);
        let mut headers = self.auth("POST", &url)?;
        headers.push(("content-type".to_owned(), "application/json".to_owned()));
        let reply = self
            .send(HttpRequest {
                method: "POST".to_owned(),
                url,
                headers,
                body: body.to_string().into_bytes(),
            })
            .await?;
        if reply.status != 200 {
            return Err(Error::Upstream(format!(
                "san mateo remote: /grants/narrow gave {}",
                reply.status
            )));
        }
        let created: Created = reply.json()?;
        Ok(Arc::new(Self {
            base: self.base.clone(),
            token: Secret::new(created.data.token),
            transport: self.transport.clone(),
            dpop: self.dpop.clone(),
        }))
    }

    fn token(&self) -> &Secret {
        &self.token
    }

    async fn connect_link(&self, integration: &str) -> Result<Option<String>> {
        #[derive(Deserialize)]
        struct View {
            data: ViewData,
        }
        #[derive(Deserialize)]
        struct ViewData {
            #[serde(default)]
            integrations: Vec<ViewIntegration>,
        }
        #[derive(Deserialize)]
        struct ViewIntegration {
            key: String,
            connected: bool,
            connect_url: Option<String>,
        }
        let url = format!("{}/grant", self.base);
        let reply = self
            .send(HttpRequest {
                method: "GET".to_owned(),
                headers: self.auth("GET", &url)?,
                url,
                body: Vec::new(),
            })
            .await?;
        if reply.status != 200 {
            return Err(Error::Upstream(format!(
                "san mateo remote: /grant gave {}",
                reply.status
            )));
        }
        let view: View = reply.json()?;
        Ok(view
            .data
            .integrations
            .into_iter()
            .find(|i| i.key == integration && !i.connected)
            .and_then(|i| i.connect_url))
    }

    async fn approval(&self, id: Uuid, wait: Duration) -> Result<GrantApproval> {
        let wait_ms = u64::try_from(wait.as_millis())
            .unwrap_or(u64::MAX)
            .min(MAX_APPROVAL_POLL_MS);
        let url = format!("{}/grant/approvals/{id}?wait_ms={wait_ms}", self.base);
        let reply = self
            .send(HttpRequest {
                method: "GET".to_owned(),
                headers: self.auth("GET", &url)?,
                url,
                body: Vec::new(),
            })
            .await?;
        let bad = || {
            Error::Upstream(format!(
                "san mateo remote: /grant/approvals gave {}",
                reply.status
            ))
        };
        if reply.status != 200 {
            return Err(bad());
        }
        let body: serde_json::Value = reply.json()?;
        GrantApproval::from_json(&body["data"]).ok_or_else(bad)
    }
}

fn no_override() -> Error {
    Error::Invalid("a grant call cannot set Base-Url-Override".to_owned())
}

fn is_key(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The [`Error::Provider`] of a remote San Mateo.
///
/// The body has the provider status only when the provider gave one. An
/// older server never sends it. Then the error has no status, and
/// [`Error::is_retryable`] is `true`.
fn remote_provider_error(code: &'static str, error: &serde_json::Value, message: &str) -> Error {
    Error::Provider {
        code,
        status: error["upstream_status"]
            .as_u64()
            .and_then(|s| u16::try_from(s).ok()),
        message: bare_message(message, &format!("provider error ({code}): ")),
    }
}

/// The message with no `prefix`. The remote sends the text of its [`Error`],
/// and the [`Error`] made here adds the same prefix again.
fn bare_message(message: &str, prefix: &str) -> String {
    message.strip_prefix(prefix).unwrap_or(message).to_owned()
}

/// Makes the [`Error`] of a refusal from a remote San Mateo. The kinds that
/// an agent acts on come back as the same variant as from a local caller.
/// An internal fault of the remote is an [`Error::Upstream`].
///
/// Clone class "error code table": this is the inverse of [`Error::code`].
/// Change both. The test `remote_codes_match_the_code_table` fails when they
/// drift.
fn remote_error(status: u16, code: &str, body: &[u8]) -> Error {
    let body = serde_json::from_slice::<serde_json::Value>(body).unwrap_or_default();
    let message = body["error"]["message"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    match code {
        "approval_pending" => ApprovalTicket::from_json(&body["error"]["approval"]).map_or_else(
            || {
                Error::Upstream(format!(
                    "san mateo remote: {status} approval_pending with no ticket"
                ))
            },
            |ticket| Error::ApprovalPending(Box::new(ticket)),
        ),
        "approval_denied" => Error::GrantRefused(policy::GRANT_APPROVAL_DENIED),
        "unknown_approval" => Error::UnknownApproval(message),
        "grant_revoked" => Error::GrantRefused(policy::GRANT_REVOKED),
        "grant_expired" => Error::GrantRefused(policy::GRANT_EXPIRED),
        "grant_read_only" => Error::GrantRefused(policy::GRANT_READ_ONLY),
        "grant_exhausted" => Error::GrantRefused(policy::GRANT_EXHAUSTED),
        "grant_no_purpose" => Error::GrantRefused(policy::GRANT_NO_PURPOSE),
        "dpop_required" => Error::DpopRefused(policy::SENDER_NEEDS_DPOP),
        "invalid_dpop_proof" => Error::DpopRefused(policy::SENDER_BAD_PROOF),
        "dpop_wrong_key" => Error::DpopRefused(policy::SENDER_WRONG_KEY),
        "dpop_not_required" => Error::DpopRefused(policy::SENDER_NOT_BOUND),
        "grant_policy_denied" => Error::GrantRefused(policy::GRANT_POLICY_DENIED),
        "grant_policy_unavailable" => Error::GrantRefused(policy::GRANT_POLICY_UNAVAILABLE),
        "grant_method" => Error::GrantRefused(policy::GRANT_METHOD),
        "grant_path" => Error::GrantRefused(policy::GRANT_PATH),
        "grant_tool" => Error::GrantRefused(policy::GRANT_TOOL),
        "grant_rate_limited" => Error::GrantRefused(policy::GRANT_RATE_LIMITED),
        // The proxy gives this code for a missing integration and for
        // another end user, and a grant call gets only this code.
        "unknown_provider_config" => Error::GrantRefused(policy::GRANT_NO_INTEGRATION),
        "unknown_grant" => Error::UnknownGrant(message),
        "unauthorized" => Error::Unauthorized(message),
        "forbidden_host" => Error::ForbiddenHost(message),
        "connection_refresh_exhausted" => Error::RefreshExhausted,
        "connection_refresh_backoff" => Error::RefreshCooldown,
        "upstream_body_too_large" => Error::UpstreamTooLarge,
        "invalid_body" | "missing_field" => Error::Invalid(message),
        "invalid_template" => Error::Template(bare_message(&message, "template error: ")),
        "authorization_denied" => {
            remote_provider_error("authorization_denied", &body["error"], &message)
        }
        "authorization_failed" => {
            remote_provider_error("authorization_failed", &body["error"], &message)
        }
        "connection_test_failed" => {
            remote_provider_error("connection_test_failed", &body["error"], &message)
        }
        "discovery_failed" => remote_provider_error("discovery_failed", &body["error"], &message),
        "client_registration_failed" => {
            remote_provider_error("client_registration_failed", &body["error"], &message)
        }
        "mcp_request_failed" => {
            remote_provider_error("mcp_request_failed", &body["error"], &message)
        }
        "refresh_failed" => remote_provider_error("refresh_failed", &body["error"], &message),
        "request_token_failed" => {
            remote_provider_error("request_token_failed", &body["error"], &message)
        }
        "token_exchange_failed" => {
            remote_provider_error("token_exchange_failed", &body["error"], &message)
        }
        other => Error::Upstream(format!("san mateo remote: {status} {other}: {message}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every kind of [`Error`], with each code that it gives. A new kind does
    /// not compile in `kind_has_a_case` until it has a case here too.
    fn every_error() -> Vec<Error> {
        let m = || "m".to_owned();
        let provider = |code| Error::Provider {
            code,
            status: Some(500),
            message: m(),
        };
        vec![
            Error::Unauthorized(m()),
            Error::InvalidConnectSession,
            Error::InvalidOAuthState,
            Error::UnknownProvider(m()),
            Error::UnknownIntegration(m()),
            Error::UnknownConnection(m()),
            Error::AmbiguousConnection(m()),
            Error::UnknownApiKey(m()),
            Error::UnknownGrant(m()),
            Error::UnknownSignIn(m()),
            Error::GrantRefused(policy::GRANT_REVOKED),
            Error::GrantRefused(policy::GRANT_EXPIRED),
            Error::GrantRefused(policy::GRANT_OTHER_END_USER),
            Error::GrantRefused(policy::GRANT_NO_INTEGRATION),
            Error::GrantRefused(policy::GRANT_READ_ONLY),
            Error::GrantRefused(policy::GRANT_EXHAUSTED),
            Error::GrantRefused(policy::GRANT_NO_PURPOSE),
            Error::DpopRefused(policy::SENDER_NEEDS_DPOP),
            Error::DpopRefused(policy::SENDER_BAD_PROOF),
            Error::DpopRefused(policy::SENDER_WRONG_KEY),
            Error::DpopRefused(policy::SENDER_NOT_BOUND),
            Error::GrantRefused(policy::GRANT_POLICY_DENIED),
            Error::GrantRefused(policy::GRANT_POLICY_UNAVAILABLE),
            Error::GrantRefused(policy::GRANT_METHOD),
            Error::GrantRefused(policy::GRANT_PATH),
            Error::GrantRefused(policy::GRANT_TOOL),
            Error::GrantRefused(policy::GRANT_RATE_LIMITED),
            Error::GrantRefused(policy::GRANT_APPROVAL_DENIED),
            Error::ApprovalPending(Box::new(ApprovalTicket {
                id: Uuid::from_u128(1),
                grant_id: Uuid::from_u128(2),
                expires_at: chrono::DateTime::from_timestamp_millis(1_700_000_000_123)
                    .unwrap_or_default(),
                approval_url: Some("https://app.example/approve?approval_id=1".to_owned()),
            })),
            Error::UnknownApproval(m()),
            Error::Forbidden(m()),
            Error::WebhookRejected,
            Error::Invalid(m()),
            Error::MissingField(m()),
            Error::UnsupportedAuthMode(m()),
            Error::IntegrationNotAllowed(m()),
            Error::Template(m()),
            Error::ForbiddenHost(m()),
            Error::Conflict(m()),
            provider("authorization_denied"),
            provider("authorization_failed"),
            provider("discovery_failed"),
            provider("client_registration_failed"),
            provider("mcp_request_failed"),
            provider("connection_test_failed"),
            provider("refresh_failed"),
            provider("request_token_failed"),
            provider("token_exchange_failed"),
            Error::RefreshExhausted,
            Error::RefreshCooldown,
            Error::Upstream(m()),
            Error::UpstreamTooLarge,
            Error::UnknownFunction(m()),
            Error::Function(m()),
            Error::Crypto,
            Error::Store(m()),
            Error::Internal(m()),
        ]
    }

    /// Has no wildcard arm, so a new kind of [`Error`] stops the build of
    /// the tests until `every_error` and `REMOTE_CODES` have it.
    const fn kind_has_a_case(e: &Error) -> bool {
        match e {
            Error::Unauthorized(_)
            | Error::InvalidConnectSession
            | Error::InvalidOAuthState
            | Error::UnknownProvider(_)
            | Error::UnknownIntegration(_)
            | Error::UnknownConnection(_)
            | Error::AmbiguousConnection(_)
            | Error::UnknownApiKey(_)
            | Error::UnknownGrant(_)
            | Error::UnknownSignIn(_)
            | Error::GrantRefused(_)
            | Error::ApprovalPending(_)
            | Error::UnknownApproval(_)
            | Error::DpopRefused(_)
            | Error::Forbidden(_)
            | Error::WebhookRejected
            | Error::Invalid(_)
            | Error::MissingField(_)
            | Error::UnsupportedAuthMode(_)
            | Error::IntegrationNotAllowed(_)
            | Error::Template(_)
            | Error::ForbiddenHost(_)
            | Error::Conflict(_)
            | Error::Provider { .. }
            | Error::RefreshExhausted
            | Error::RefreshCooldown
            | Error::Upstream(_)
            | Error::UpstreamTooLarge
            | Error::UnknownFunction(_)
            | Error::Function(_)
            | Error::Crypto
            | Error::Store(_)
            | Error::Internal(_) => true,
        }
    }

    /// The codes that a remote caller keeps: the code of a local [`Error`]
    /// and the code of the [`Error`] that `remote_error` makes from it. A
    /// code that is not here becomes `upstream_error`. Clone class "error
    /// code table": a change to `Error::code` or to `remote_error` changes
    /// this table too. The codes with no row are the internal faults of the
    /// remote and the codes that no grant route gives.
    const REMOTE_CODES: &[(&str, &str)] = &[
        ("unauthorized", "unauthorized"),
        ("unknown_provider_config", "unknown_provider_config"),
        ("unknown_grant", "unknown_grant"),
        ("grant_revoked", "grant_revoked"),
        ("grant_expired", "grant_expired"),
        ("grant_read_only", "grant_read_only"),
        ("grant_exhausted", "grant_exhausted"),
        ("grant_no_purpose", "grant_no_purpose"),
        ("dpop_required", "dpop_required"),
        ("invalid_dpop_proof", "invalid_dpop_proof"),
        ("dpop_wrong_key", "dpop_wrong_key"),
        ("dpop_not_required", "dpop_not_required"),
        ("grant_policy_denied", "grant_policy_denied"),
        ("grant_policy_unavailable", "grant_policy_unavailable"),
        ("grant_method", "grant_method"),
        ("grant_path", "grant_path"),
        ("grant_tool", "grant_tool"),
        ("grant_rate_limited", "grant_rate_limited"),
        ("approval_denied", "approval_denied"),
        ("approval_pending", "approval_pending"),
        ("unknown_approval", "unknown_approval"),
        ("invalid_body", "invalid_body"),
        ("missing_field", "invalid_body"),
        ("invalid_template", "invalid_template"),
        ("forbidden_host", "forbidden_host"),
        ("authorization_denied", "authorization_denied"),
        ("authorization_failed", "authorization_failed"),
        ("discovery_failed", "discovery_failed"),
        ("client_registration_failed", "client_registration_failed"),
        ("mcp_request_failed", "mcp_request_failed"),
        ("connection_test_failed", "connection_test_failed"),
        ("refresh_failed", "refresh_failed"),
        ("request_token_failed", "request_token_failed"),
        ("token_exchange_failed", "token_exchange_failed"),
        (
            "connection_refresh_exhausted",
            "connection_refresh_exhausted",
        ),
        ("connection_refresh_backoff", "connection_refresh_backoff"),
        ("upstream_error", "upstream_error"),
        ("upstream_body_too_large", "upstream_body_too_large"),
    ];

    fn remote_of(e: &Error) -> Error {
        let body = e.body_json().to_string();
        remote_error(e.status(), e.code(), body.as_bytes())
    }

    #[test]
    fn a_remote_held_call_keeps_its_ticket() {
        let local = every_error()
            .into_iter()
            .find(|e| matches!(e, Error::ApprovalPending(_)))
            .unwrap_or_else(|| Error::Internal("no case".to_owned()));
        assert_eq!(remote_of(&local), local);
        let bare = remote_error(
            403,
            "approval_pending",
            br#"{"error":{"code":"approval_pending"}}"#,
        );
        assert!(matches!(bare, Error::Upstream(_)), "{bare:?}");
    }

    #[test]
    fn a_remote_provider_error_keeps_its_status_and_message() {
        for status in [None, Some(400), Some(429), Some(503)] {
            let local = Error::Provider {
                code: "refresh_failed",
                status,
                message: "invalid_grant".to_owned(),
            };
            assert_eq!(remote_of(&local), local);
        }
        let local = Error::Template("missing value: subdomain".to_owned());
        assert_eq!(remote_of(&local), local);
    }

    /// An older server sends no `upstream_status`. A status that does not
    /// fit is ignored.
    #[test]
    fn a_remote_provider_error_with_no_status_is_retryable() {
        for extra in [
            "",
            r#","upstream_status":70000"#,
            r#","upstream_status":"x""#,
        ] {
            let body = format!(r#"{{"error":{{"code":"refresh_failed","message":"m"{extra}}}}}"#);
            let e = remote_error(502, "refresh_failed", body.as_bytes());
            assert_eq!(
                e,
                Error::Provider {
                    code: "refresh_failed",
                    status: None,
                    message: "m".to_owned(),
                }
            );
            assert!(e.is_retryable());
        }
    }

    #[test]
    fn remote_codes_match_the_code_table() {
        for e in every_error() {
            assert!(kind_has_a_case(&e));
            let r = remote_of(&e);
            match REMOTE_CODES.iter().find(|(local, _)| *local == e.code()) {
                Some((_, remote)) => {
                    assert_eq!(r.code(), *remote, "{e:?}");
                    assert_eq!(r.status(), e.status(), "{e:?}");
                    assert_eq!(r.is_retryable(), e.is_retryable(), "{e:?}");
                }
                None => {
                    assert!(
                        matches!(r, Error::Upstream(ref m) if m.contains(e.code())),
                        "{e:?} gave {r:?}; add a row to REMOTE_CODES"
                    );
                }
            }
        }
    }

    #[test]
    fn each_remote_code_row_has_a_local_error() {
        let local: Vec<&str> = every_error().iter().map(Error::code).collect();
        for (code, _) in REMOTE_CODES {
            assert!(local.contains(code), "{code} is not a code of Error");
        }
    }

    #[test]
    fn a_remote_body_that_is_not_json_keeps_the_status_and_code() {
        let e = remote_error(500, "server_error", b"not json");
        assert!(matches!(e, Error::Upstream(ref m) if m.contains("500 server_error")));
    }
}
