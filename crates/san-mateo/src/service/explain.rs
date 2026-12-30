//! Proxy explain: what a proxy call would send, with no send. See ADR 0034.
//!
//! The explain uses the same URL, header and SSRF rules as
//! [`SanMateo::proxy`]. It does not refresh a token, it does not write the
//! read time and it does not call the provider. Credential values never go
//! into the explain: each place where a credential goes shows [`REDACTED`].

use serde::Serialize;
use serde_json::Value;

use super::SanMateo;
use super::connections::{RefreshMode, refreshable};
use crate::credentials::Credentials;
use crate::error::{Error, Result};
use crate::model::ConnectionKey;
use crate::policy;
use crate::provider::Provider;
use crate::proxy::{self as px, ProxyRequest};

/// The text that the explain shows in place of a credential value.
pub const REDACTED: &str = "REDACTED";

/// The origin of a header that the proxy sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum HeaderSource {
    /// A `proxy.headers` template of the provider.
    Provider,
    /// The auth header of the credentials.
    Auth,
    /// A header of the caller.
    Caller,
}

/// One header that the proxy sends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExplainedHeader {
    /// The header name, in lower case.
    pub name: String,
    /// The value. A value that holds a credential is [`REDACTED`]. An auth
    /// header keeps its scheme, for example `Bearer REDACTED`.
    pub value: String,
    /// The origin of the header.
    pub source: HeaderSource,
}

/// Why the proxy refuses the call before a send.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExplainRefusal {
    /// The error code that the proxy call gives, for example
    /// `forbidden_host`.
    pub code: String,
    /// The error message that the proxy call gives.
    pub message: String,
}

impl ExplainRefusal {
    fn of(e: &Error) -> Self {
        Self {
            code: e.code().to_owned(),
            message: e.to_string(),
        }
    }
}

/// What a proxy call would send. See [`SanMateo::explain_proxy`].
#[allow(clippy::struct_excessive_bools)] // One field for each proxy decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProxyExplain {
    /// The HTTP method, in upper case.
    pub method: String,
    /// The upstream URL. Credential values in it are [`REDACTED`]. `None`
    /// when the proxy cannot make a URL.
    pub url: Option<String>,
    /// The upstream host, with no redaction: the SSRF check is about this
    /// host. `None` when the proxy cannot make a URL.
    pub host: Option<String>,
    /// `true` when the proxy sends the call.
    pub allowed: bool,
    /// Why the proxy refuses the call. `None` when `allowed`.
    pub refusal: Option<ExplainRefusal>,
    /// The headers of the send, after the merge and the hop-by-hop rule.
    pub headers: Vec<ExplainedHeader>,
    /// The request signature that the proxy adds at the send: `oauth1`.
    pub signature: Option<&'static str>,
    /// `true` when the proxy refreshes the token before the send. `false`
    /// when a refresh is due but cannot start after a failed refresh.
    pub refresh_first: bool,
    /// `true` when the proxy refreshes the token and sends again after a
    /// 401 reply. `false` when a refresh cannot start after a failed refresh.
    pub refresh_on_401: bool,
    /// `true` for a method that the proxy can send again after a 5xx or a
    /// network error.
    pub idempotent: bool,
    /// The most sends for this call (`retries` plus one, at most
    /// [`policy::MAX_ATTEMPTS`]).
    pub max_attempts: u32,
    /// The statuses for which the caller opts in to a retry.
    pub retry_on: Vec<u16>,
    /// The size of the request body.
    pub body_bytes: usize,
}

impl SanMateo {
    /// Explains a proxy call: the upstream URL, the headers and their
    /// origin, the SSRF verdict, the refresh and the retry plan.
    ///
    /// It does not send the call, refresh the token or write the read time.
    /// Credential values, the integration client and the connection config
    /// are [`REDACTED`]. Metadata stays in the clear.
    ///
    /// # Errors
    ///
    /// [`crate::Error::UnknownConnection`], store and decryption errors. A
    /// call that the proxy refuses (for example
    /// [`crate::Error::ForbiddenHost`] or [`crate::Error::RefreshCooldown`])
    /// is not an error: the explain has `allowed: false` and the refusal.
    pub async fn explain_proxy(
        &self,
        env: &str,
        key: &ConnectionKey,
        request: &ProxyRequest,
    ) -> Result<ProxyExplain> {
        let row = self.connection_row(env, key).await?;
        let creds = self.open_credentials(&row)?;
        let refresh_due = self.needs_refresh(&row, &creds, RefreshMode::IfExpired)?;
        // The refresh after a 401 has the same gate: only a forced refresh
        // skips it.
        let gate = self.check_refresh_gate(&row, RefreshMode::IfExpired);
        let gate_open = gate.is_ok();
        // As in `get_connection`: a closed gate refuses the call only when
        // the current token is not good for it.
        let token_refusal = gate
            .err()
            .filter(|_| refresh_due && !self.still_valid(&creds));
        let conn = Self::to_connection(row, creds);
        let provider = self.catalog().require(&conn.provider)?;
        let (client_id, client_secret) = self.proxy_client(env, key, &conn, &provider).await?;
        let client = (
            client_id.as_deref(),
            client_secret.as_ref().map(crate::secret::Secret::expose),
        );
        let (host, call_refusal) = match self.prepare(&conn, &provider, request, client) {
            Ok(real) => (px::host_of(&real.url), None),
            Err(e) => (upstream_host(&provider, request), Some(e)),
        };
        // The proxy reads the token before it makes the request.
        let refusal = token_refusal
            .or(call_refusal)
            .map(|e| ExplainRefusal::of(&e));
        let masked = masked_vars(&conn, &provider, client);
        Ok(ProxyExplain {
            method: request.method.to_ascii_uppercase(),
            url: shown_url(&provider, request, &masked),
            host,
            allowed: refusal.is_none(),
            refusal,
            headers: shown_headers(&conn.credentials, &provider, request, &masked),
            signature: if matches!(conn.credentials, Credentials::OAuth1(_)) {
                Some("oauth1")
            } else {
                crate::aws::signing(&provider).map(|_| "aws-sigv4")
            },
            refresh_first: refresh_due && gate_open,
            refresh_on_401: gate_open && refreshable(&conn.credentials),
            idempotent: px::is_idempotent(&request.method),
            max_attempts: request.retries.saturating_add(1).min(policy::MAX_ATTEMPTS),
            retry_on: request.retry_on.clone(),
            body_bytes: request.body.len(),
        })
    }
}

/// Returns the host of the URL that the proxy would make, with no check.
fn upstream_host(provider: &Provider, request: &ProxyRequest) -> Option<String> {
    let base = request
        .base_url_override
        .clone()
        .or_else(|| provider.base_url().map(str::to_owned))?;
    px::host_of(&px::join_url(&base, &request.endpoint).ok()?)
}

/// Replaces each scalar value that is not empty with [`REDACTED`]. An empty
/// or null value stays, so that a template skips it as the proxy does.
fn mask(v: Value) -> Value {
    match v {
        Value::String(s) if s.is_empty() => Value::String(s),
        Value::String(_) | Value::Number(_) | Value::Bool(_) => Value::String(REDACTED.to_owned()),
        Value::Array(a) => Value::Array(a.into_iter().map(mask).collect()),
        Value::Object(m) => Value::Object(m.into_iter().map(|(k, v)| (k, mask(v))).collect()),
        Value::Null => Value::Null,
    }
}

/// The template values of the proxy, with each value masked but the
/// metadata.
fn masked_vars(
    conn: &super::Connection,
    provider: &Provider,
    client: (Option<&str>, Option<&str>),
) -> Value {
    if !px::reads_vars(provider) {
        return Value::Null;
    }
    let mut vars = mask(SanMateo::vars_for(
        &conn.credentials,
        &conn.connection_config,
        &serde_json::Map::new(),
    ));
    let hide = |v: Option<&str>| v.filter(|s| !s.is_empty()).map(|_| REDACTED);
    crate::credentials::add_client_vars(&mut vars, hide(client.0), hide(client.1));
    if let Credentials::AtprotoOAuth2(c) = &conn.credentials {
        // Public values: the server is the host of the call.
        vars["credentials"]["pds_url"] = c.pds_url.clone().into();
        vars["credentials"]["did"] = c.did.as_str().into();
    }
    if let Value::Object(m) = &mut vars {
        m.insert("metadata".to_owned(), Value::Object(conn.metadata.clone()));
    }
    vars
}

/// Returns `true` when a template reads a value other than metadata.
fn reads_secret(template: &str) -> bool {
    crate::template::has_placeholders(template)
        && crate::template::paths(template).map_or(true, |paths| {
            paths.iter().any(|p| !p.starts_with("metadata."))
        })
}

/// The upstream URL with the masked values.
fn shown_url(provider: &Provider, request: &ProxyRequest, masked: &Value) -> Option<String> {
    let base = match &request.base_url_override {
        Some(b) => b.clone(),
        None => crate::template::render_url(provider.base_url()?, masked).ok()?,
    };
    let mut query = px::provider_query(provider, masked).ok()?;
    query.extend(request.params.iter().cloned());
    px::add_query(&px::join_url(&base, &request.endpoint).ok()?, &query).ok()
}

/// The headers of the send with their origin. Credential values are
/// redacted.
fn shown_headers(
    creds: &Credentials,
    provider: &Provider,
    request: &ProxyRequest,
    masked: &Value,
) -> Vec<ExplainedHeader> {
    let templates = provider.proxy.as_ref().map(|p| &p.headers);
    let from_provider: Vec<(String, String)> = px::provider_headers(provider, masked)
        .unwrap_or_default()
        .into_iter()
        .map(|(name, value)| {
            let secret = templates
                .and_then(|t| t.iter().find(|(k, _)| k.eq_ignore_ascii_case(&name)))
                .is_none_or(|(_, t)| reads_secret(t));
            (name, if secret { REDACTED.to_owned() } else { value })
        })
        .collect();
    let mut auth: Vec<(String, String)> = px::auth_headers(creds, provider)
        .into_iter()
        .map(|(name, value)| {
            let shown = value
                .split_once(' ')
                .map_or_else(|| REDACTED.to_owned(), |(s, _)| format!("{s} {REDACTED}"));
            (name, shown)
        })
        .collect();
    let mut caller = request.headers.clone();
    if matches!(creds, Credentials::AtprotoOAuth2(_)) {
        // The proof of the proxy replaces a header of the caller.
        caller.retain(|(name, _)| !name.eq_ignore_ascii_case(crate::dpop::DPOP_HEADER));
        auth.push(("dpop".to_owned(), REDACTED.to_owned()));
    }
    let has = |list: &[(String, String)], name: &str| {
        list.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
    };
    let merged = px::strip_hop_by_hop(px::merge_headers(
        px::merge_headers(from_provider, auth.clone()),
        caller.clone(),
    ));
    merged
        .into_iter()
        .map(|(name, value)| {
            let source = if has(&caller, &name) {
                HeaderSource::Caller
            } else if has(&auth, &name) {
                HeaderSource::Auth
            } else {
                HeaderSource::Provider
            };
            ExplainedHeader {
                name,
                value,
                source,
            }
        })
        .collect()
}
