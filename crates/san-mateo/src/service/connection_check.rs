//! The check of a stored connection: does the provider still accept its
//! credentials? See ADR 0062.
//!
//! It sends the `proxy.verification` call of the catalog, the same call that
//! checks the credentials when a person connects. The health report (ADR
//! 0033) reads only the refresh state, so an API key that somebody revoked
//! looks healthy there.

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Map, Value};

use super::connections::{RefreshMode, refreshable};
use super::{Connection, SanMateo};
use crate::credentials::Credentials;
use crate::error::{Error, Result};
use crate::model::ConnectionKey;
use crate::policy;
use crate::provider::{AuthMode, Provider, Verification};
use crate::proxy as px;
use crate::template;
use crate::transport::HttpRequest;

/// What a provider says about the credentials of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CredentialVerdict {
    /// A call got a 2xx reply.
    Accepted,
    /// Each call got 401. The end user must connect again.
    Rejected,
    /// Each call got 401 or 403, and at least one got 403. Some providers
    /// refuse a dead key with 403, and some a key with too few permissions.
    Forbidden,
    /// A call got another status or no reply, and no call got 2xx. The
    /// check tells nothing about the credentials.
    Unknown,
    /// The catalog has no check that San Mateo can send for this
    /// connection. No call went out.
    Unsupported,
}

impl CredentialVerdict {
    /// The verdict of a `policy::CHECK_*` value.
    const fn of(code: u8) -> Self {
        match code {
            policy::CHECK_UNSUPPORTED => Self::Unsupported,
            policy::CHECK_REJECTED => Self::Rejected,
            policy::CHECK_FORBIDDEN => Self::Forbidden,
            policy::CHECK_ACCEPTED => Self::Accepted,
            _ => Self::Unknown,
        }
    }

    /// The step that the verdict asks for: `reconnect` (make a reconnect
    /// session), `review` (look at the key in the provider), `retry` (check
    /// again later) or `none`.
    #[must_use]
    pub const fn next_step(self) -> &'static str {
        match self {
            Self::Accepted | Self::Unsupported => "none",
            Self::Rejected => "reconnect",
            Self::Forbidden => "review",
            Self::Unknown => "retry",
        }
    }
}

/// One call of a check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckCall {
    /// The HTTP method.
    pub method: String,
    /// The endpoint as the catalog has it. A placeholder stays as it is,
    /// because its value can be a credential.
    pub endpoint: String,
    /// The HTTP status, or `None` when the provider gave no reply.
    pub status: Option<u16>,
}

/// The result of [`SanMateo::check_connection`]. It holds no credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionCheck {
    /// The time of the check.
    pub checked_at: DateTime<Utc>,
    /// The provider name.
    pub provider: String,
    /// What the provider says.
    pub verdict: CredentialVerdict,
    /// The calls, in order. The check stops at the first 2xx reply.
    pub calls: Vec<CheckCall>,
}

/// The check of a provider, and the template of its base URL. `None` when
/// the catalog has no check.
pub(super) fn verification_of(provider: &Provider) -> Option<(&Verification, &str)> {
    let check = provider.proxy.as_ref()?.verification.as_ref()?;
    if check.endpoints.is_empty() {
        return None;
    }
    let base = check
        .base_url_override
        .as_deref()
        .or_else(|| provider.base_url())?;
    Some((check, base))
}

/// Returns `true` when the proxy signs each call with AWS Signature V4 or a
/// `DPoP` proof. A check has no such signature, so the provider would refuse
/// credentials that are good.
fn signs_each_call(provider: &Provider) -> bool {
    provider.auth_mode == AuthMode::AtprotoOAuth2 || crate::aws::signing(provider).is_some()
}

/// Returns `true` for a 2xx status.
const fn accepted(status: u16) -> bool {
    policy::check_verdict(policy::CHECK_UNSUPPORTED, status) == policy::CHECK_ACCEPTED
}

impl SanMateo {
    /// Makes the request of one check endpoint, with the host rules of the
    /// proxy. `vars` are the template values of the connection.
    fn verification_request(
        &self,
        provider: &Provider,
        (check, base): (&Verification, &str),
        endpoint: &str,
        credentials: &Credentials,
        vars: &Value,
    ) -> Result<HttpRequest> {
        let base = template::render_url(base, vars)?;
        let endpoint = template::render_url(endpoint, vars)?;
        let url = px::add_query(
            &px::join_url(&base, &endpoint)?,
            &px::provider_query(provider, vars)?,
        )?;
        px::check_upstream(&url, None, false, &self.inner.config.proxy)?;
        let mut req = HttpRequest::new(&check.method, url);
        req.headers = px::merge_headers(
            px::merge_headers(
                px::auth_headers(credentials, provider),
                px::provider_headers(provider, vars)?,
            ),
            check
                .headers
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
                .collect(),
        );
        if let Some(data) = &check.data {
            let body = serde_json::to_vec(data)
                .map_err(|e| Error::Internal(format!("verification data: {e}")))?;
            if req.header_value("content-type").is_none() {
                req = req.header("content-type", "application/json");
            }
            req = req.body(body);
        }
        Ok(req)
    }

    /// Sends the check calls of a provider, in order, up to the first 2xx
    /// reply. `consumer` is the integration client that signs an `OAUTH1`
    /// call. With no check in the catalog, it sends nothing.
    pub(super) async fn send_verification(
        &self,
        provider: &Provider,
        credentials: &Credentials,
        vars: &Value,
        consumer: (Option<&str>, Option<&str>),
    ) -> Result<Vec<CheckCall>> {
        let mut calls = Vec::new();
        let Some(check) = verification_of(provider) else {
            return Ok(calls);
        };
        for endpoint in &check.0.endpoints {
            let request =
                self.verification_request(provider, check, endpoint, credentials, vars)?;
            let request = self.oauth1_sign(provider, credentials, consumer, request)?;
            let reply = self.inner.transport.send(request).await;
            let status = reply.ok().map(|r| r.status);
            calls.push(CheckCall {
                method: check.0.method.to_ascii_uppercase(),
                endpoint: endpoint.clone(),
                status,
            });
            if status.is_some_and(accepted) {
                break;
            }
        }
        Ok(calls)
    }

    /// Checks new credentials with the provider `proxy.verification`. One
    /// endpoint with a 2xx reply is enough.
    pub(super) async fn verify_credentials(
        &self,
        provider: &Provider,
        credentials: &Credentials,
        cfg: &Map<String, Value>,
    ) -> Result<()> {
        self.verify_aws_keys(provider, credentials, cfg).await?;
        let vars = Self::vars_for(credentials, cfg, &Map::new());
        let calls = self
            .send_verification(provider, credentials, &vars, (None, None))
            .await?;
        match calls.last() {
            Some(last) if !last.status.is_some_and(accepted) => Err(Error::Provider {
                code: "connection_test_failed",
                status: last.status,
                message: "the provider did not accept the credentials".to_owned(),
            }),
            _ => Ok(()),
        }
    }

    /// Asks the provider if it still accepts the credentials of a stored
    /// connection.
    ///
    /// It sends the `proxy.verification` call of the catalog. A token that
    /// expired is refreshed first, and a token that the provider refuses
    /// with 401 is refreshed one time, as for a proxy call. Except for that
    /// refresh, it writes nothing: the check is not a read of the
    /// connection, so an idle connection stays idle (ADR 0033).
    ///
    /// # Errors
    ///
    /// [`Error::UnknownConnection`], [`Error::ForbiddenHost`], and the
    /// refresh errors of [`Self::get_connection`]. A provider that refuses
    /// the credentials or gives no reply is not an error: see
    /// [`ConnectionCheck::verdict`].
    pub async fn check_connection(
        &self,
        env: &str,
        key: &ConnectionKey,
    ) -> Result<ConnectionCheck> {
        let row = self.connection_row(env, key).await?;
        let provider = self.catalog().require(&row.provider)?;
        // The rules for an imported connection config guard the hosts that
        // get the client secret of an OAuth2 integration, and the check host
        // is not one of them. So the secret does not go into a check.
        if verification_of(&provider).is_none()
            || px::reads_client(&provider)
            || signs_each_call(&provider)
        {
            return Ok(self.check_result(row.provider, Vec::new()));
        }
        let creds = self.open_credentials(&row)?;
        let (row, creds) = if self.needs_refresh(&row, &creds, RefreshMode::IfExpired)? {
            match self.refresh(env, key, RefreshMode::IfExpired).await {
                Err(e) if matches!(e, Error::UnknownConnection(_)) || !self.still_valid(&creds) => {
                    return Err(e);
                }
                Err(_) => (row, creds),
                Ok(fresh) => fresh,
            }
        } else {
            (row, creds)
        };
        let conn = Self::to_connection(row, creds);
        let first = self.check_once(env, key, &provider, &conn).await?;
        if first.verdict != CredentialVerdict::Rejected || !refreshable(&conn.credentials) {
            return Ok(first);
        }
        let (row, creds) = self.refresh(env, key, RefreshMode::Rejected).await?;
        let conn = Self::to_connection(row, creds);
        self.check_once(env, key, &provider, &conn).await
    }

    async fn check_once(
        &self,
        env: &str,
        key: &ConnectionKey,
        provider: &Provider,
        conn: &Connection,
    ) -> Result<ConnectionCheck> {
        let (id, secret) = self.proxy_client(env, key, conn, provider).await?;
        let consumer = (
            id.as_deref(),
            secret.as_ref().map(crate::secret::Secret::expose),
        );
        let vars = Self::vars_for(&conn.credentials, &conn.connection_config, &conn.metadata);
        let calls = self
            .send_verification(provider, &conn.credentials, &vars, consumer)
            .await?;
        Ok(self.check_result(conn.provider.clone(), calls))
    }

    fn check_result(&self, provider: String, calls: Vec<CheckCall>) -> ConnectionCheck {
        let verdict = calls.iter().fold(policy::CHECK_UNSUPPORTED, |so_far, c| {
            policy::check_verdict(so_far, c.status.unwrap_or(0))
        });
        ConnectionCheck {
            checked_at: self.now(),
            provider,
            verdict: CredentialVerdict::of(verdict),
            calls,
        }
    }
}
