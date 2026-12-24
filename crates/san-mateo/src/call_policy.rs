//! The call policy hook: an outside policy engine that can refuse a grant
//! call (ADR 0049).
//!
//! The grant chain decides first. When the chain allows a call, San Mateo
//! asks the hook before it charges the call or sends it upstream. The hook
//! can only refuse: it never lets through a call that the chain refuses.
//!
//! - [`CallPolicy`] is the seam. An app that embeds San Mateo can give its
//!   own engine, for example Cedar or a rule table, with
//!   [`crate::service::SanMateoBuilder::call_policy`].
//! - [`AuthzenPolicy`] asks a Policy Decision Point over the OpenID AuthZEN
//!   Authorization API 1.0 (the Access Evaluation API). Set it with
//!   [`crate::service::SanMateoBuilder::authzen`].
//!
//! The hook fails closed. An error, a time out, or a reply that is not a
//! decision refuses the call with `grant_policy_unavailable`
//! ([`crate::policy::policy_hook_verdict`]). A deny refuses it with
//! `grant_policy_denied`. A refused call is not charged.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::error::{Error, Result};
use crate::secret::Secret;
use crate::transport::{HttpRequest, HttpTransport};

/// The default path of the AuthZEN Access Evaluation API.
pub const AUTHZEN_EVALUATION_PATH: &str = "/access/v1/evaluation";

/// The default time limit of one decision: 2 seconds.
pub const DEFAULT_POLICY_TIMEOUT: Duration = Duration::from_secs(2);

/// The AuthZEN subject type of a grant holder.
pub const SUBJECT_TYPE: &str = "san_mateo_grant";

/// The AuthZEN resource type of an integration.
pub const RESOURCE_TYPE: &str = "san_mateo_integration";

/// One grant call that the hook decides on. It has no body, no header and
/// no query string of the call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyCall {
    /// The id of the call. It is also the id of the call log entry, and the
    /// `X-Request-ID` of an AuthZEN request.
    pub id: Uuid,
    /// The environment of the grant.
    pub environment: String,
    /// The grant of the token.
    pub grant_id: Uuid,
    /// The ids of the grant chain, root first. The last id is `grant_id`.
    pub chain: Vec<Uuid>,
    /// The display name of the grant.
    pub grant_name: String,
    /// The end user of the grant.
    pub end_user_id: String,
    /// The integration key.
    pub integration: String,
    /// The connection that the call uses.
    pub connection_id: String,
    /// The upper-case HTTP method.
    pub method: String,
    /// The path that goes upstream, below the base URL of the provider, with
    /// no query string. It is not percent-decoded. `None` for a preflight
    /// check that names no path.
    pub path: Option<String>,
    /// `true` when the method can change something (each method other than
    /// `GET`, `HEAD` and `OPTIONS`).
    pub write: bool,
    /// The goal of the call (ADR 0023).
    pub goal: Option<String>,
    /// The intent of the call (ADR 0023).
    pub intent: Option<String>,
    /// The time of the call.
    pub at: DateTime<Utc>,
}

impl PolicyCall {
    /// The AuthZEN action name: `write` or `read`.
    #[must_use]
    pub const fn action(&self) -> &'static str {
        if self.write { "write" } else { "read" }
    }

    /// The body of an AuthZEN Access Evaluation request for this call.
    ///
    /// - `subject`: type `san_mateo_grant`, id the grant id. Its properties
    ///   have the environment, the end user, the grant name and the chain.
    /// - `action`: name `read` or `write`. Its properties have the method.
    /// - `resource`: type `san_mateo_integration`, id the integration key.
    ///   Its properties have the connection, and the path when the call
    ///   has one.
    /// - `context`: the time, and the goal and the intent when the call has
    ///   them.
    #[must_use]
    pub fn authzen_request(&self) -> Value {
        let mut context = Map::new();
        context.insert(
            "time".to_owned(),
            Value::String(self.at.to_rfc3339_opts(SecondsFormat::Millis, true)),
        );
        if let Some(goal) = &self.goal {
            context.insert("goal".to_owned(), Value::String(goal.clone()));
        }
        if let Some(intent) = &self.intent {
            context.insert("intent".to_owned(), Value::String(intent.clone()));
        }
        let mut resource = Map::new();
        resource.insert(
            "connection_id".to_owned(),
            Value::String(self.connection_id.clone()),
        );
        if let Some(path) = &self.path {
            resource.insert("path".to_owned(), Value::String(path.clone()));
        }
        json!({
            "subject": {
                "type": SUBJECT_TYPE,
                "id": self.grant_id.to_string(),
                "properties": {
                    "environment": self.environment,
                    "end_user_id": self.end_user_id,
                    "display_name": self.grant_name,
                    "chain": self.chain.iter().map(Uuid::to_string).collect::<Vec<_>>(),
                },
            },
            "action": {
                "name": self.action(),
                "properties": { "method": self.method },
            },
            "resource": {
                "type": RESOURCE_TYPE,
                "id": self.integration,
                "properties": resource,
            },
            "context": context,
        })
    }
}

/// The decision of a call policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyDecision {
    /// The call can go through.
    Permit,
    /// The call does not go through.
    Deny,
}

/// The engine gave no decision. San Mateo refuses the call.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("call policy failed: {0}")]
pub struct PolicyError(pub String);

/// An outside policy engine that can refuse a grant call.
#[async_trait]
pub trait CallPolicy: Send + Sync + 'static {
    /// Decides on `call`. San Mateo asks only when the grant chain allows
    /// the call, and before it charges the call.
    ///
    /// # Errors
    ///
    /// A [`PolicyError`] when the engine gives no decision. San Mateo then
    /// refuses the call, as it does for a time out.
    async fn decide(&self, call: &PolicyCall) -> std::result::Result<PolicyDecision, PolicyError>;
}

/// The hook of a [`crate::SanMateo`]: the engine and its time limit.
#[derive(Clone)]
pub(crate) struct PolicyHook {
    pub(crate) policy: Arc<dyn CallPolicy>,
    pub(crate) timeout: Duration,
}

/// The settings of an AuthZEN Policy Decision Point.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthzenConfig {
    /// The full URL of the Access Evaluation endpoint, `http` or `https`.
    /// For a PDP at its default path this is
    /// `<base>/access/v1/evaluation` ([`AUTHZEN_EVALUATION_PATH`]). Use
    /// `http` only for a PDP on the same host, such as a sidecar.
    pub url: String,
    /// The bearer token that San Mateo sends to the PDP, if any.
    pub token: Option<Secret>,
}

impl fmt::Debug for AuthzenConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthzenConfig")
            .field("url", &self.url)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl AuthzenConfig {
    /// Settings for the endpoint `url`, with no token.
    #[must_use]
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            token: None,
        }
    }

    /// Sets the bearer token.
    #[must_use]
    pub fn with_token(mut self, token: impl Into<Secret>) -> Self {
        self.token = Some(token.into());
        self
    }

    /// Checks the URL.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a URL that is not `http` or `https`, has no
    /// host, has a user name, a password or a fragment.
    pub fn validate(&self) -> Result<()> {
        let ok = url::Url::parse(&self.url).is_ok_and(|u| {
            matches!(u.scheme(), "https" | "http")
                && u.host_str().is_some()
                && u.username().is_empty()
                && u.password().is_none()
                && u.fragment().is_none()
        });
        if ok {
            Ok(())
        } else {
            Err(Error::Invalid(
                "the AuthZEN URL is not a valid http(s) URL".to_owned(),
            ))
        }
    }
}

/// A [`CallPolicy`] that asks an AuthZEN Policy Decision Point.
///
/// It sends one Access Evaluation request for each call, through the
/// [`HttpTransport`] of San Mateo, which never follows a redirect. Only a
/// `200` reply with a JSON object that has `"decision": true` permits the
/// call. A `200` reply with `"decision": false` denies it. Each other reply
/// is an error, so the call does not go through.
pub struct AuthzenPolicy {
    config: AuthzenConfig,
    transport: Arc<dyn HttpTransport>,
}

impl fmt::Debug for AuthzenPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthzenPolicy")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl AuthzenPolicy {
    /// Makes a policy that sends its requests through `transport`.
    ///
    /// # Errors
    ///
    /// The errors of [`AuthzenConfig::validate`].
    pub fn new(config: AuthzenConfig, transport: Arc<dyn HttpTransport>) -> Result<Self> {
        config.validate()?;
        Ok(Self { config, transport })
    }
}

#[async_trait]
impl CallPolicy for AuthzenPolicy {
    async fn decide(&self, call: &PolicyCall) -> std::result::Result<PolicyDecision, PolicyError> {
        let mut request = HttpRequest::new("POST", &self.config.url);
        request.headers = vec![
            ("content-type".to_owned(), "application/json".to_owned()),
            ("accept".to_owned(), "application/json".to_owned()),
            ("x-request-id".to_owned(), call.id.to_string()),
        ];
        if let Some(token) = &self.config.token {
            request.headers.push((
                "authorization".to_owned(),
                format!("Bearer {}", token.expose()),
            ));
        }
        request.body = call.authzen_request().to_string().into_bytes();
        let response = self
            .transport
            .send(request)
            .await
            .map_err(|e| PolicyError(format!("the PDP did not answer: {e}")))?;
        if response.status != 200 {
            return Err(PolicyError(format!(
                "the PDP answered with status {}",
                response.status
            )));
        }
        authzen_decision(&response.body)
    }
}

/// Reads the decision of an AuthZEN reply body.
fn authzen_decision(body: &[u8]) -> std::result::Result<PolicyDecision, PolicyError> {
    let value: Value = serde_json::from_slice(body)
        .map_err(|_| PolicyError("the PDP reply is not JSON".to_owned()))?;
    match value.get("decision") {
        Some(Value::Bool(true)) => Ok(PolicyDecision::Permit),
        Some(Value::Bool(false)) => Ok(PolicyDecision::Deny),
        _ => Err(PolicyError(
            "the PDP reply has no boolean decision".to_owned(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_boolean_decision_counts() {
        assert_eq!(
            authzen_decision(br#"{"decision":true,"context":{"id":"1"}}"#),
            Ok(PolicyDecision::Permit)
        );
        assert_eq!(
            authzen_decision(br#"{"decision":false}"#),
            Ok(PolicyDecision::Deny)
        );
        for body in [
            &br#"{"decision":"true"}"#[..],
            br#"{"decision":1}"#,
            br#"{"decision":null}"#,
            br"{}",
            br"[true]",
            br"true",
            b"not json",
            b"",
        ] {
            assert!(authzen_decision(body).is_err(), "{body:?}");
        }
    }

    #[test]
    fn the_url_must_be_http_or_https_with_a_host() {
        for ok in [
            "https://pdp.example.com/access/v1/evaluation",
            "http://127.0.0.1:8181/access/v1/evaluation",
        ] {
            assert!(AuthzenConfig::new(ok).validate().is_ok(), "{ok}");
        }
        for bad in [
            "ftp://pdp.example.com/x",
            "https://user:pw@pdp.example.com/x",
            "https://pdp.example.com/x#f",
            "not a url",
            "",
        ] {
            assert!(AuthzenConfig::new(bad).validate().is_err(), "{bad}");
        }
    }

    #[test]
    fn the_debug_text_hides_the_token() {
        let c = AuthzenConfig::new("https://pdp.example.com/e").with_token("pdp-secret-1");
        assert!(!format!("{c:?}").contains("pdp-secret-1"));
    }
}
