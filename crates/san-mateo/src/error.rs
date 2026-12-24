//! Errors with stable codes and HTTP status values.
//!
//! An error message never holds a token, a key or a request body.

/// The result type of this crate.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// An error from San Mateo.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The secret key is missing or wrong.
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    /// The connect session token is missing, wrong or expired.
    #[error("the connect session is not valid")]
    InvalidConnectSession,
    /// The OAuth `state` is missing, wrong, used or expired.
    #[error("the OAuth state is not valid")]
    InvalidOAuthState,
    /// The provider is not in the catalog.
    #[error("unknown provider: {0}")]
    UnknownProvider(String),
    /// The integration does not exist in this environment.
    #[error("unknown integration: {0}")]
    UnknownIntegration(String),
    /// The connection does not exist.
    #[error("unknown connection: {0}")]
    UnknownConnection(String),
    /// The connection id matches connections in more than one integration.
    /// The caller must give the integration.
    #[error("the connection id {0} is in more than one integration; send Provider-Config-Key")]
    AmbiguousConnection(String),
    /// No API key has this id.
    #[error("unknown API key: {0}")]
    UnknownApiKey(String),

    /// No grant has this id or token in the environment.
    #[error("unknown grant: {0}")]
    UnknownGrant(String),

    /// No MCP sign-in has this id in the environment, or the environment
    /// has no MCP sign-in.
    #[error("unknown MCP sign-in: {0}")]
    UnknownSignIn(String),

    /// The grant refuses the call. The value is a `GRANT_*` verdict of
    /// [`crate::policy::grant_check`].
    #[error("the grant refuses the call ({})", grant_reason(*.0))]
    GrantRefused(u8),
    /// A grant of the chain holds the call until a person approves it
    /// (ADR 0050). Wait for the request of the ticket, then send the same
    /// call again.
    #[error("the call waits until a person approves it")]
    ApprovalPending(Box<crate::service::ApprovalTicket>),
    /// No approval request has this id for the grant or the environment.
    #[error("unknown approval request: {0}")]
    UnknownApproval(String),
    /// The DPoP check of a grant request failed (ADR 0046). The value is a
    /// `SENDER_*` verdict of [`crate::policy::sender_check`].
    #[error("the DPoP check failed ({})", dpop_reason(*.0))]
    DpopRefused(u8),
    /// The API key does not have the scope for the route.
    #[error("forbidden: {0}")]
    Forbidden(String),
    /// An inbound webhook failed its signature check.
    #[error("the webhook signature is missing, not valid or too old")]
    WebhookRejected,
    /// The input is not valid.
    #[error("invalid input: {0}")]
    Invalid(String),
    /// A required field is missing.
    #[error("missing field: {0}")]
    MissingField(String),
    /// San Mateo does not support this auth mode.
    #[error("unsupported auth mode: {0}")]
    UnsupportedAuthMode(String),
    /// The connect session does not allow this integration.
    #[error("the connect session does not allow integration {0}")]
    IntegrationNotAllowed(String),
    /// A provider template is not valid or a value is missing.
    #[error("template error: {0}")]
    Template(String),
    /// The upstream host is not allowed.
    #[error("host not allowed: {0}")]
    ForbiddenHost(String),
    /// The item already exists.
    #[error("conflict: {0}")]
    Conflict(String),
    /// The provider gave an error.
    #[error("provider error ({code}): {message}")]
    Provider {
        /// A fixed code, for example `token_exchange_failed`.
        code: &'static str,
        /// The upstream HTTP status, if any.
        status: Option<u16>,
        /// A short message. It has no secrets.
        message: String,
    },
    /// The refresh failed on too many days.
    #[error("the token refresh failed too many times")]
    RefreshExhausted,
    /// A refresh failed a short time ago.
    #[error("a token refresh failed a short time ago; try again later")]
    RefreshCooldown,
    /// The upstream call failed with no HTTP reply.
    #[error("upstream error: {0}")]
    Upstream(String),
    /// The upstream reply is larger than the limit.
    #[error("the upstream reply is too large")]
    UpstreamTooLarge,
    /// A function (sync or action) is not registered.
    #[error("unknown function: {0}")]
    UnknownFunction(String),
    /// A sync or action failed.
    #[error("function failed: {0}")]
    Function(String),
    /// Sealed data did not open.
    #[error("decryption failed")]
    Crypto,
    /// The store failed.
    #[error("store error: {0}")]
    Store(String),
    /// An unexpected error.
    #[error("internal error: {0}")]
    Internal(String),
}

/// The reason text of a `GRANT_*` verdict.
const fn grant_reason(verdict: u8) -> &'static str {
    match verdict {
        crate::policy::GRANT_REVOKED => "revoked",
        crate::policy::GRANT_EXPIRED => "expired",
        crate::policy::GRANT_READ_ONLY => "read only",
        crate::policy::GRANT_EXHAUSTED => "no calls left",
        crate::policy::GRANT_NO_PURPOSE => "the grant needs a goal and an intent",
        crate::policy::GRANT_METHOD => "the grant does not allow this method",
        crate::policy::GRANT_PATH => "the grant does not allow this path",
        crate::policy::GRANT_TOOL => "the grant does not name this tool",
        crate::policy::GRANT_RATE_LIMITED => "no calls left in the rate window",
        crate::policy::GRANT_POLICY_DENIED => "the call policy refused the call",
        crate::policy::GRANT_POLICY_UNAVAILABLE => "the call policy gave no decision",
        crate::policy::GRANT_APPROVAL_PENDING => "the call waits for an approval",
        crate::policy::GRANT_APPROVAL_DENIED => "a person denied the call",
        crate::policy::GRANT_INVALID_REQUEST => "the request is not valid",
        // Another end user and a missing integration look the same, so a
        // caller cannot learn which connections exist.
        _ => "no such integration",
    }
}

/// The reason text of a `SENDER_*` verdict.
const fn dpop_reason(verdict: u8) -> &'static str {
    match verdict {
        crate::policy::SENDER_NEEDS_DPOP => {
            "the grant takes only DPoP requests: send Authorization: DPoP and a DPoP proof"
        }
        crate::policy::SENDER_WRONG_KEY => "the proof is signed with another key than the grant",
        crate::policy::SENDER_NOT_BOUND => {
            "the grant does not take DPoP: send Authorization: Bearer"
        }
        _ => "the DPoP proof is missing, not valid, too old or used before",
    }
}

/// The API code of a `SENDER_*` verdict.
const fn dpop_code(verdict: u8) -> &'static str {
    match verdict {
        crate::policy::SENDER_NEEDS_DPOP => "dpop_required",
        crate::policy::SENDER_WRONG_KEY => "dpop_wrong_key",
        crate::policy::SENDER_NOT_BOUND => "dpop_not_required",
        _ => "invalid_dpop_proof",
    }
}

/// The API code of a `GRANT_*` verdict.
const fn grant_code(verdict: u8) -> &'static str {
    match verdict {
        crate::policy::GRANT_REVOKED => "grant_revoked",
        crate::policy::GRANT_EXPIRED => "grant_expired",
        crate::policy::GRANT_READ_ONLY => "grant_read_only",
        crate::policy::GRANT_EXHAUSTED => "grant_exhausted",
        crate::policy::GRANT_NO_PURPOSE => "grant_no_purpose",
        crate::policy::GRANT_METHOD => "grant_method",
        crate::policy::GRANT_PATH => "grant_path",
        crate::policy::GRANT_TOOL => "grant_tool",
        crate::policy::GRANT_RATE_LIMITED => "grant_rate_limited",
        crate::policy::GRANT_POLICY_DENIED => "grant_policy_denied",
        crate::policy::GRANT_POLICY_UNAVAILABLE => "grant_policy_unavailable",
        crate::policy::GRANT_APPROVAL_PENDING => "approval_pending",
        crate::policy::GRANT_APPROVAL_DENIED => "approval_denied",
        crate::policy::GRANT_INVALID_REQUEST => "invalid_body",
        _ => "unknown_provider_config",
    }
}

/// The HTTP status of a `GRANT_*` verdict.
const fn grant_status(verdict: u8) -> u16 {
    match verdict {
        crate::policy::GRANT_REVOKED | crate::policy::GRANT_EXPIRED => 401,
        crate::policy::GRANT_READ_ONLY
        | crate::policy::GRANT_POLICY_DENIED
        | crate::policy::GRANT_METHOD
        | crate::policy::GRANT_PATH
        | crate::policy::GRANT_TOOL
        | crate::policy::GRANT_APPROVAL_PENDING
        | crate::policy::GRANT_APPROVAL_DENIED => 403,
        crate::policy::GRANT_EXHAUSTED | crate::policy::GRANT_RATE_LIMITED => 429,
        crate::policy::GRANT_NO_PURPOSE | crate::policy::GRANT_INVALID_REQUEST => 400,
        crate::policy::GRANT_POLICY_UNAVAILABLE => 503,
        _ => 404,
    }
}

impl Error {
    /// Returns the stable error code for the API.
    ///
    /// Clone class "error code table": `remote_error` in `caller.rs` turns
    /// these codes back into an `Error`. Change both. The test
    /// `caller::tests::remote_codes_match_the_code_table` fails when they
    /// drift.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Unauthorized(_) => "unauthorized",
            Self::InvalidConnectSession => "invalid_connect_session",
            Self::InvalidOAuthState => "invalid_oauth_state",
            Self::UnknownProvider(_) => "unknown_provider",
            Self::UnknownIntegration(_) => "unknown_provider_config",
            Self::UnknownConnection(_) => "unknown_connection",
            Self::AmbiguousConnection(_) => "ambiguous_connection",
            Self::WebhookRejected => "invalid_webhook_signature",
            Self::Forbidden(_) => "forbidden",
            Self::UnknownApiKey(_) => "unknown_api_key",
            Self::UnknownGrant(_) => "unknown_grant",
            Self::UnknownSignIn(_) => "unknown_mcp_sign_in",
            Self::GrantRefused(v) => grant_code(*v),
            Self::ApprovalPending(_) => "approval_pending",
            Self::UnknownApproval(_) => "unknown_approval",
            Self::DpopRefused(v) => dpop_code(*v),
            Self::Invalid(_) => "invalid_body",
            Self::MissingField(_) => "missing_field",
            Self::UnsupportedAuthMode(_) => "unsupported_auth_mode",
            Self::IntegrationNotAllowed(_) => "integration_not_allowed",
            Self::Template(_) => "invalid_template",
            Self::ForbiddenHost(_) => "forbidden_host",
            Self::Conflict(_) => "conflict",
            Self::Provider { code, .. } => code,
            Self::RefreshExhausted => "connection_refresh_exhausted",
            Self::RefreshCooldown => "connection_refresh_backoff",
            Self::Upstream(_) => "upstream_error",
            Self::UpstreamTooLarge => "upstream_body_too_large",
            Self::UnknownFunction(_) => "unknown_function",
            Self::Function(_) => "function_failed",
            Self::Crypto => "decryption_failed",
            Self::Store(_) => "store_error",
            Self::Internal(_) => "server_error",
        }
    }

    /// Returns the HTTP status for the API.
    #[must_use]
    pub const fn status(&self) -> u16 {
        match self {
            Self::Unauthorized(_)
            | Self::InvalidConnectSession
            | Self::WebhookRejected
            | Self::DpopRefused(_) => 401,
            Self::InvalidOAuthState
            | Self::Invalid(_)
            | Self::AmbiguousConnection(_)
            | Self::MissingField(_)
            | Self::UnsupportedAuthMode(_)
            | Self::Template(_) => 400,
            Self::IntegrationNotAllowed(_)
            | Self::ForbiddenHost(_)
            | Self::Forbidden(_)
            | Self::ApprovalPending(_) => 403,
            // As in Nango: a failed credential check is a client error. So is
            // an end user who says no at the provider: no upstream failed.
            Self::Provider { code, .. }
                if matches!(
                    code.as_bytes(),
                    b"connection_test_failed" | b"authorization_denied"
                ) =>
            {
                400
            }
            Self::UnknownProvider(_)
            | Self::UnknownIntegration(_)
            | Self::UnknownConnection(_)
            | Self::UnknownApiKey(_)
            | Self::UnknownGrant(_)
            | Self::UnknownSignIn(_)
            | Self::UnknownApproval(_)
            | Self::UnknownFunction(_) => 404,
            Self::GrantRefused(v) => grant_status(*v),
            Self::Conflict(_) => 409,
            Self::RefreshExhausted | Self::RefreshCooldown => 424,
            Self::Provider { .. } | Self::Upstream(_) | Self::UpstreamTooLarge => 502,
            Self::Function(_) | Self::Crypto | Self::Store(_) | Self::Internal(_) => 500,
        }
    }

    /// Returns the message for a client. Store and internal errors give a
    /// fixed text: their details stay in the log.
    #[must_use]
    pub fn public_message(&self) -> String {
        match self {
            Self::Store(_) | Self::Internal(_) => "an internal error occurred".to_owned(),
            other => other.to_string(),
        }
    }

    /// Returns the API body: `{"error": {"code", "message"}}`. A held call
    /// adds `approval`, the ticket to wait for (ADR 0050). A provider error
    /// adds `upstream_status`, the HTTP status of the provider, when the
    /// provider gave one. A remote caller needs it for
    /// [`Error::is_retryable`].
    #[must_use]
    pub fn body_json(&self) -> serde_json::Value {
        let mut error = serde_json::json!({"code": self.code(), "message": self.public_message()});
        if let Self::ApprovalPending(ticket) = self {
            error["approval"] = ticket.to_json();
        }
        if let Self::Provider {
            status: Some(status),
            ..
        } = self
        {
            error["upstream_status"] = serde_json::json!(status);
        }
        serde_json::json!({ "error": error })
    }

    /// Returns `true` when a later attempt can succeed.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        match self {
            Self::Upstream(_) | Self::RefreshCooldown | Self::Store(_) => true,
            // The engine can answer at a later try. A deny is final.
            Self::GrantRefused(v) => *v == crate::policy::GRANT_POLICY_UNAVAILABLE,
            Self::Provider { status, .. } => match status {
                Some(s) => *s >= 500 || *s == 408 || *s == 425 || *s == 429,
                None => true,
            },
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_and_status() {
        let cases: Vec<(Error, &str, u16)> = vec![
            (Error::Unauthorized("x".into()), "unauthorized", 401),
            (Error::InvalidConnectSession, "invalid_connect_session", 401),
            (Error::DpopRefused(1), "dpop_required", 401),
            (Error::DpopRefused(2), "invalid_dpop_proof", 401),
            (Error::DpopRefused(3), "dpop_wrong_key", 401),
            (Error::DpopRefused(5), "dpop_not_required", 401),
            (Error::InvalidOAuthState, "invalid_oauth_state", 400),
            (Error::UnknownProvider("x".into()), "unknown_provider", 404),
            (
                Error::UnknownIntegration("x".into()),
                "unknown_provider_config",
                404,
            ),
            (
                Error::UnknownConnection("x".into()),
                "unknown_connection",
                404,
            ),
            (Error::Invalid("x".into()), "invalid_body", 400),
            (Error::UnknownSignIn("x".into()), "unknown_mcp_sign_in", 404),
            (Error::UnknownApproval("x".into()), "unknown_approval", 404),
            (
                Error::GrantRefused(crate::policy::GRANT_APPROVAL_DENIED),
                "approval_denied",
                403,
            ),
            (
                Error::ApprovalPending(Box::new(crate::service::ApprovalTicket {
                    id: uuid::Uuid::nil(),
                    grant_id: uuid::Uuid::nil(),
                    expires_at: chrono::DateTime::<chrono::Utc>::MIN_UTC,
                    approval_url: None,
                })),
                "approval_pending",
                403,
            ),
            (
                Error::AmbiguousConnection("x".into()),
                "ambiguous_connection",
                400,
            ),
            (Error::MissingField("x".into()), "missing_field", 400),
            (Error::WebhookRejected, "invalid_webhook_signature", 401),
            (Error::Forbidden("x".into()), "forbidden", 403),
            (Error::UnknownApiKey("x".into()), "unknown_api_key", 404),
            (
                Error::UnsupportedAuthMode("x".into()),
                "unsupported_auth_mode",
                400,
            ),
            (
                Error::IntegrationNotAllowed("x".into()),
                "integration_not_allowed",
                403,
            ),
            (Error::Template("x".into()), "invalid_template", 400),
            (Error::ForbiddenHost("x".into()), "forbidden_host", 403),
            (Error::Conflict("x".into()), "conflict", 409),
            (
                Error::Provider {
                    code: "token_exchange_failed",
                    status: Some(400),
                    message: "m".into(),
                },
                "token_exchange_failed",
                502,
            ),
            (
                Error::Provider {
                    code: "authorization_denied",
                    status: None,
                    message: "m".into(),
                },
                "authorization_denied",
                400,
            ),
            (
                Error::Provider {
                    code: "authorization_failed",
                    status: None,
                    message: "m".into(),
                },
                "authorization_failed",
                502,
            ),
            (Error::RefreshExhausted, "connection_refresh_exhausted", 424),
            (Error::RefreshCooldown, "connection_refresh_backoff", 424),
            (Error::Upstream("x".into()), "upstream_error", 502),
            (Error::UpstreamTooLarge, "upstream_body_too_large", 502),
            (Error::UnknownFunction("x".into()), "unknown_function", 404),
            (Error::Function("x".into()), "function_failed", 500),
            (Error::Crypto, "decryption_failed", 500),
            (Error::Store("x".into()), "store_error", 500),
            (Error::Internal("x".into()), "server_error", 500),
        ];
        for (e, code, status) in cases {
            assert_eq!(e.code(), code, "{e:?}");
            assert_eq!(e.status(), status, "{e:?}");
        }
    }

    #[test]
    fn retryable_errors() {
        assert!(Error::Upstream("x".into()).is_retryable());
        assert!(Error::RefreshCooldown.is_retryable());
        assert!(Error::Store("x".into()).is_retryable());
        assert!(
            Error::Provider {
                code: "refresh_failed",
                status: Some(503),
                message: String::new()
            }
            .is_retryable()
        );
        assert!(
            Error::Provider {
                code: "refresh_failed",
                status: None,
                message: String::new()
            }
            .is_retryable()
        );
        assert!(
            !Error::Provider {
                code: "refresh_failed",
                status: Some(400),
                message: String::new()
            }
            .is_retryable()
        );
        assert!(!Error::RefreshExhausted.is_retryable());
        assert!(!Error::Invalid("x".into()).is_retryable());
        assert!(!Error::Crypto.is_retryable());
    }
}
