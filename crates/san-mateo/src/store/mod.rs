//! The storage seam. [`MemoryStore`] keeps data in memory. The
//! `san-mateo-postgres` crate keeps data in Postgres. The `san-mateo-sqlite`
//! crate keeps data in one SQLite file.
//!
//! The store never sees plaintext secrets. The service seals credentials,
//! client secrets, PKCE verifiers and record data before a write.

use std::collections::BTreeMap;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::error::Result;
use crate::model::{ConnectionKey, EndUser, IntegrationDefaults, Organization, Tags};
use crate::records::{Change, LastAction, RecordQuery};

mod memory;
pub use memory::MemoryStore;
mod text;
pub(crate) use text::replace_nul;
pub use text::{check_records, check_text};

#[cfg(any(test, feature = "test-support"))]
pub mod conformance;

/// A stored integration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrationRow {
    /// The environment id.
    pub environment: String,
    /// The integration key (Nango: `unique_key`, `provider_config_key`).
    pub unique_key: String,
    /// The provider name in the catalog.
    pub provider: String,
    /// The name to show.
    pub display_name: Option<String>,
    /// The OAuth client id.
    pub client_id: Option<String>,
    /// The sealed OAuth client secret.
    pub client_secret: Option<String>,
    /// The scopes.
    pub scopes: Vec<String>,
    /// Free-form config.
    pub custom: BTreeMap<String, String>,
    /// The sealed secret of inbound provider webhooks, if any.
    pub webhook_secret: Option<String>,
    /// Forward inbound webhooks that San Mateo cannot verify, with a flag.
    pub allow_unverified_webhooks: bool,
    /// Creation time.
    pub created_at: DateTime<Utc>,
    /// Last change time.
    pub updated_at: DateTime<Utc>,
}

/// A stored connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionRow {
    /// The internal id.
    pub id: Uuid,
    /// The environment id.
    pub environment: String,
    /// The integration key.
    pub provider_config_key: String,
    /// The connection id.
    pub connection_id: String,
    /// The provider name.
    pub provider: String,
    /// The sealed credentials JSON.
    pub credentials: String,
    /// The credentials expiry, for the refresh sweep.
    pub credentials_expires_at: Option<DateTime<Utc>>,
    /// Connection config (a JSON object).
    pub connection_config: Value,
    /// Metadata (a JSON object).
    pub metadata: Value,
    /// Tags.
    pub tags: Tags,
    /// The end user.
    pub end_user: Option<EndUser>,
    /// A webhook URL that replaces the environment URLs.
    pub webhook_url_override: Option<String>,
    /// Creation time.
    pub created_at: DateTime<Utc>,
    /// Last change time.
    pub updated_at: DateTime<Utc>,
    /// Last time a caller read the credentials.
    pub last_fetched_at: Option<DateTime<Utc>>,
    /// Last successful refresh.
    pub last_refresh_success: Option<DateTime<Utc>>,
    /// Last failed refresh.
    pub last_refresh_failure: Option<DateTime<Utc>>,
    /// Number of days with a failed refresh.
    pub refresh_attempts: u32,
    /// `true` when refresh stops.
    pub refresh_exhausted: bool,
    /// The row version for compare-and-set writes.
    pub version: i64,
    /// `false` when no refresh can renew the credentials, such as an `OAuth2`
    /// token with no refresh token. The refresh sweep does not read such a
    /// row. A row from before this field has `true` until the sweep reads it.
    pub refreshable: bool,
}

impl ConnectionRow {
    /// Returns the key of the connection.
    #[must_use]
    pub fn key(&self) -> ConnectionKey {
        ConnectionKey::new(&self.provider_config_key, &self.connection_id)
    }
}

/// The result of [`Store::upsert_connection`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upserted {
    /// The stored row.
    pub row: ConnectionRow,
    /// `true` for a new connection, `false` for a replace.
    pub created: bool,
}

/// A filter for [`Store::list_connections`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnectionFilter {
    /// Only this integration.
    pub provider_config_key: Option<String>,
    /// Only this connection id.
    pub connection_id: Option<String>,
    /// Only this end user id.
    pub end_user_id: Option<String>,
    /// Only connections with this (key, value) in the connection config.
    /// The key is a top-level key: a dot in it is not a path. A string
    /// value or the text of a number matches.
    pub connection_config: Option<(String, String)>,
}

/// Returns `true` when the top-level `key` of `config` is the string
/// `value` or a number with the text `value`. It is the rule of
/// [`ConnectionFilter::connection_config`] for each store.
#[must_use]
pub fn config_value_matches(config: &Value, key: &str, value: &str) -> bool {
    match config.get(key) {
        Some(Value::String(s)) => s == value,
        Some(Value::Number(n)) => n.to_string() == value,
        _ => false,
    }
}

/// A stored connect session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectSessionRow {
    /// The id.
    pub id: Uuid,
    /// The environment id.
    pub environment: String,
    /// The keyed hash of the token.
    pub token_hash: String,
    /// The end user.
    pub end_user: Option<EndUser>,
    /// The organization.
    pub organization: Option<Organization>,
    /// Allowed integrations. Empty means all.
    pub allowed_integrations: Vec<String>,
    /// Defaults by integration key.
    pub integrations_config_defaults: BTreeMap<String, IntegrationDefaults>,
    /// Tags for the new connection.
    pub tags: Tags,
    /// A webhook URL for the new connection.
    pub webhook_url_override: Option<String>,
    /// The connection to reconnect, if any.
    pub reconnect: Option<ConnectionKey>,
    /// Creation time.
    pub created_at: DateTime<Utc>,
    /// Expiry time.
    pub expires_at: DateTime<Utc>,
}

/// A stored OAuth session (one authorization request).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthSessionRow {
    /// The keyed hash of `state`.
    pub state_hash: String,
    /// The environment id.
    pub environment: String,
    /// The integration key.
    pub provider_config_key: String,
    /// The connection id to make.
    pub connection_id: String,
    /// The connect session, if any.
    pub connect_session_id: Option<Uuid>,
    /// The sealed PKCE verifier, if PKCE is on.
    pub code_verifier: Option<String>,
    /// Connection config for the new connection.
    pub connection_config: Value,
    /// The callback URL that the authorization request used.
    pub redirect_uri: String,
    /// Creation time.
    pub created_at: DateTime<Utc>,
    /// Expiry time.
    pub expires_at: DateTime<Utc>,
}

/// One record to write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordWrite {
    /// The stable id.
    pub id: Uuid,
    /// The external id.
    pub external_id: String,
    /// The sealed record JSON.
    pub data: String,
    /// The keyed content hash.
    pub data_hash: String,
}

/// A stored record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordRow {
    /// The stable id.
    pub id: Uuid,
    /// The external id.
    pub external_id: String,
    /// The sealed record JSON.
    pub data: String,
    /// The keyed content hash.
    pub data_hash: String,
    /// First time seen, or the time of the last restore after a delete.
    pub created_at: DateTime<Utc>,
    /// Last change time.
    pub updated_at: DateTime<Utc>,
    /// Delete time.
    pub deleted_at: Option<DateTime<Utc>>,
    /// When [`Store::prune_records`] emptied the data. A save of the data
    /// sets it back to `None`.
    pub pruned_at: Option<DateTime<Utc>>,
}

impl RecordRow {
    /// Returns the last change of the record.
    #[must_use]
    pub fn last_action(&self) -> LastAction {
        if self.deleted_at.is_some() {
            LastAction::Deleted
        } else if self.created_at == self.updated_at {
            LastAction::Added
        } else {
            LastAction::Updated
        }
    }
}

/// The status of a sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum SyncStatus {
    /// A run is in progress.
    Running,
    /// The last run succeeded.
    Success,
    /// The last run failed.
    Error,
    /// The schedule is paused. Only reports use this status.
    Paused,
    /// The sync has not run.
    Stopped,
}

/// Counts of one sync run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncCounts {
    /// Added records.
    pub added: u64,
    /// Updated records.
    pub updated: u64,
    /// Deleted records.
    pub deleted: u64,
}

/// A stored environment API key. The store keeps only the lookup hash of
/// the secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiKeyRow {
    /// The id.
    pub id: Uuid,
    /// The environment id.
    pub environment: String,
    /// The name to show. It is unique in the environment.
    pub display_name: String,
    /// The keyed lookup hash of the secret.
    pub key_hash: String,
    /// The scopes, in the Nango notation.
    pub scopes: Vec<String>,
    /// Creation time.
    pub created_at: DateTime<Utc>,
    /// The last time that a request used the key.
    pub last_used_at: Option<DateTime<Utc>>,
    /// The key works only before this time. `None`: no expiry.
    pub expires_at: Option<DateTime<Utc>>,
    /// The JWK SHA-256 thumbprint of the key that the key is bound to with
    /// DPoP (ADR 0046). Each request with the key needs a proof of it.
    pub dpop_jkt: Option<String>,
}

/// A pending sign-in of an MCP client (ADR 0018). The store keeps only the
/// lookup hash of the authorization code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpAuthRequestRow {
    /// The id. The app gets it as `request_id`.
    pub id: Uuid,
    /// The environment id.
    pub environment: String,
    /// The client id: the URL of the client metadata document.
    pub client_id: String,
    /// The `client_name` of the client metadata document.
    pub client_name: String,
    /// The redirect URI of the request.
    pub redirect_uri: String,
    /// The PKCE S256 challenge.
    pub code_challenge: String,
    /// The MCP endpoint that the token is for (RFC 8707).
    pub resource: String,
    /// The `scope` of the request, if any.
    pub scope: Option<String>,
    /// The `state` of the request, if any. The redirect gives it back.
    pub state: Option<String>,
    /// Creation time.
    pub created_at: DateTime<Utc>,
    /// The app must decide before this time.
    pub expires_at: DateTime<Utc>,
    /// The time of the decision. `None`: no decision yet.
    pub decided_at: Option<DateTime<Utc>>,
    /// The approval. `None` with a decision: the app denied the request.
    pub approval: Option<serde_json::Value>,
    /// The keyed lookup hash of the authorization code.
    pub code_hash: Option<String>,
    /// The code works only before this time.
    pub code_expires_at: Option<DateTime<Utc>>,
    /// The time that a token request used the code.
    pub code_used_at: Option<DateTime<Utc>>,
    /// `true` when the client can use a refresh token: its metadata
    /// document lists `refresh_token` in `grant_types`, or it asked for
    /// `offline_access`.
    pub client_refresh: bool,
}

/// One MCP sign-in with refresh tokens (ADR 0018): a family of refresh
/// tokens. A refresh rotates the token of the family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpRefreshFamilyRow {
    /// The id.
    pub id: Uuid,
    /// The environment id.
    pub environment: String,
    /// The client id.
    pub client_id: String,
    /// The name of the client.
    pub client_name: String,
    /// The MCP endpoint URL.
    pub resource: String,
    /// The approval of the app.
    pub approval: serde_json::Value,
    /// The current access token: an API key id or a grant id.
    pub access_id: Option<Uuid>,
    /// Creation time.
    pub created_at: DateTime<Utc>,
    /// No refresh at or after this time.
    pub expires_at: DateTime<Utc>,
    /// The time of the revocation. A revoked family stays revoked.
    pub revoked_at: Option<DateTime<Utc>>,
    /// The DPoP key thumbprint of the sign-in (ADR 0046). A refresh needs a
    /// proof of the same key.
    pub dpop_jkt: Option<String>,
}

/// The result of [`Store::rotate_mcp_refresh_token`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpRefreshRotation {
    /// The token was current. It is now used, and the new token is
    /// current. The row is the family.
    Rotated(McpRefreshFamilyRow),
    /// The token was used before. The family is now revoked.
    Reused(McpRefreshFamilyRow),
    /// No such token in the environment, or its family is revoked or
    /// expired.
    Unknown,
}

/// The decision of the app about an [`McpAuthRequestRow`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpAuthDecision {
    /// The approval. `None`: the app denied the request.
    pub approval: Option<serde_json::Value>,
    /// The lookup hash of the code, for an approval.
    pub code_hash: Option<String>,
    /// The end of the code, for an approval.
    pub code_expires_at: Option<DateTime<Utc>>,
}

/// One integration that a grant lists, with its access class and its
/// finer rules (ADR 0047).
///
/// Each finer rule can only take calls away. A field that is `None` adds no
/// rule, except `tools`: a grant with no tool list calls no tool. An
/// unknown field is an error, so that a typo cannot widen a grant.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct GrantIntegration {
    /// The integration key (`provider_config_key`).
    pub key: String,
    /// `true`: every method. `false`: `GET`, `HEAD` and `OPTIONS` only.
    pub write: bool,
    /// The HTTP methods that the proxy allows, in upper case. `None`: each
    /// method that `write` allows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub methods: Option<Vec<String>>,
    /// The path patterns that the proxy allows, for example
    /// `/repos/acme/*/issues/**`. `*` is one segment, a last `**` is the
    /// rest of the path. `None`: each path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paths: Option<Vec<String>>,
    /// The tools (actions) that the grant can call. `None`: no tool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<Vec<String>>,
    /// The most calls in a rate window, beside `max_uses`. `None`: no
    /// window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate: Option<RateWindow>,
}

impl GrantIntegration {
    /// An integration with an access class and no finer rule.
    #[must_use]
    pub fn new(key: impl Into<String>, write: bool) -> Self {
        Self {
            key: key.into(),
            write,
            ..Self::default()
        }
    }
}

/// A rate window of one integration of a grant: at most `calls` calls in
/// `window_ms` milliseconds (ADR 0047). A window starts at the first call
/// after the last window ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RateWindow {
    /// The most calls in one window.
    pub calls: u64,
    /// The length of one window, in milliseconds.
    pub window_ms: u64,
}

/// One grant that a call charges, as [`Store::charge_grants`] takes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantCharge {
    /// The grant.
    pub id: Uuid,
    /// The rate window of the integration of the call, if the grant has
    /// one.
    pub rate: Option<RateCharge>,
}

impl GrantCharge {
    /// A charge with no rate window.
    #[must_use]
    pub const fn plain(id: Uuid) -> Self {
        Self { id, rate: None }
    }
}

/// The rate window that a charge counts against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateCharge {
    /// The integration key: each integration of a grant has its own window.
    pub integration: String,
    /// The limits of the window.
    pub window: RateWindow,
}

/// The stored state of one rate window of a grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantWindowRow {
    /// The grant.
    pub grant_id: Uuid,
    /// The integration key.
    pub integration: String,
    /// The start of the current window.
    pub window_start: DateTime<Utc>,
    /// The calls in the current window.
    pub uses: u64,
}

/// Charges one rate window with [`crate::policy::rate_window_charge`].
///
/// `row` is the stored window, if any. Returns the new state, or `None`
/// when the window refuses the call. `at` can be before the start of the
/// window, when another call overtook this one. Each store calls this
/// inside the transaction of the charge, so the proved kernel decides.
#[must_use]
pub fn charge_window(
    row: Option<&GrantWindowRow>,
    window: RateWindow,
    at: DateTime<Utc>,
) -> Option<(DateTime<Utc>, u64)> {
    let ms = |t: DateTime<Utc>| u64::try_from(t.timestamp_millis()).unwrap_or(0);
    let (allowed, start, uses) = crate::policy::rate_window_charge(
        ms(at),
        row.is_some(),
        row.map_or(0, |r| ms(r.window_start)),
        row.map_or(0, |r| r.uses),
        window.calls,
        window.window_ms,
    );
    if !allowed {
        return None;
    }
    let start = match row {
        Some(r) if ms(r.window_start) == start => r.window_start,
        _ => at,
    };
    Some((start, uses))
}

/// A stored grant: a right for one agent to call the connections of one
/// end user through the proxy. The store keeps only the lookup hash of the
/// grant token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantRow {
    /// The id.
    pub id: Uuid,
    /// The environment id.
    pub environment: String,
    /// The grant that this grant was narrowed from. The proxy checks the
    /// whole chain at each call.
    pub parent_id: Option<Uuid>,
    /// The name to show, for example the agent.
    pub display_name: String,
    /// The end user whose connections the grant reaches. No other.
    pub end_user_id: String,
    /// The keyed lookup hash of the grant token.
    pub token_hash: String,
    /// The integrations that the grant lists. No other.
    pub integrations: Vec<GrantIntegration>,
    /// The grant allows no call at or after this time.
    pub expires_at: DateTime<Utc>,
    /// The grant refuses a call with no goal or no intent (ADR 0023).
    pub require_purpose: bool,
    /// The calls that wait until a person approves them (ADR 0050).
    pub approval: ApprovalMode,
    /// The most calls. `None`: no limit.
    pub max_uses: Option<u64>,
    /// The calls so far. It only goes up.
    pub uses: u64,
    /// Creation time.
    pub created_at: DateTime<Utc>,
    /// The time of the revocation. A revoked grant stays revoked.
    pub revoked_at: Option<DateTime<Utc>>,
    /// The last time that a call used the grant.
    pub last_used_at: Option<DateTime<Utc>>,
    /// The grant takes only DPoP requests (ADR 0046).
    pub require_dpop: bool,
    /// The JWK SHA-256 thumbprint of the key of the holder. `None` with
    /// `require_dpop`: the first good proof binds the grant. Once set, it
    /// never changes.
    pub dpop_jkt: Option<String>,
    /// The workload that holds the grant, when a token exchange or a
    /// workload assertion made it (ADR 0048). `None` for each other grant.
    pub actor: Option<GrantActor>,
}

/// The workload that holds a grant: the `iss` and the `sub` of its
/// assertion, for example a SPIFFE JWT-SVID (ADR 0048). The proxy does not
/// check it. It tells the owner and downstream services who acts.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GrantActor {
    /// The `iss` of the assertion: a trusted workload issuer.
    pub issuer: String,
    /// The `sub` of the assertion, for example `spiffe://example.org/agent`.
    pub subject: String,
}

/// The calls of a grant that wait until a person approves them (ADR 0050).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum ApprovalMode {
    /// No call waits.
    #[default]
    None,
    /// Each call that can change something waits: each method other than
    /// `GET`, `HEAD` and `OPTIONS`.
    Writes,
    /// Each call waits.
    All,
}

impl ApprovalMode {
    /// The stored and the API name: `none`, `writes` or `all`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Writes => "writes",
            Self::All => "all",
        }
    }

    /// Reads a stored or an API name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "none" => Some(Self::None),
            "writes" => Some(Self::Writes),
            "all" => Some(Self::All),
            _ => None,
        }
    }

    /// The `APPROVAL_*` mode of [`crate::policy::approval_needed`].
    #[must_use]
    pub const fn policy(self) -> u8 {
        match self {
            Self::None => crate::policy::APPROVAL_NONE,
            Self::Writes => crate::policy::APPROVAL_WRITES,
            Self::All => crate::policy::APPROVAL_ALL,
        }
    }

    /// The mode of an `APPROVAL_*` value. A value above
    /// [`crate::policy::APPROVAL_ALL`] is [`Self::All`].
    #[must_use]
    pub const fn from_policy(mode: u8) -> Self {
        match mode {
            crate::policy::APPROVAL_NONE => Self::None,
            crate::policy::APPROVAL_WRITES => Self::Writes,
            _ => Self::All,
        }
    }
}

/// The decision on an approval request (ADR 0050).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApprovalState {
    /// Nobody decided yet.
    Pending,
    /// A person approved the call.
    Approved,
    /// A person denied the call.
    Denied,
}

impl ApprovalState {
    /// The stored and the API name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
        }
    }

    /// Reads a stored or an API name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(Self::Pending),
            "approved" => Some(Self::Approved),
            "denied" => Some(Self::Denied),
            _ => None,
        }
    }

    /// The `APPROVAL_*` state of [`crate::policy::approval_check`].
    #[must_use]
    pub const fn policy(self) -> u8 {
        match self {
            Self::Pending => crate::policy::APPROVAL_PENDING,
            Self::Approved => crate::policy::APPROVAL_APPROVED,
            Self::Denied => crate::policy::APPROVAL_DENIED,
        }
    }
}

/// A request of a grant call for the approval of a person (ADR 0050). It
/// never holds a body, a header or a query string. `call_hash` binds the
/// approval to the whole call, query and body included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantApprovalRow {
    /// The id.
    pub id: Uuid,
    /// The environment id.
    pub environment: String,
    /// The grant that the caller presented.
    pub grant_id: Uuid,
    /// The integration key of the call.
    pub integration: String,
    /// The HTTP method.
    pub method: String,
    /// The path, without the query string.
    pub path: String,
    /// The keyed lookup hash of the integration, method, endpoint with its
    /// query and body.
    pub call_hash: String,
    /// The task of the user, as the agent tells it. Untrusted text.
    pub goal: Option<String>,
    /// The reason of the agent for this call. Untrusted text.
    pub intent: Option<String>,
    /// The decision.
    pub state: ApprovalState,
    /// Creation time.
    pub created_at: DateTime<Utc>,
    /// A pending request can be decided until this time. An approved
    /// request can be used until this time. A denial holds until this time.
    pub expires_at: DateTime<Utc>,
    /// The time of the decision.
    pub decided_at: Option<DateTime<Utc>>,
    /// The time when a call used the approval. An approval lets one call
    /// through.
    pub used_at: Option<DateTime<Utc>>,
}

/// One entry of the append-only call log of the grants. It never holds a
/// body, a header or a query string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantCallRow {
    /// The id.
    pub id: Uuid,
    /// The environment id.
    pub environment: String,
    /// The grant that the caller presented.
    pub grant_id: Uuid,
    /// The integration key of the call.
    pub integration: String,
    /// The connection that the call used, if one was found.
    pub connection_id: Option<String>,
    /// The HTTP method.
    pub method: String,
    /// The path, without the query string.
    pub path: String,
    /// The HTTP status of the provider. `None` when San Mateo did not see
    /// the final reply: the call did not go out, it failed on the network,
    /// or its caller went away first.
    pub status: Option<u16>,
    /// The `GRANT_*` verdict of [`crate::policy::grant_check`].
    pub verdict: u8,
    /// The time of the call.
    pub at: DateTime<Utc>,
    /// The task of the user, as the agent tells it. Untrusted text.
    pub goal: Option<String>,
    /// The reason of the agent for this call. Untrusted text.
    pub intent: Option<String>,
}

/// The error of [`Store::list_environment_grant_calls`] for an `after` that
/// is not in the call log of the environment.
#[must_use]
pub fn unknown_grant_call() -> crate::Error {
    crate::Error::Invalid("the cursor names no call in the log of this environment".to_owned())
}

/// Stored settings of an environment that change at run time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentStateRow {
    /// The environment id.
    pub environment: String,
    /// The webhook signing key, sealed with the AAD of the environment.
    /// `None`: the key from the configuration.
    pub webhook_signing_key: Option<String>,
    /// Last change time.
    pub updated_at: DateTime<Utc>,
}

/// The state of one sync for one connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncStateRow {
    /// The connection id (internal).
    pub connection: Uuid,
    /// The sync name.
    pub sync_name: String,
    /// The status.
    pub status: SyncStatus,
    /// The frequency in ms.
    pub frequency_ms: u64,
    /// `true` when the scheduler skips the sync.
    pub paused: bool,
    /// Start of the last run.
    pub last_started_at: Option<DateTime<Utc>>,
    /// End of the last run.
    pub last_finished_at: Option<DateTime<Utc>>,
    /// Start of the last successful run.
    pub last_success_at: Option<DateTime<Utc>>,
    /// The error of the last failed run.
    pub last_error: Option<String>,
    /// Counts of the last run.
    pub last_counts: SyncCounts,
    /// A frequency for this connection, in ms, in place of the sync
    /// default. Only [`Store::set_sync_frequency`] changes it.
    pub frequency_override_ms: Option<u64>,
    /// The sealed checkpoint of the sync. Only
    /// [`Store::set_sync_checkpoint`] changes it.
    pub checkpoint: Option<String>,
}

/// A column with sealed values (ADR 0052).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SealedColumn {
    /// The OAuth client secret of an integration. The row is the
    /// environment and the integration key.
    ClientSecret,
    /// The secret of the inbound provider webhooks of an integration. The
    /// row is the environment and the integration key.
    InboundWebhookSecret,
    /// The webhook signing key of an environment. The row is the
    /// environment.
    WebhookSigningKey,
    /// The credentials of a connection. The row is the environment, the
    /// integration key and the connection id.
    Credentials,
    /// The checkpoint of a sync. The row is the internal connection id and
    /// the sync name.
    Checkpoint,
    /// The data of a record. The row is the internal connection id, the
    /// model and the record id.
    Record,
    /// The PKCE verifier of an OAuth session. The row is the state hash.
    PkceVerifier,
}

impl SealedColumn {
    /// Each column.
    pub const ALL: [Self; 7] = [
        Self::ClientSecret,
        Self::InboundWebhookSecret,
        Self::WebhookSigningKey,
        Self::Credentials,
        Self::Checkpoint,
        Self::Record,
        Self::PkceVerifier,
    ];

    /// The first part of the AAD of a value. The parts of the row follow.
    #[must_use]
    pub const fn aad_label(self) -> &'static str {
        match self {
            Self::ClientSecret => "integration",
            Self::InboundWebhookSecret => "integration_webhook_secret",
            Self::WebhookSigningKey => "environment_webhook_signing_key",
            Self::Credentials => "connection",
            Self::Checkpoint => "sync_checkpoint",
            Self::Record => "record",
            Self::PkceVerifier => "oauth",
        }
    }

    /// The name to show for a count of values.
    #[must_use]
    pub const fn plural(self) -> &'static str {
        match self {
            Self::ClientSecret => "client secrets",
            Self::InboundWebhookSecret => "inbound webhook secrets",
            Self::WebhookSigningKey => "webhook signing keys",
            Self::Credentials => "credentials",
            Self::Checkpoint => "checkpoints",
            Self::Record => "records",
            Self::PkceVerifier => "PKCE verifiers",
        }
    }
}

/// A stored sealed value and its row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedValue {
    /// The parts of the row key. See [`SealedColumn`].
    pub row: Vec<String>,
    /// The sealed value.
    pub sealed: String,
}

/// A new seal of a stored value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedChange {
    /// The parts of the row key. See [`SealedColumn`].
    pub row: Vec<String>,
    /// The sealed value that the store must still have.
    pub from: String,
    /// The new sealed value.
    pub to: String,
}

/// Storage for San Mateo.
///
/// No stored text has U+0000, because Postgres cannot hold it. Each method
/// that takes a row calls the `check_text` of the row first, and
/// [`Store::upsert_records`] calls [`check_records`]. They give
/// [`crate::Error::Invalid`] and write nothing. A lookup with U+0000 is not
/// an error: it finds nothing.
#[async_trait]
pub trait Store: Send + Sync + 'static {
    /// Adds an integration. [`crate::Error::Conflict`] when the key exists.
    async fn insert_integration(&self, row: IntegrationRow) -> Result<()>;
    /// Replaces an integration. Returns `false` when it does not exist.
    async fn update_integration(&self, row: IntegrationRow) -> Result<bool>;
    /// Reads an integration.
    async fn get_integration(&self, env: &str, key: &str) -> Result<Option<IntegrationRow>>;
    /// Lists the integrations of an environment, sorted by key.
    async fn list_integrations(&self, env: &str) -> Result<Vec<IntegrationRow>>;
    /// Deletes an integration and its connections. Returns `false` when it
    /// does not exist.
    async fn delete_integration(&self, env: &str, key: &str) -> Result<bool>;

    /// Adds or replaces a connection, by (environment, integration, connection
    /// id). A replace keeps `id`, `created_at` and `last_fetched_at`, and adds
    /// one to `version`. A reconnect is not a read, so it does not change the
    /// read time.
    async fn upsert_connection(&self, row: ConnectionRow) -> Result<Upserted>;
    /// Reads a connection.
    async fn get_connection(
        &self,
        env: &str,
        key: &str,
        connection_id: &str,
    ) -> Result<Option<ConnectionRow>>;
    /// Lists connections, sorted by creation time and id.
    async fn list_connections(
        &self,
        env: &str,
        filter: &ConnectionFilter,
    ) -> Result<Vec<ConnectionRow>>;
    /// Lists the id and the connection id of each connection of the
    /// integration `integration` in `env`, sorted by creation time and id
    /// (the order of [`Store::list_connections`]).
    ///
    /// The sync scheduler and the sync status use it: they need only the
    /// keys of most connections, not the credentials and the other columns.
    /// The default reads the full rows. A store overrides it with a
    /// statement that reads only the two columns.
    async fn list_connection_keys(
        &self,
        env: &str,
        integration: &str,
    ) -> Result<Vec<(Uuid, String)>> {
        let filter = ConnectionFilter {
            provider_config_key: Some(integration.to_owned()),
            ..ConnectionFilter::default()
        };
        Ok(self
            .list_connections(env, &filter)
            .await?
            .into_iter()
            .map(|r| (r.id, r.connection_id))
            .collect())
    }
    /// Reads the connections of `env` with the ids `ids`. An id with no
    /// connection in `env` has no entry. The order is not fixed.
    ///
    /// The sync scheduler uses it to read the full rows of the due
    /// connections in one store operation, after
    /// [`Store::list_connection_keys`]. The default reads the full list of
    /// the environment. A store overrides it with one statement that reads
    /// each id with the primary key.
    async fn get_connections(&self, env: &str, ids: &[Uuid]) -> Result<Vec<ConnectionRow>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let ids: std::collections::HashSet<&Uuid> = ids.iter().collect();
        Ok(self
            .list_connections(env, &ConnectionFilter::default())
            .await?
            .into_iter()
            .filter(|r| ids.contains(&r.id))
            .collect())
    }
    /// Writes a connection when its `version` is the stored version. Returns
    /// the stored row (with `version + 1`), or `None` when the version is
    /// stale or the row is gone. It keeps the stored `last_fetched_at`, so a
    /// writer with an older row does not undo a [`Store::touch_connection`].
    async fn update_connection(&self, row: &ConnectionRow) -> Result<Option<ConnectionRow>>;
    /// Sets `last_fetched_at` of a connection. It does not change `version`,
    /// so a read does not make a compare-and-set write fail. A missing row
    /// is not an error.
    async fn touch_connection(&self, id: Uuid, at: DateTime<Utc>) -> Result<()>;
    /// Deletes a connection, its records and its sync states.
    async fn delete_connection(
        &self,
        env: &str,
        key: &str,
        connection_id: &str,
    ) -> Result<Option<ConnectionRow>>;
    /// Lists connections, in all environments, that are refreshable, not
    /// exhausted and expire before `before`. Sorted by `(credentials_expires_at, id)`. With
    /// `after`, only rows after that `(expiry, id)` come back, for paging.
    async fn connections_expiring_before(
        &self,
        before: DateTime<Utc>,
        after: Option<(DateTime<Utc>, Uuid)>,
        limit: usize,
    ) -> Result<Vec<ConnectionRow>>;

    /// Takes the lease `name` for `ttl_ms`. Returns `false` when another owner
    /// holds a lease that has not expired.
    async fn try_lease(
        &self,
        name: &str,
        owner: &str,
        now: DateTime<Utc>,
        ttl_ms: u64,
    ) -> Result<bool>;
    /// Gives back a lease. Only the owner can give it back.
    async fn release_lease(&self, name: &str, owner: &str) -> Result<()>;

    /// Adds a connect session.
    async fn insert_connect_session(&self, row: ConnectSessionRow) -> Result<()>;
    /// Reads a connect session by token hash. It can be expired.
    async fn get_connect_session(&self, token_hash: &str) -> Result<Option<ConnectSessionRow>>;
    /// Reads a connect session by id. It can be expired.
    async fn get_connect_session_by_id(&self, id: Uuid) -> Result<Option<ConnectSessionRow>>;
    /// Deletes a connect session.
    async fn delete_connect_session(&self, id: Uuid) -> Result<bool>;

    /// Adds an OAuth session.
    async fn insert_oauth_session(&self, row: OAuthSessionRow) -> Result<()>;
    /// Reads and deletes an OAuth session. A second call gives `None`.
    async fn take_oauth_session(&self, state_hash: &str) -> Result<Option<OAuthSessionRow>>;

    /// Adds a pending MCP sign-in. [`crate::Error::Conflict`] when the id
    /// exists.
    async fn insert_mcp_auth_request(&self, row: McpAuthRequestRow) -> Result<()>;
    /// Reads a pending MCP sign-in of an environment. It can be expired.
    async fn get_mcp_auth_request(&self, env: &str, id: Uuid) -> Result<Option<McpAuthRequestRow>>;
    /// Records the decision of the app. Only one decision, and only before
    /// `expires_at`. Returns `false` and changes nothing otherwise.
    async fn decide_mcp_auth_request(
        &self,
        env: &str,
        id: Uuid,
        decision: McpAuthDecision,
        at: DateTime<Utc>,
    ) -> Result<bool>;
    /// Uses an authorization code. Only once, and only before
    /// `code_expires_at`. Returns the request, or `None` and changes
    /// nothing.
    async fn take_mcp_auth_code(
        &self,
        code_hash: &str,
        at: DateTime<Utc>,
    ) -> Result<Option<McpAuthRequestRow>>;

    /// Adds a refresh token family with its first token.
    /// [`crate::Error::Conflict`] when the id or the hash exists.
    async fn insert_mcp_refresh_family(
        &self,
        row: McpRefreshFamilyRow,
        token_hash: &str,
    ) -> Result<()>;
    /// Uses a refresh token of an environment, in one transaction. A
    /// current token of a live family becomes used, and `new_hash` becomes
    /// current. A used token revokes its family.
    async fn rotate_mcp_refresh_token(
        &self,
        env: &str,
        old_hash: &str,
        new_hash: &str,
        at: DateTime<Utc>,
    ) -> Result<McpRefreshRotation>;
    /// Sets the current access token of a family. A missing family is not
    /// an error.
    async fn set_mcp_refresh_access(&self, family: Uuid, access_id: Uuid) -> Result<()>;
    /// Revokes the family of a refresh token of an environment. Any token
    /// of the family works, used or current. Returns the family, or `None`
    /// when the token is unknown or the family was revoked before.
    async fn revoke_mcp_refresh_family(
        &self,
        env: &str,
        token_hash: &str,
        at: DateTime<Utc>,
    ) -> Result<Option<McpRefreshFamilyRow>>;

    /// Records one use of a JWT assertion (ADR 0021): an ID-JAG or a client
    /// assertion. `key_hash` is the lookup hash of its environment, issuer
    /// and `jti`. Returns `true` for a first use and keeps the use until
    /// `expires_at`. Returns `false`, and changes nothing, while an earlier
    /// use is kept. A use after the kept time is a first use again.
    async fn use_assertion(
        &self,
        key_hash: &str,
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<bool>;

    /// Deletes expired connect sessions, OAuth sessions, MCP sign-ins,
    /// expired refresh token families, assertion uses and leases. Returns the number of
    /// deleted sessions, sign-ins and families.
    async fn purge_expired(&self, now: DateTime<Utc>) -> Result<u64>;

    /// Writes records. Each row is compared with the stored row. Returns the
    /// change for each external id, in input order. An unchanged row with
    /// pruned (empty) data gets the data again, with no change of time.
    ///
    /// The write time is [`crate::records::next_write_time`] of `now`, so
    /// times of one (connection, model) only go up. Batches of one
    /// (connection, model) do not overlap. [`crate::Error::UnknownConnection`]
    /// when the connection does not exist.
    async fn upsert_records(
        &self,
        connection: Uuid,
        model: &str,
        rows: Vec<RecordWrite>,
        now: DateTime<Utc>,
    ) -> Result<Vec<(String, Change)>>;
    /// Marks records as deleted. Returns the change for each external id.
    /// The write time and the errors are as for [`Store::upsert_records`].
    async fn delete_records(
        &self,
        connection: Uuid,
        model: &str,
        ids: Vec<(Uuid, String)>,
        now: DateTime<Utc>,
    ) -> Result<Vec<(String, Change)>>;
    /// Empties the data of at most `limit` records of a model at or before
    /// `until`, in `(updated_at, id)` order, and sets `pruned_at` to `now`.
    /// The other times, the hash and the delete mark stay, so a later save of the same data is
    /// [`crate::records::Change::Unchanged`] and puts the data back. Returns
    /// the count and `true` when more records at or before `until` have
    /// data. [`crate::Error::UnknownConnection`] when the connection does
    /// not exist.
    async fn prune_records(
        &self,
        connection: Uuid,
        model: &str,
        until: crate::records::Cursor,
        limit: u32,
        now: DateTime<Utc>,
    ) -> Result<(u64, bool)>;
    /// Removes all records of a model, with their metadata. Returns the
    /// count. The errors are as for [`Store::prune_records`].
    async fn purge_records(&self, connection: Uuid, model: &str) -> Result<u64>;
    /// Lists records sorted by `(updated_at, id)`. Returns up to
    /// `query.limit + 1` rows, so the caller can tell if a next page exists.
    async fn list_records(&self, connection: Uuid, query: &RecordQuery) -> Result<Vec<RecordRow>>;

    /// Writes the state of a sync. It keeps the stored `paused`,
    /// `frequency_override_ms` and `checkpoint` values: only their own
    /// methods change them. A new state takes the values of `row`.
    /// [`crate::Error::UnknownConnection`] when the connection does not exist.
    async fn put_sync_state(&self, row: SyncStateRow) -> Result<()>;
    /// Sets `paused` of a sync state to `row.paused`. It changes no other
    /// field. When no state is stored, it adds `row`. The errors are as for
    /// [`Store::put_sync_state`].
    async fn set_sync_paused(&self, row: SyncStateRow) -> Result<()>;
    /// Sets `paused` of many sync states: [`Store::set_sync_paused`] for
    /// each row, in order. On an error, some of the rows can be changed.
    ///
    /// A pause of an integration uses it for all its connections. The
    /// caller limits the count of the rows. The default calls
    /// [`Store::set_sync_paused`] for each row. A store overrides it with
    /// one statement for many rows.
    async fn set_syncs_paused(&self, rows: Vec<SyncStateRow>) -> Result<()> {
        for row in rows {
            self.set_sync_paused(row).await?;
        }
        Ok(())
    }
    /// Sets `frequency_override_ms` of a sync state to the value of `row`.
    /// It changes no other field. When no state is stored, it adds `row`.
    /// The errors are as for [`Store::put_sync_state`].
    async fn set_sync_frequency(&self, row: SyncStateRow) -> Result<()>;
    /// Sets `checkpoint` of a sync state to the value of `row`. It changes
    /// no other field. When no state is stored, it adds `row`. The errors
    /// are as for [`Store::put_sync_state`].
    async fn set_sync_checkpoint(&self, row: SyncStateRow) -> Result<()>;
    /// Reads the state of a sync.
    async fn get_sync_state(
        &self,
        connection: Uuid,
        sync_name: &str,
    ) -> Result<Option<SyncStateRow>>;
    /// Lists the sync states of a connection, sorted by name.
    async fn list_sync_states(&self, connection: Uuid) -> Result<Vec<SyncStateRow>>;
    /// Reads the state of sync `sync_name` for each connection of the
    /// integration `integration` in `env`. A connection with no state for
    /// the sync has no entry. The order is not fixed.
    ///
    /// The scheduler and the sync status use it in place of one
    /// [`Store::get_sync_state`] for each connection. The default does that
    /// loop. A store overrides it with one statement.
    async fn list_integration_sync_states(
        &self,
        env: &str,
        integration: &str,
        sync_name: &str,
    ) -> Result<Vec<SyncStateRow>> {
        let filter = ConnectionFilter {
            provider_config_key: Some(integration.to_owned()),
            ..ConnectionFilter::default()
        };
        let mut out = Vec::new();
        for conn in self.list_connections(env, &filter).await? {
            if let Some(state) = self.get_sync_state(conn.id, sync_name).await? {
                out.push(state);
            }
        }
        Ok(out)
    }

    /// Adds an API key. [`crate::Error::Conflict`] when the environment has
    /// a key with the same display name, or a key has the same hash.
    async fn insert_api_key(&self, row: ApiKeyRow) -> Result<()>;
    /// Lists the API keys of an environment, sorted by creation time and id.
    async fn list_api_keys(&self, env: &str) -> Result<Vec<ApiKeyRow>>;
    /// Finds an API key by the lookup hash of its secret.
    async fn get_api_key_by_hash(&self, key_hash: &str) -> Result<Option<ApiKeyRow>>;
    /// Deletes an API key of an environment. Returns `false` when it does
    /// not exist.
    async fn delete_api_key(&self, env: &str, id: Uuid) -> Result<bool>;
    /// Sets `last_used_at` of an API key. A missing key is not an error.
    async fn touch_api_key(&self, id: Uuid, at: DateTime<Utc>) -> Result<()>;
    /// Adds a grant. [`crate::Error::Conflict`] when a grant has the same
    /// token hash. [`crate::Error::UnknownGrant`] when `parent_id` names no
    /// grant of the same environment.
    async fn insert_grant(&self, row: GrantRow) -> Result<()>;
    /// Reads a grant of an environment.
    async fn get_grant(&self, env: &str, id: Uuid) -> Result<Option<GrantRow>>;
    /// Reads the grants of `env` with the ids `ids`. An id with no grant in
    /// `env` has no entry, and a repeated id has one. The order is not
    /// fixed.
    ///
    /// The audit export uses it to read the grants of a page in one store
    /// operation. The default reads each id with [`Store::get_grant`]. A
    /// store overrides it with one statement.
    async fn get_grants(&self, env: &str, ids: &[Uuid]) -> Result<Vec<GrantRow>> {
        let ids: std::collections::BTreeSet<Uuid> = ids.iter().copied().collect();
        let mut rows = Vec::with_capacity(ids.len());
        for id in ids {
            rows.extend(self.get_grant(env, id).await?);
        }
        Ok(rows)
    }
    /// Finds a grant by the lookup hash of its token.
    async fn get_grant_by_hash(&self, token_hash: &str) -> Result<Option<GrantRow>>;
    /// Lists the grants of an environment, sorted by creation time and id.
    async fn list_grants(&self, env: &str) -> Result<Vec<GrantRow>>;
    /// Lists the grants of the end user `end_user_id` in `env`, sorted by
    /// creation time and id (the order of [`Store::list_grants`]). Revoked
    /// and expired grants are in the list. The id must be equal, byte for
    /// byte.
    ///
    /// A narrowed grant has the end user of its parent, so this list has
    /// the full delegation tree of each grant in it. The default reads all
    /// grants of the environment. A store overrides it with a statement
    /// that reads only the grants of the end user.
    async fn list_end_user_grants(&self, env: &str, end_user_id: &str) -> Result<Vec<GrantRow>> {
        Ok(self
            .list_grants(env)
            .await?
            .into_iter()
            .filter(|g| g.end_user_id == end_user_id)
            .collect())
    }
    /// Revokes a grant. A second revocation keeps the first time. Returns
    /// `false` when the grant does not exist.
    async fn revoke_grant(&self, env: &str, id: Uuid, at: DateTime<Utc>) -> Result<bool>;
    /// Binds a grant that requires DPoP and has no key to the key
    /// thumbprint `jkt` (ADR 0046). Returns `false`, and changes nothing,
    /// when the grant does not exist, does not require DPoP or already has
    /// a key: the first bind wins.
    async fn bind_grant_key(&self, env: &str, id: Uuid, jkt: &str) -> Result<bool>;
    /// Counts one call against each grant of `charges`, in one
    /// transaction. Each grant must exist, must not be revoked, and must
    /// have a call left. A charge with a rate window must also have a call
    /// left in the window of its integration, by [`charge_window`], and
    /// moves that window. Otherwise nothing changes and the result is
    /// `false`.
    async fn charge_grants(&self, charges: &[GrantCharge], at: DateTime<Utc>) -> Result<bool>;
    /// Reads the rate windows of the grants of `ids`, sorted by grant and
    /// integration.
    async fn list_grant_windows(&self, ids: &[Uuid]) -> Result<Vec<GrantWindowRow>>;
    /// Appends an entry to the call log of the grants.
    async fn insert_grant_call(&self, row: GrantCallRow) -> Result<()>;
    /// Lists the call log of a grant, newest first, at most `limit` rows.
    async fn list_grant_calls(
        &self,
        env: &str,
        grant_id: Uuid,
        limit: u32,
    ) -> Result<Vec<GrantCallRow>>;
    /// Lists the call log of an environment in the order in which
    /// [`Store::insert_grant_call`] added the rows, at most `limit` rows.
    /// `after`: only the rows that came after the row with this id. The OCSF
    /// export pages with it (ADR 0022).
    ///
    /// The order is not the order of `at`: a row comes after its call ended.
    /// When a reader sees a row, each row before it must be visible too, and
    /// no later insert may go before it. So a store with more than one
    /// writer numbers the rows in the order of their commits.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] when `after` is not a row of `env`
    /// ([`unknown_grant_call`]). An empty page would tell a collector that
    /// nothing is new.
    async fn list_environment_grant_calls(
        &self,
        env: &str,
        after: Option<Uuid>,
        limit: u32,
    ) -> Result<Vec<GrantCallRow>>;
    /// Lists the newest entries of the call log of an environment, at most
    /// `limit` rows: the order of [`Store::list_environment_grant_calls`],
    /// from its end.
    async fn list_newest_environment_grant_calls(
        &self,
        env: &str,
        limit: u32,
    ) -> Result<Vec<GrantCallRow>>;
    /// Finds the live approval request of the call of `row`, or adds `row`,
    /// in one atomic step. Returns the request that the call has now.
    ///
    /// A request is live at `row.created_at` when it has the same
    /// environment, grant and `call_hash`, no call used it, and its
    /// `expires_at` is after that time. Of many live requests, the newest
    /// one counts. Of two equal calls that race, one adds its row and the
    /// other gets that row, so a person never sees two requests for them.
    ///
    /// [`crate::Error::Conflict`] when no request is live and a request has
    /// the same id. [`crate::Error::UnknownGrant`] when `grant_id` names no
    /// grant of the same environment.
    async fn park_grant_approval(&self, row: GrantApprovalRow) -> Result<GrantApprovalRow>;
    /// Reads an approval request of an environment.
    async fn get_grant_approval(&self, env: &str, id: Uuid) -> Result<Option<GrantApprovalRow>>;
    /// Finds the newest approval request of `grant_id` with `call_hash`:
    /// the greatest `(created_at, id)`.
    async fn find_grant_approval(
        &self,
        env: &str,
        grant_id: Uuid,
        call_hash: &str,
    ) -> Result<Option<GrantApprovalRow>>;
    /// Lists the approval requests of an environment, newest first, at most
    /// `limit` rows. `state`: only the requests with this decision.
    /// `since`: only the requests with `created_at` at or after this time. A
    /// database store starts its index read there, and does not read the
    /// older requests.
    async fn list_grant_approvals(
        &self,
        env: &str,
        state: Option<ApprovalState>,
        since: Option<DateTime<Utc>>,
        limit: u32,
    ) -> Result<Vec<GrantApprovalRow>>;
    /// Decides a pending request whose `expires_at` is after `at`: sets
    /// `state`, `decided_at = at` and `expires_at = until`. Returns `false`,
    /// and changes nothing, when the request does not exist, is decided or
    /// its time ended. `state` must not be [`ApprovalState::Pending`].
    async fn decide_grant_approval(
        &self,
        env: &str,
        id: Uuid,
        state: ApprovalState,
        at: DateTime<Utc>,
        until: DateTime<Utc>,
    ) -> Result<bool>;
    /// Marks an approved request used, when it is not used and its
    /// `expires_at` is after `at`. Returns `false`, and changes nothing,
    /// otherwise. Of two calls that race for one approval, one wins.
    async fn use_grant_approval(&self, env: &str, id: Uuid, at: DateTime<Utc>) -> Result<bool>;
    /// Reads the stored settings of an environment.
    async fn get_environment_state(&self, env: &str) -> Result<Option<EnvironmentStateRow>>;
    /// Adds or replaces the stored settings of an environment.
    async fn put_environment_state(&self, row: EnvironmentStateRow) -> Result<()>;
    /// Counts the sealed values of `column`, in all environments, by the key
    /// id in the value (`sm1.<key id>.`). A value with no such prefix counts
    /// under a text that is not a valid key id. An empty value (a pruned
    /// record) does not count. The order is not fixed.
    async fn count_sealed(&self, column: SealedColumn) -> Result<Vec<(String, u64)>>;
    /// Lists the sealed values of `column`, in all environments, that do not
    /// start with `skip` and are not empty. At most `limit` values, in a
    /// fixed order of the row key, only rows after the row `after`.
    async fn list_sealed(
        &self,
        column: SealedColumn,
        skip: &str,
        after: Option<&[String]>,
        limit: u32,
    ) -> Result<Vec<SealedValue>>;
    /// Writes each change whose row still has the value `from`. It changes
    /// no other field: no version and no time. Returns the number of
    /// written changes. Each change is its own compare-and-set. The changes
    /// are not always one transaction.
    async fn replace_sealed(&self, column: SealedColumn, changes: Vec<SealedChange>)
    -> Result<u64>;
}
