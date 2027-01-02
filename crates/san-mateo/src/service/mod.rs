//! The San Mateo service. It ties the catalog, the store, the key ring, the
//! transport, the functions and the webhooks together.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use tokio_util::task::TaskTracker;

use chrono::{DateTime, Utc};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::call_policy::{
    AuthzenConfig, AuthzenPolicy, CallPolicy, DEFAULT_POLICY_TIMEOUT, PolicyHook,
};
use crate::clock::{Clock, Entropy, OsEntropy, SystemClock};
use crate::credentials::Credentials;
use crate::crypto::KeyRing;
use crate::error::{Error, Result};
use crate::functions::{ActionFunction, Registry, SyncFunction};
use crate::model::{ConnectionKey, EndUser, IntegrationDefaults, Organization, Tags};
use crate::provider::Catalog;
use crate::proxy::ProxySettings;
use crate::runtime::Runtime;
use crate::secret::Secret;
use crate::store::{MemoryStore, Store, SyncCounts, SyncStatus};
use crate::transport::HttpTransport;
#[cfg(feature = "reqwest")]
use crate::transport::{KeyExchange, ReqwestTransport, TransportConfig};
use crate::webhook::{WebhookEvent, WebhookSender, WebhookSettings};

mod api_keys;
mod audit;
mod ocsf;
pub(crate) use audit::AuditRows;
pub use audit::{
    ActChain, AuditPage, MAX_AUDIT_PAGE, OCSF_API_ACTIVITY, OCSF_VERSION, ocsf_event,
    ocsf_event_in_chain, verdict_name,
};
mod atproto_connect;
pub use atproto_connect::{ATPROTO_CLIENT_NAME, ATPROTO_DNS_URL, ATPROTO_PLC_URL};
mod connect;
mod connections;
mod discovery;
mod functions;
mod grant_rules;
pub use grant_rules::{
    AuthorizationDetail, GRANT_DETAIL_TYPE, GrantCall, MAX_PATH_PATTERN, MAX_RULES, MAX_TOOL_NAME,
    MIN_RATE_WINDOW_MS, call_segments, from_authorization_details, method_bit, path_allowed,
    path_sent_unchanged, to_authorization_details,
};
mod grants;
mod inbound;
pub use api_keys::{API_KEY_PREFIX, ApiKey, ApiKeyCreated, Principal};
pub use grants::{
    GRANT_TOKEN_PREFIX, Grant, GrantCheck, GrantCreated, GrantIntegrationView, GrantSpec,
    GrantView, MAX_GRANT_CALLS, MAX_GRANT_DEPTH, MAX_GRANT_TTL_MS, NarrowSpec, TOOL_CALL_METHOD,
    method_needs_write,
};
pub use inbound::{CONNECTION_QUERY, InboundReply, InboundReport, RoutedBy};
mod id_jag;
pub use id_jag::{
    ASSERTION_SKEW_MS, CLIENT_ASSERTION_TYPE, DEFAULT_ID_JAG_TOKEN_TTL_MS, EndUserClaim,
    ID_JAG_PROFILE, ID_JAG_TYP, JWT_BEARER_GRANT, KEY_SET_REFETCH_MS, KEY_SET_TTL_MS,
    MAX_ASSERTION_LIFE_MS, TrustedIssuer,
};
mod integrations;
mod mcp_auth;
mod mcp_connect;
pub use mcp_connect::{MCP_CLIENT_NAME, MCP_DYNAMIC_REGISTRATION, MCP_ISSUER};
mod signals;
mod transmitter;
mod workload;
pub use mcp_auth::{
    CLIENT_DOC_TTL_MS, MAX_CLIENT_DOC_BYTES, MCP_CODE_PREFIX, MCP_CODE_TTL_MS, MCP_REFRESH_PREFIX,
    MCP_REQUEST_TTL_MS, McpApproval, McpAuthorizeOutcome, McpAuthorizeRequest, McpEndpoint,
    McpSignIn, McpSignInStatus, McpToken, McpTokenError, McpTokenRequest,
};
pub use signals::{
    CAEP_CREDENTIAL_CHANGE, CAEP_SESSION_REVOKED, MAX_SET_AGE_MS, REVOKING_EVENTS,
    RISC_ACCOUNT_DISABLED, RISC_ACCOUNT_PURGED, RISC_CREDENTIAL_COMPROMISE, RISC_SESSIONS_REVOKED,
    SET_MEDIA_TYPE, SET_SKEW_MS, SET_TYP, SSF_VERIFICATION, SignalError, SignalIssuer,
    SignalOutcome, SignalSubject,
};
pub use transmitter::{
    PUSH_DELIVERY, SIGNAL_PUSH_RETRIES, SSF_SPEC_VERSION, SignalStream, SignalTransmitter,
    TRANSMITTED_EVENTS,
};
pub use workload::{
    ACCESS_TOKEN_TYPE, DEFAULT_EXCHANGE_TTL_MS, DEFAULT_WORKLOAD_ASSERTION_LIFE_MS, JWT_TOKEN_TYPE,
    MAX_WORKLOAD_ASSERTION_LIFE_MS, TOKEN_EXCHANGE_GRANT, TrustedWorkload,
};
mod aws;
mod modes;
mod plan;
pub use plan::{
    IntegrationPlan, IntegrationsPlan, PLAN_SHOWN_CONNECTIONS, PlanAction, ScopeGaps, SecretPlan,
    ShortConnection,
};

pub use aws::{AWS_DEFAULT_REGION, AWS_SERVICE, AWS_STS_REGION};
pub(crate) use aws::{AWS_FIELDS, assumes_role};
pub use modes::{APP_LINK, OWN_CALLBACK};
mod health;
pub use health::{
    ConnectionHealth, ConnectionHealthItem, DEFAULT_IDLE_DAYS, HealthCounts, HealthQuery,
    HealthState, MAX_IDLE_DAYS,
};
mod integration_health;
pub use integration_health::{
    FaultScope, FaultyConnection, IntegrationFault, IntegrationFaultKind, IntegrationHealth,
    IntegrationHealthItem, MAX_FAULT_CONNECTIONS, MAX_HEALTH_CALLS,
};
mod connection_check;
pub use connection_check::{CheckCall, ConnectionCheck, CredentialVerdict};
mod explain;
pub use explain::{ExplainRefusal, ExplainedHeader, HeaderSource, ProxyExplain, REDACTED};
mod proxying;
mod webhook_explain;
pub use webhook_explain::{
    CheckVerdict, SignatureExplain, SignatureMode, TargetExplain, WebhookExplain, WebhookOutcome,
};
mod scope_gaps;
pub use scope_gaps::IntegrationScopeGaps;
mod agent_access;
pub use agent_access::{AgentAccess, AgentGrant, IntegrationAccess};
mod delete_impact;
pub use delete_impact::{DeleteImpact, GrantLoss, MAX_IMPACT_GRANTS};
mod key_rotation;
pub use key_rotation::{KeyReport, KeyState, KeyUse, ResealReport};
mod grant_dpop;
pub use grant_dpop::TokenPresentation;
mod grant_fit;
pub use grant_fit::{FitChange, GrantFit, IntegrationFit, MAX_NOT_GRANTED};
mod grant_path_fit;
pub use grant_path_fit::{FitPath, GrantPathFit, MAX_FIT_PATHS, MAX_FIT_SEGMENTS, PathsKept};
mod grant_rehearsal;
pub use grant_rehearsal::{GrantRehearsal, MAX_REFUSED_GROUPS, RefusedCalls, RehearsalSpec};
mod sync_rehearsal;
pub use sync_rehearsal::{
    BlockedCall, MAX_BLOCKED_CALLS, MAX_REHEARSED_CHANGES, ModelCounts, RecordChange,
    RehearsedChange, SyncRehearsal, SyncRehearsalOptions,
};
pub(crate) use sync_rehearsal::{Checkpoint, Rehearsing};
mod grant_tree;
pub use grant_tree::{GrantTree, GrantTreeNode};
mod grant_release;
pub use grant_release::GrantRelease;
mod catalog_diff;
pub use catalog_diff::{CatalogDiff, CatalogVerdict, HostChange, ProviderDiff};
mod graph_subscription;
pub use graph_subscription::GraphSubscription;
mod approval_history;
mod grant_approval;
pub use approval_history::{ApprovalHistory, DecisionCounts, PastDecision, Precedent};
mod grant_runway;
pub use grant_approval::{
    APPROVAL_USE_MS, APPROVAL_WAIT_MS, ApprovalStatus, ApprovalTicket, GrantApproval,
    MAX_APPROVAL_POLL_MS, MAX_GRANT_APPROVALS,
};
mod txn_token;
pub use grant_runway::{
    DEFAULT_RUNWAY_WINDOW_MS, GrantRunway, MAX_RUNWAY_WINDOW_MS, MIN_RUNWAY_WINDOW_MS, RunwayEnd,
    RunwayLink, check_runway_window,
};
pub use txn_token::{
    DEFAULT_TXN_TOKEN_TTL_MS, GRANT_ACTOR_PREFIX, TXN_TOKEN_HEADER, TXN_TOKEN_TYP,
    TXN_TOKEN_WORKLOAD, TxnCall, TxnTokenAudience, TxnTokenConfig, grant_actor, txn_token_claims,
};
mod records;
pub(crate) use records::RecordsText;

/// The prefix of a connect session token.
pub const CONNECT_TOKEN_PREFIX: &str = "smcs_";

/// One environment, for example `dev` or `prod`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentConfig {
    /// The environment id.
    pub id: String,
    /// The secret key for the API.
    pub secret_key: Secret,
    /// The OAuth callback URL. Default: `<server_url>/oauth/callback`. It
    /// can have another host or path, if that URL gets to the callback route
    /// of this server. The route then sends the browser to the default URL,
    /// where the browser has the flow cookie.
    pub callback_url: Option<String>,
    /// Webhook settings.
    pub webhooks: WebhookSettings,
    /// The page of the app where an end user connects an account for a
    /// grant. San Mateo adds `integration` and `grant_id` to its query. The
    /// page must sign in the end user and check that the grant is for that
    /// end user before it makes a connect session. `None`: a grant gives
    /// no connect link.
    pub grant_connect_url: Option<String>,
    /// The page of the app where a person approves or denies a grant call
    /// that waits (ADR 0050). San Mateo adds `approval_id` and `grant_id`
    /// to its query. The page must sign in the person, show the call, and
    /// decide with `POST /grant-approvals/{id}/approve` or `/deny`. `None`:
    /// a held call gives no approval link, and the app finds held calls with
    /// `GET /grant-approvals`.
    pub grant_approval_url: Option<String>,
    /// The login page of the app for MCP sign-in (ADR 0018). San Mateo
    /// sends the browser there with `request_id` only. The page must sign
    /// in the person, show the client, and approve or deny the request.
    /// `None`: the environment has no MCP sign-in.
    pub oauth_login_url: Option<String>,
    /// The identity providers whose ID-JAGs the token endpoint accepts (ADR 0021). An
    /// environment with one has MCP sign-in, also with no login page.
    pub trusted_issuers: Vec<TrustedIssuer>,
    /// The workload issuers whose assertions the token endpoint accepts,
    /// with the JWT bearer grant and with token exchange (ADR 0048). An
    /// environment with one has a token endpoint, also with no login page.
    pub trusted_workloads: Vec<TrustedWorkload>,
    /// The transaction tokens that grant calls carry upstream (ADR 0045).
    /// `None`: no grant call carries one.
    pub txn_tokens: Option<TxnTokenConfig>,
    /// The transmitters whose security events `POST /ssf/{env}/push`
    /// accepts (ADR 0044). A revoking event ends the grants of its end
    /// user.
    pub signal_issuers: Vec<SignalIssuer>,
    /// The SSF transmitter (ADR 0044): it signs a SET when a grant ends
    /// early or a connection is deleted, and pushes it to each stream.
    pub signal_transmitter: Option<SignalTransmitter>,
}

impl EnvironmentConfig {
    /// Makes an environment with no webhooks.
    #[must_use]
    pub fn new(id: impl Into<String>, secret_key: impl Into<Secret>) -> Self {
        Self {
            id: id.into(),
            secret_key: secret_key.into(),
            callback_url: None,
            webhooks: WebhookSettings::default(),
            grant_connect_url: None,
            grant_approval_url: None,
            oauth_login_url: None,
            trusted_issuers: Vec::new(),
            trusted_workloads: Vec::new(),
            txn_tokens: None,
            signal_issuers: Vec::new(),
            signal_transmitter: None,
        }
    }

    /// `true` when the environment has a token endpoint: a login page, a
    /// trusted issuer or a trusted workload issuer.
    #[must_use]
    pub const fn has_token_endpoint(&self) -> bool {
        self.oauth_login_url.is_some()
            || !self.trusted_issuers.is_empty()
            || !self.trusted_workloads.is_empty()
    }
}
/// Checks the parts of an environment that hold keys or trust issuers:
/// the trusted ID-JAG issuers, the trusted workload issuers, the SSF
/// transmitters and the transaction tokens.
fn check_keys_and_issuers(env: &EnvironmentConfig) -> Result<()> {
    if let Some(t) = &env.txn_tokens {
        t.validate()?;
    }
    let mut issuers = std::collections::BTreeSet::new();
    for t in &env.trusted_issuers {
        t.validate()?;
        if !issuers.insert(t.issuer.as_str()) {
            return Err(invalid("a trusted issuer is listed twice"));
        }
    }
    TrustedWorkload::validate_all(&env.trusted_workloads)?;
    check_signal_issuers(&env.signal_issuers)?;
    if let Some(t) = &env.signal_transmitter {
        t.validate()?;
    }
    Ok(())
}

/// Checks the transmitters of an environment: each one valid, no issuer
/// twice.
fn check_signal_issuers(list: &[SignalIssuer]) -> Result<()> {
    let mut seen = std::collections::BTreeSet::new();
    for t in list {
        t.validate()?;
        if !seen.insert(t.issuer.as_str()) {
            return Err(invalid("a signal issuer is listed twice"));
        }
    }
    Ok(())
}

/// Returns `true` for a page of the app: an `http(s)` URL with a host, no
/// user info and no fragment.
fn app_page_ok(page: &str) -> bool {
    url::Url::parse(page).is_ok_and(|u| {
        matches!(u.scheme(), "https" | "http")
            && u.host_str().is_some()
            && u.username().is_empty()
            && u.password().is_none()
            && u.fragment().is_none()
    })
}

/// Service settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// The public URL of the API, for example `https://sm.example.com`.
    pub server_url: String,
    /// The base of `connect_link`. Default: `<server_url>/connect`.
    pub connect_url: Option<String>,
    /// The environments.
    pub environments: Vec<EnvironmentConfig>,
    /// Proxy settings.
    pub proxy: ProxySettings,
    /// Connect session life. Default 30 minutes.
    pub connect_session_ttl: Duration,
    /// OAuth session life. Default 15 minutes.
    pub oauth_session_ttl: Duration,
    /// Refresh lease life. Default 120 seconds. It must be longer than the
    /// slowest token call: a token call stops after 3/4 of this time.
    pub refresh_lease_ttl: Duration,
    /// The longest wait for the lease of another process. Default 12 seconds.
    pub refresh_lease_wait: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server_url: "http://localhost:3003".to_owned(),
            connect_url: None,
            environments: Vec::new(),
            proxy: ProxySettings::default(),
            connect_session_ttl: Duration::from_secs(30 * 60),
            oauth_session_ttl: Duration::from_secs(15 * 60),
            refresh_lease_ttl: Duration::from_secs(120),
            refresh_lease_wait: Duration::from_secs(12),
        }
    }
}

/// An integration as the API shows it. The client secret is never shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Integration {
    /// The integration key.
    pub unique_key: String,
    /// The provider name.
    pub provider: String,
    /// The name to show.
    pub display_name: String,
    /// The OAuth client id.
    pub client_id: Option<String>,
    /// `true` when a client secret is set.
    pub has_client_secret: bool,
    /// The scopes.
    pub scopes: Vec<String>,
    /// Free-form config.
    pub custom: BTreeMap<String, String>,
    /// `true` when a webhook secret is set.
    pub has_webhook_secret: bool,
    /// `true` to forward inbound webhooks that San Mateo cannot check.
    pub allow_unverified_webhooks: bool,
    /// The URL for provider webhooks: `<server_url>/webhook/<env>/<key>`.
    pub webhook_url: String,
    /// Creation time.
    pub created_at: DateTime<Utc>,
    /// Last change time.
    pub updated_at: DateTime<Utc>,
}

/// Input for a new integration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NewIntegration {
    /// The integration key.
    pub unique_key: String,
    /// The provider name in the catalog.
    pub provider: String,
    /// The name to show. Default: the provider name.
    pub display_name: Option<String>,
    /// The OAuth client id.
    pub client_id: Option<String>,
    /// The OAuth client secret.
    pub client_secret: Option<Secret>,
    /// The scopes.
    pub scopes: Vec<String>,
    /// Free-form config.
    pub custom: BTreeMap<String, String>,
    /// The secret that the provider signs its webhooks with.
    pub webhook_secret: Option<Secret>,
    /// `true` to forward inbound webhooks that San Mateo cannot check.
    pub allow_unverified_webhooks: bool,
}

/// Changes to an integration. `None` keeps the value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IntegrationPatch {
    /// The name to show.
    pub display_name: Option<String>,
    /// The OAuth client id.
    pub client_id: Option<String>,
    /// The OAuth client secret.
    pub client_secret: Option<Secret>,
    /// The scopes.
    pub scopes: Option<Vec<String>>,
    /// Free-form config.
    pub custom: Option<BTreeMap<String, String>>,
    /// The webhook secret. An empty secret removes it.
    pub webhook_secret: Option<Secret>,
    /// `true` to forward inbound webhooks that San Mateo cannot check.
    pub allow_unverified_webhooks: Option<bool>,
}

/// Input for a connect session.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnectSessionInput {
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
}

/// A started browser flow. See [`SanMateo::oauth_start_flow`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthStart {
    /// The URL for the browser.
    pub url: String,
    /// The browser binding of the flow: the value that
    /// [`SanMateo::oauth_browser_binding`] gives for its callback.
    pub browser_binding: Option<String>,
}

/// A new connect session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectSessionCreated {
    /// The token. Give it to the end user only.
    pub token: Secret,
    /// The link to the connect page.
    pub connect_link: String,
    /// Expiry time.
    pub expires_at: DateTime<Utc>,
}

/// A live connect session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectSession {
    /// The id.
    pub id: Uuid,
    /// The environment id.
    pub environment: String,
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
    /// Expiry time.
    pub expires_at: DateTime<Utc>,
}

/// Options for the start of an OAuth flow and for other connect calls.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnectOptions {
    /// Connection config values from the end user.
    pub connection_config: Map<String, Value>,
    /// Authorization parameters from the end user.
    pub authorization_params: BTreeMap<String, String>,
    /// User scopes from the end user, comma separated. The OAuth start
    /// ignores them: as in Nango, only the session defaults set user scopes.
    pub user_scopes: Option<String>,
}

/// A connection with its credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connection {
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
    /// The credentials.
    pub credentials: Credentials,
    /// Connection config.
    pub connection_config: Map<String, Value>,
    /// Metadata.
    pub metadata: Map<String, Value>,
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
}

impl Connection {
    /// Returns the connection key.
    #[must_use]
    pub fn key(&self) -> ConnectionKey {
        ConnectionKey::new(&self.provider_config_key, &self.connection_id)
    }
}

/// A connection with no credentials, for lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionSummary {
    /// The internal id.
    pub id: Uuid,
    /// The integration key.
    pub provider_config_key: String,
    /// The connection id.
    pub connection_id: String,
    /// The provider name.
    pub provider: String,
    /// Metadata, with no shared webhook secret (`webhookSecret`).
    pub metadata: Map<String, Value>,
    /// Tags.
    pub tags: Tags,
    /// The end user.
    pub end_user: Option<EndUser>,
    /// Creation time.
    pub created_at: DateTime<Utc>,
    /// `true` when token refresh stopped.
    pub refresh_exhausted: bool,
}

/// Options for [`SanMateo::get_connection`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GetOptions {
    /// Refresh when the token expires soon. Default `true`.
    pub refresh_if_needed: bool,
    /// Refresh now, also when the token is fresh, in cooldown or exhausted.
    /// Calls at the same time share one refresh.
    pub force_refresh: bool,
}

impl Default for GetOptions {
    fn default() -> Self {
        Self {
            refresh_if_needed: true,
            force_refresh: false,
        }
    }
}

/// Input to import a connection with known credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportConnection {
    /// The connection id. Default: a new UUID.
    pub connection_id: Option<String>,
    /// The integration key.
    pub provider_config_key: String,
    /// The credentials.
    pub credentials: Credentials,
    /// Connection config.
    pub connection_config: Map<String, Value>,
    /// Metadata.
    pub metadata: Map<String, Value>,
    /// Tags.
    pub tags: Tags,
    /// The end user.
    pub end_user: Option<EndUser>,
    /// A webhook URL that replaces the environment URLs.
    pub webhook_url_override: Option<String>,
}

/// Changes to a connection. `None` keeps the value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnectionPatch {
    /// The end user.
    pub end_user: Option<EndUser>,
    /// Tags.
    pub tags: Option<Tags>,
    /// The webhook URL. `Some(None)` removes it.
    #[allow(clippy::option_option)]
    pub webhook_url_override: Option<Option<String>>,
}

/// The result of [`SanMateo::refresh_due`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RefreshReport {
    /// Connections with new tokens.
    pub refreshed: usize,
    /// Connections with a failed refresh.
    pub failed: usize,
    /// Connections with no refresh now: a token in the first half of its
    /// life, a cooldown or an exhausted refresh. The sweep does not read a
    /// connection that no refresh can renew (no refresh token), so it is not
    /// in the count. A connection from before version 20261226220000 of the
    /// schema counts until the sweep marks it.
    pub skipped: usize,
}

/// A query for [`SanMateo::list_records`], as the API gives it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecordsRequest {
    /// The model name.
    pub model: String,
    /// The cursor from the last page.
    pub cursor: Option<String>,
    /// Return records changed at or after this RFC 3339 time.
    pub modified_after: Option<String>,
    /// The page size, 1 to 10,000. Default 100.
    pub limit: Option<u32>,
    /// A filter such as `added,updated`.
    pub filter: Option<String>,
    /// Only these external ids (100 or fewer).
    pub ids: Vec<String>,
}

/// One page of records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordPage {
    /// The records, each with `_nango_metadata`.
    pub records: Vec<Value>,
    /// The cursor of the next page, if one exists.
    pub next_cursor: Option<String>,
}

/// The result of one sync run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncRunReport {
    /// The sync name.
    pub sync_name: String,
    /// The connection.
    pub connection: ConnectionKey,
    /// `true` when the run succeeded.
    pub success: bool,
    /// Counts of the run.
    pub counts: SyncCounts,
    /// The error, when it failed.
    pub error: Option<String>,
    /// The frequency of the sync for this connection: its own value, else
    /// the sync default.
    pub frequency: Duration,
}

/// Options of [`SanMateo::trigger_syncs_with`], as in the Nango `opts`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TriggerOptions {
    /// Clear the checkpoint and the last sync date first, so the run reads
    /// all data again.
    pub reset: bool,
    /// Also remove the records of the sync models. Needs `reset`.
    pub empty_cache: bool,
}

/// The result of [`SanMateo::prune_records`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PruneOutcome {
    /// The count of records that this call pruned.
    pub count: u64,
    /// `true` when more records at or before the cursor have data. Send the
    /// same call again.
    pub has_more: bool,
}

/// The state of one sync for one connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncStatusEntry {
    /// The sync name.
    pub name: String,
    /// The connection id.
    pub connection_id: String,
    /// The status.
    pub status: SyncStatus,
    /// The frequency.
    pub frequency: Duration,
    /// End of the last run.
    pub finished_at: Option<DateTime<Utc>>,
    /// Time of the next scheduled run.
    pub next_scheduled_at: Option<DateTime<Utc>>,
    /// Counts of the last run.
    pub latest_result: SyncCounts,
}

/// Builds a [`SanMateo`].
pub struct SanMateoBuilder {
    config: Config,
    catalog: Option<Catalog>,
    store: Option<Arc<dyn Store>>,
    keys: Option<KeyRing>,
    transport: Option<Arc<dyn HttpTransport>>,
    #[cfg(feature = "reqwest")]
    key_exchange: KeyExchange,
    runtime: Option<Arc<dyn Runtime>>,
    clock: Arc<dyn Clock>,
    entropy: Arc<dyn Entropy>,
    registry: Registry,
    policy: PolicySource,
    policy_timeout: std::time::Duration,
}

/// Where the call policy hook of a builder comes from.
#[derive(Default)]
enum PolicySource {
    /// No hook: the grant chain alone decides.
    #[default]
    None,
    /// An engine of the app.
    Custom(Arc<dyn CallPolicy>),
    /// An AuthZEN PDP, over the transport of the service.
    Authzen(AuthzenConfig),
}

impl PolicySource {
    /// The hook of the service, if any. An AuthZEN hook sends through
    /// `transport`.
    fn hook(
        self,
        transport: &Arc<dyn HttpTransport>,
        timeout: std::time::Duration,
    ) -> Result<Option<PolicyHook>> {
        let policy: Arc<dyn CallPolicy> = match self {
            Self::None => return Ok(None),
            Self::Custom(p) => p,
            Self::Authzen(c) => Arc::new(AuthzenPolicy::new(c, transport.clone())?),
        };
        Ok(Some(PolicyHook { policy, timeout }))
    }
}

impl std::fmt::Debug for SanMateoBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SanMateoBuilder")
            .field("server_url", &self.config.server_url)
            .finish_non_exhaustive()
    }
}

impl Default for SanMateoBuilder {
    fn default() -> Self {
        Self {
            config: Config::default(),
            catalog: None,
            store: None,
            keys: None,
            transport: None,
            #[cfg(feature = "reqwest")]
            key_exchange: KeyExchange::default(),
            runtime: None,
            clock: Arc::new(SystemClock),
            entropy: Arc::new(OsEntropy),
            registry: Registry::default(),
            policy: PolicySource::None,
            policy_timeout: DEFAULT_POLICY_TIMEOUT,
        }
    }
}

impl SanMateoBuilder {
    /// Sets all settings.
    #[must_use]
    pub fn config(mut self, config: Config) -> Self {
        self.config = config;
        self
    }

    /// Sets the public URL of the API.
    #[must_use]
    pub fn server_url(mut self, url: impl Into<String>) -> Self {
        self.config.server_url = url.into();
        self
    }

    /// Adds an environment.
    #[must_use]
    pub fn environment(mut self, env: EnvironmentConfig) -> Self {
        self.config.environments.push(env);
        self
    }

    /// Sets the proxy settings.
    #[must_use]
    pub fn proxy_settings(mut self, settings: ProxySettings) -> Self {
        self.config.proxy = settings;
        self
    }

    /// Sets the catalog. Default: the built-in catalog.
    #[must_use]
    pub fn catalog(mut self, catalog: Catalog) -> Self {
        self.catalog = Some(catalog);
        self
    }

    /// Sets the store. Default: a [`crate::store::MemoryStore`].
    #[must_use]
    pub fn store(mut self, store: Arc<dyn Store>) -> Self {
        self.store = Some(store);
        self
    }

    /// Sets the key ring. Required.
    #[must_use]
    pub fn key_ring(mut self, keys: KeyRing) -> Self {
        self.keys = Some(keys);
        self
    }

    /// Sets the transport. Default: a `ReqwestTransport` with the `reqwest`
    /// feature. Without it, a transport is required.
    #[must_use]
    pub fn transport(mut self, transport: Arc<dyn HttpTransport>) -> Self {
        self.transport = Some(transport);
        self
    }

    /// Sets the TLS key exchange of the default transport. Default:
    /// [`KeyExchange::PreferPostQuantum`]. It has no effect when you set a
    /// transport with [`Self::transport`]. See ADR 0009.
    #[cfg(feature = "reqwest")]
    #[must_use]
    pub const fn tls_key_exchange(mut self, key_exchange: KeyExchange) -> Self {
        self.key_exchange = key_exchange;
        self
    }

    /// Sets the runtime that spawns tasks and makes timers. Default: a
    /// `TokioRuntime` with the `tokio` feature. Without it, a runtime is
    /// required. See ADR 0028.
    #[must_use]
    pub fn runtime(mut self, runtime: Arc<dyn Runtime>) -> Self {
        self.runtime = Some(runtime);
        self
    }

    /// Sets the clock. Default: the system clock.
    #[must_use]
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Sets the random source. Default: the operating system.
    #[must_use]
    pub fn entropy(mut self, entropy: Arc<dyn Entropy>) -> Self {
        self.entropy = entropy;
        self
    }

    /// Adds a sync.
    #[must_use]
    pub fn sync(mut self, function: impl SyncFunction) -> Self {
        self.registry = self.registry.sync(function);
        self
    }

    /// Adds an action.
    #[must_use]
    pub fn action(mut self, function: impl ActionFunction) -> Self {
        self.registry = self.registry.action(function);
        self
    }

    /// Sets all functions.
    #[must_use]
    pub fn registry(mut self, registry: Registry) -> Self {
        self.registry = registry;
        self
    }

    /// Sets an outside engine that can refuse a grant call (ADR 0049).
    ///
    /// San Mateo asks it after the grant chain allows a call, before it
    /// charges the call. The hook fails closed: an error or a time out
    /// refuses the call. It replaces a hook of [`Self::authzen`].
    #[must_use]
    pub fn call_policy(mut self, policy: Arc<dyn CallPolicy>) -> Self {
        self.policy = PolicySource::Custom(policy);
        self
    }

    /// Asks an AuthZEN Policy Decision Point about each grant call
    /// (ADR 0049). The requests go through the transport of the service.
    /// It replaces a hook of [`Self::call_policy`].
    #[must_use]
    pub fn authzen(mut self, config: AuthzenConfig) -> Self {
        self.policy = PolicySource::Authzen(config);
        self
    }

    /// Sets the time limit of one decision of the call policy. Default
    /// [`DEFAULT_POLICY_TIMEOUT`], 2 seconds. A decision that takes longer
    /// refuses the call.
    #[must_use]
    pub const fn call_policy_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.policy_timeout = timeout;
        self
    }

    /// Builds the service.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when:
    ///
    /// - there is no key ring or no environment,
    /// - an environment id or a secret key is empty or repeats,
    /// - a grant connect URL is not valid,
    /// - a transaction token configuration is not valid,
    /// - the server URL is not valid,
    /// - the AuthZEN URL is not valid,
    /// - there is no runtime and no `tokio` feature,
    /// - there is no transport and no `reqwest` feature.
    pub fn build(self) -> Result<SanMateo> {
        let keys = self.keys.ok_or_else(|| invalid("a key ring is required"))?;
        let config = self.config;
        if config.environments.is_empty() {
            return Err(invalid("at least one environment is required"));
        }
        url::Url::parse(&config.server_url).map_err(|_| invalid("the server URL is not valid"))?;
        let mut env_by_hash = BTreeMap::new();
        let mut ids = std::collections::BTreeSet::new();
        for (i, env) in config.environments.iter().enumerate() {
            if env.id.is_empty() || !ids.insert(env.id.clone()) {
                return Err(invalid("each environment needs a unique, non-empty id"));
            }
            if env.secret_key.is_empty() {
                return Err(invalid("each environment needs a secret key"));
            }
            for (page, name) in [
                (&env.grant_connect_url, "grant connect URL"),
                (&env.grant_approval_url, "grant approval URL"),
                (&env.oauth_login_url, "OAuth login URL"),
            ] {
                if page.as_deref().is_some_and(|p| !app_page_ok(p)) {
                    return Err(invalid(format!("the {name} is not a valid http(s) URL")));
                }
            }
            // `/oauth2/auth/{key}` and `/oauth2/requests/{id}` use these
            // names, so a sign-in issuer cannot.
            let sign_in = env.has_token_endpoint();
            if sign_in && matches!(env.id.as_str(), "auth" | "requests") {
                return Err(invalid(
                    "an environment with MCP sign-in cannot have the id auth or requests",
                ));
            }
            check_keys_and_issuers(env)?;
            if env_by_hash
                .insert(keys.lookup_hash(env.secret_key.expose()), i)
                .is_some()
            {
                return Err(invalid("two environments have the same secret key"));
            }
        }
        let catalog = match self.catalog {
            Some(c) => c,
            None => Catalog::builtin()?,
        };
        let runtime = self
            .runtime
            .or_else(crate::runtime::default_runtime)
            .ok_or_else(|| invalid("a runtime is required without the tokio feature"))?;
        #[cfg(feature = "reqwest")]
        let (transport, key_exchange): (Arc<dyn HttpTransport>, _) = match self.transport {
            Some(t) => (t, None),
            None => (
                Arc::new(
                    ReqwestTransport::with_key_exchange(
                        TransportConfig::default(),
                        self.key_exchange,
                    )
                    .map_err(|e| Error::Internal(format!("transport: {e}")))?,
                ),
                Some(self.key_exchange),
            ),
        };
        #[cfg(not(feature = "reqwest"))]
        let transport = self
            .transport
            .ok_or_else(|| invalid("a transport is required without the reqwest feature"))?;
        let policy = self.policy.hook(&transport, self.policy_timeout)?;
        let owner = self.entropy.uuid().to_string();
        Ok(SanMateo {
            inner: Arc::new(Inner {
                config,
                catalog,
                store: self.store.unwrap_or_else(|| Arc::new(MemoryStore::new())),
                keys,
                webhooks: WebhookSender::new(transport.clone(), runtime.clone()),
                transport,
                #[cfg(feature = "reqwest")]
                key_exchange,
                runtime,
                clock: self.clock,
                entropy: self.entropy,
                registry: self.registry,
                env_by_hash,
                flights: std::sync::Mutex::new(HashMap::new()),
                running_syncs: std::sync::Mutex::new(HashSet::new()),
                sweep_after: std::sync::Mutex::new(None),
                client_docs: std::sync::Mutex::new(HashMap::new()),
                key_sets: std::sync::Mutex::new(HashMap::new()),
                auth_servers: std::sync::Mutex::new(HashMap::new()),
                dynamic_clients: std::sync::Mutex::new(HashMap::new()),
                dpop_nonces: std::sync::Mutex::new(HashMap::new()),
                tasks: TaskTracker::new(),
                owner,
                policy,
            }),
        })
    }
}

pub(crate) struct Inner {
    pub(crate) config: Config,
    pub(crate) catalog: Catalog,
    pub(crate) store: Arc<dyn Store>,
    pub(crate) keys: KeyRing,
    pub(crate) transport: Arc<dyn HttpTransport>,
    /// The TLS key exchange of the default transport. `None` for a custom
    /// transport.
    #[cfg(feature = "reqwest")]
    pub(crate) key_exchange: Option<KeyExchange>,
    /// Spawns tasks and makes timers (ADR 0028).
    pub(crate) runtime: Arc<dyn Runtime>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) entropy: Arc<dyn Entropy>,
    pub(crate) registry: Registry,
    pub(crate) webhooks: WebhookSender,
    /// Environment index by the lookup hash of its secret key.
    pub(crate) env_by_hash: BTreeMap<String, usize>,
    /// One refresh lock for each connection, for single flight.
    pub(crate) flights: std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Syncs that run now, by (connection, sync name).
    pub(crate) running_syncs: std::sync::Mutex<HashSet<(Uuid, String)>>,
    /// The `(expiry, id)` where the last refresh sweep stopped.
    pub(crate) sweep_after: std::sync::Mutex<Option<(DateTime<Utc>, Uuid)>>,
    /// Client metadata documents of MCP sign-in, by client id.
    pub(crate) client_docs: mcp_auth::ClientCache,
    /// Fetched key sets of ID-JAG issuers and clients, by URL.
    pub(crate) key_sets: id_jag::KeySetCache,
    /// The metadata of discovered authorization servers.
    pub(crate) auth_servers: discovery::ServerCache,
    /// The clients of dynamic registrations.
    pub(crate) dynamic_clients: discovery::DynamicClientCache,
    /// The DPoP nonces of AT Protocol servers.
    pub(crate) dpop_nonces: discovery::NonceCache,
    /// Background tasks: webhooks, refreshes, triggered syncs and grant
    /// calls.
    pub(crate) tasks: TaskTracker,
    /// The lease owner id of this process.
    pub(crate) owner: String,
    /// The call policy hook (ADR 0049). `None`: the grant chain alone
    /// decides.
    pub(crate) policy: Option<PolicyHook>,
}

/// The San Mateo service. A clone is cheap and shares the state.
#[derive(Clone)]
pub struct SanMateo {
    pub(crate) inner: Arc<Inner>,
}

impl std::fmt::Debug for SanMateo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SanMateo")
            .field("server_url", &self.inner.config.server_url)
            .field(
                "environments",
                &self
                    .inner
                    .config
                    .environments
                    .iter()
                    .map(|e| &e.id)
                    .collect::<Vec<_>>(),
            )
            .field("providers", &self.inner.catalog.len())
            .finish_non_exhaustive()
    }
}

impl SanMateo {
    /// Returns a builder.
    #[must_use]
    pub fn builder() -> SanMateoBuilder {
        SanMateoBuilder::default()
    }

    /// Returns the catalog.
    #[must_use]
    pub fn catalog(&self) -> &Catalog {
        &self.inner.catalog
    }

    /// Returns the settings.
    #[must_use]
    pub fn config(&self) -> &Config {
        &self.inner.config
    }

    /// Returns the TLS key exchange of the default transport, or `None` when
    /// the builder got a custom transport.
    #[cfg(feature = "reqwest")]
    #[must_use]
    pub fn tls_key_exchange(&self) -> Option<KeyExchange> {
        self.inner.key_exchange
    }

    /// Returns the functions.
    #[must_use]
    pub fn registry(&self) -> &Registry {
        &self.inner.registry
    }

    /// Returns the store.
    #[must_use]
    pub fn store(&self) -> &Arc<dyn Store> {
        &self.inner.store
    }

    /// Returns the environment of a secret key. The lookup uses a keyed hash
    /// and a constant-time compare.
    ///
    /// # Errors
    ///
    /// [`Error::Unauthorized`] when no environment has the key.
    pub fn authenticate(&self, secret_key: &str) -> Result<&EnvironmentConfig> {
        let deny = || Error::Unauthorized("the secret key is not valid".to_owned());
        if secret_key.is_empty() {
            return Err(deny());
        }
        let hash = self.inner.keys.lookup_hash(secret_key);
        let env = self
            .inner
            .env_by_hash
            .get(&hash)
            .and_then(|i| self.inner.config.environments.get(*i))
            .ok_or_else(deny)?;
        if crate::crypto::constant_time_eq(
            env.secret_key.expose().as_bytes(),
            secret_key.as_bytes(),
        ) {
            Ok(env)
        } else {
            Err(deny())
        }
    }

    /// Returns an environment.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the environment does not exist.
    pub fn environment(&self, id: &str) -> Result<&EnvironmentConfig> {
        self.inner
            .config
            .environments
            .iter()
            .find(|e| e.id == id)
            .ok_or_else(|| invalid(format!("unknown environment {id}")))
    }

    /// Waits for background tasks to end, at most `limit`. Returns `true`
    /// when all tasks ended. Use it at shutdown.
    pub async fn flush_within(&self, limit: Duration) -> bool {
        crate::runtime::timeout(self.inner.runtime.as_ref(), limit, self.flush())
            .await
            .is_ok()
    }

    /// Waits for background tasks (webhooks, refreshes, syncs and grant
    /// calls) to end.
    pub async fn flush(&self) {
        /// Opens the tracker again, also when the wait stops early.
        struct Reopen<'a>(&'a TaskTracker);
        impl Drop for Reopen<'_> {
            fn drop(&mut self) {
                self.0.reopen();
            }
        }
        let tasks = &self.inner.tasks;
        tasks.close();
        let _reopen = Reopen(tasks);
        tasks.wait().await;
    }

    // -------------------------------------------------------------- helpers

    /// Returns the time now, cut to whole microseconds (the store precision).
    pub(crate) fn now(&self) -> DateTime<Utc> {
        let t = self.inner.clock.now();
        DateTime::<Utc>::from_timestamp_micros(t.timestamp_micros()).unwrap_or(t)
    }

    pub(crate) fn now_ms(&self) -> u64 {
        crate::clock::to_ms(self.now())
    }

    /// Returns a URL-safe random token with `bytes` bytes of entropy.
    pub(crate) fn random_token(&self, bytes: usize) -> String {
        use base64::Engine as _;
        let mut buf = vec![0_u8; bytes];
        self.inner.entropy.fill(&mut buf);
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
    }

    /// Spawns a task that [`Self::flush`] waits for.
    pub(crate) fn spawn_tracked(&self, task: impl Future<Output = ()> + Send + 'static) {
        self.inner
            .runtime
            .spawn(Box::pin(self.inner.tasks.track_future(task)));
    }

    /// Spawns a task that [`Self::flush`] waits for, and returns its
    /// result. The task runs to its end even when the caller stops waiting.
    pub(crate) fn spawn_tracked_with_result<T: Send + 'static>(
        &self,
        task: impl Future<Output = T> + Send + 'static,
    ) -> impl Future<Output = std::result::Result<T, crate::runtime::Stopped>> + Send + 'static
    {
        crate::runtime::spawn_with_result(
            self.inner.runtime.as_ref(),
            self.inner.tasks.track_future(task),
        )
    }

    pub(crate) fn connection_aad(env: &str, key: &str, connection_id: &str) -> Vec<u8> {
        crate::crypto::aad(&["connection", env, key, connection_id])
    }

    pub(crate) fn integration_aad(env: &str, key: &str) -> Vec<u8> {
        crate::crypto::aad(&["integration", env, key])
    }

    /// Sends an event in the background.
    pub(crate) fn spawn_webhook(
        &self,
        env: &str,
        url_override: Option<String>,
        event: WebhookEvent,
    ) {
        let Ok(mut settings) = self.environment(env).map(|e| e.webhooks.clone()) else {
            return;
        };
        // With no URL, or with the event type off, nothing goes out: do not
        // read the rotated signing key.
        if !event.sends(&settings, url_override.as_deref()) {
            return;
        }
        let sender = self.inner.webhooks.clone();
        let san = self.clone();
        let env = env.to_owned();
        self.spawn_tracked(async move {
            // A rotated key replaces the key of the configuration.
            match san.stored_signing_key(&env).await {
                Ok(Some(key)) => settings.signing_secret = Some(key),
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(
                        code = e.code(),
                        "the rotated webhook signing key was not read; the configured key signs"
                    );
                }
            }
            sender
                .deliver(&settings, url_override.as_deref(), &event)
                .await;
        });
    }
}

/// Settings for [`SanMateo::start_background`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackgroundSettings {
    /// Time between ticks.
    pub tick: Duration,
    /// Refresh tokens that expire within this time.
    pub refresh_within: Duration,
    /// Largest number of refreshes in one tick.
    pub refresh_batch: usize,
    /// Run the sync scheduler.
    pub run_syncs: bool,
}

impl Default for BackgroundSettings {
    fn default() -> Self {
        Self {
            tick: Duration::from_secs(30),
            refresh_within: Duration::from_secs(30 * 60),
            refresh_batch: 100,
            run_syncs: true,
        }
    }
}

/// A handle to the background loops.
pub struct Background {
    stop: tokio_util::sync::CancellationToken,
    /// Ends the loop task when a stop waits too long.
    abort: futures::future::AbortHandle,
    /// Ends when the loop task ends.
    done: Option<futures::channel::oneshot::Receiver<()>>,
    runtime: Arc<dyn Runtime>,
}

impl std::fmt::Debug for Background {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Background")
            .field("stopped", &self.stop.is_cancelled())
            .finish_non_exhaustive()
    }
}

pub(crate) fn invalid(msg: impl Into<String>) -> Error {
    Error::Invalid(msg.into())
}
