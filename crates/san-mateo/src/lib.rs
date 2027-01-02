//! San Mateo: an integration auth platform in Rust.
//!
//! San Mateo keeps OAuth tokens and API keys for the users of a product. It
//! connects users with OAuth 2.0, OAuth 1.0a, GitHub Apps, JWTs, two-step
//! token requests, AWS signatures, API keys and Basic auth, and it refreshes tokens. It
//! sends authorized calls to provider APIs through a proxy. It runs Rust
//! syncs and actions, and it keeps the records that syncs make. It checks
//! webhooks from providers and forwards them. Scoped API keys and a
//! management MCP server (`POST /mcp`) give limited access. The API follows
//! the Nango public API.
//!
//! ```no_run
//! use san_mateo::{EnvironmentConfig, KeyRing, SanMateo};
//!
//! # async fn demo() -> san_mateo::Result<()> {
//! let san = SanMateo::builder()
//!     .server_url("https://sm.example.com")
//!     .environment(EnvironmentConfig::new("prod", "sk_live_..."))
//!     .key_ring(KeyRing::from_base64("k1", "<32 random bytes, base64>")?)
//!     .build()?;
//! let app = san_mateo::api::router(san);
//! # let _ = app;
//! # Ok(())
//! # }
//! ```
//!
//! The `embedded` example (`examples/embedded.rs`) is a full axum app that
//! you can run.
//!
//! # Features
//!
//! The default feature `native` holds `tokio` ([`TokioRuntime`]), `reqwest`
//! (`ReqwestTransport` with ML-KEM TLS) and `aws-lc` (signatures). A
//! WebAssembly host, such as a Cloudflare Worker, turns them off and turns
//! on `rustcrypto`. It then sets a store, a transport and a runtime on the
//! builder. See ADR 0028.

pub mod api;
pub mod atproto;
pub mod aws;
pub mod call_policy;
pub mod caller;
pub mod clock;
pub mod credentials;
pub mod crypto;
pub mod discovery;
pub mod dpop;
pub mod error;
pub mod functions;
pub mod inbound;
pub mod jwt;
pub mod model;
pub mod oauth1;
pub mod oauth2;
pub mod paginate;
pub mod policy;
pub mod provider;
pub mod proxy;
pub mod purpose;
pub mod records;
pub mod runtime;
pub mod scopes;
pub mod secret;
pub mod service;
pub mod settings;
pub mod sig;
pub mod store;
pub mod template;
#[cfg(test)]
mod test_data;
pub mod tokens;
pub mod transport;
#[cfg(feature = "wasm-functions")]
pub mod wasm;
pub mod webhook;

pub use credentials::Credentials;
pub use crypto::KeyRing;
pub use error::{Error, Result};
pub use functions::{
    ActionContext, ActionFunction, ActionSpec, PaginateOptions, Registry, SyncContext,
    SyncFunction, SyncSpec, parse_frequency,
};
pub use inbound::InboundRequest;
pub use model::{ConnectionKey, EndUser, IntegrationDefaults, Organization, Tags};
pub use provider::{AuthMode, Catalog, Provider};
pub use proxy::{ProxyRequest, ProxyResponse, ProxySettings};
pub use purpose::CallPurpose;
pub use runtime::Runtime;
#[cfg(feature = "tokio")]
pub use runtime::TokioRuntime;
pub use secret::Secret;
pub use service::{
    AgentAccess, AgentGrant, ApiKey, ApiKeyCreated, Background, BackgroundSettings, BlockedCall,
    CatalogDiff, CatalogVerdict, CheckCall, CheckVerdict, Config, ConnectOptions, ConnectSession,
    ConnectSessionCreated, ConnectSessionInput, Connection, ConnectionCheck, ConnectionHealth,
    ConnectionHealthItem, ConnectionPatch, ConnectionSummary, CredentialVerdict, DeleteImpact,
    EnvironmentConfig, ExplainRefusal, ExplainedHeader, FaultScope, FaultyConnection,
    GRANT_TOKEN_PREFIX, GetOptions, Grant, GrantCreated, GrantIntegrationView, GrantLoss,
    GrantSpec, GrantView, GraphSubscription, HeaderSource, HealthCounts, HealthQuery, HealthState,
    ImportConnection, InboundReply, InboundReport, Integration, IntegrationAccess,
    IntegrationFault, IntegrationFaultKind, IntegrationHealth, IntegrationHealthItem,
    IntegrationPatch, IntegrationPlan, IntegrationScopeGaps, IntegrationsPlan, KeyReport, KeyState,
    KeyUse, MAX_BLOCKED_CALLS, MAX_GRANT_CALLS, MAX_GRANT_DEPTH, MAX_GRANT_TTL_MS,
    MAX_IMPACT_GRANTS, MAX_REHEARSED_CHANGES, McpApproval, McpAuthorizeOutcome,
    McpAuthorizeRequest, McpEndpoint, McpSignIn, McpSignInStatus, McpToken, McpTokenError,
    McpTokenRequest, ModelCounts, NarrowSpec, NewIntegration, OAuthStart, PlanAction, Principal,
    ProxyExplain, PruneOutcome, RecordChange, RecordPage, RecordsRequest, RefreshReport,
    RehearsedChange, ResealReport, RoutedBy, SanMateo, SanMateoBuilder, ScopeGaps, SecretPlan,
    ShortConnection, SignatureExplain, SignatureMode, SyncRehearsal, SyncRehearsalOptions,
    SyncRunReport, SyncStatusEntry, TXN_TOKEN_HEADER, TargetExplain, TokenPresentation,
    TriggerOptions, TxnTokenAudience, TxnTokenConfig, WebhookExplain, WebhookOutcome,
};
pub use settings::{Applied, IntegrationSettings, RemoteSettings, Settings};
pub use store::{MemoryStore, Store};
pub use transport::{HttpTransport, MemoryTransport};
#[cfg(feature = "reqwest")]
pub use transport::{KeyExchange, ReqwestTransport};
pub use webhook::WebhookSettings;
