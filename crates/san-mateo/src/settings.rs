//! Integrations declared in TOML.
//!
//! An app that embeds San Mateo, a hosted server, and a client of a hosted
//! server declare their integrations with the same section:
//!
//! ```toml
//! [san_mateo]
//! environment = "dev"
//! catalog = "providers.yaml"
//!
//! [[san_mateo.integration]]
//! key = "github"
//! provider = "github"
//! client_id = "Iv1.0123456789abcdef"
//! client_secret_env = "GITHUB_CLIENT_SECRET"
//! scopes = ["repo"]
//! ```
//!
//! A GitHub App has the `github-app` provider and its public link. The
//! `client_id` is the app id, and the variable holds the PEM private key:
//!
//! ```toml
//! [[san_mateo.integration]]
//! key = "my-app"
//! provider = "github-app"
//! client_id = "123456"
//! client_secret_env = "GITHUB_APP_PRIVATE_KEY"
//! app_link = "https://github.com/apps/my-app"
//! ```
//!
//! A client of a hosted San Mateo names the remote instead. The remote
//! keeps the client secrets, so an integration has only `key` and
//! `provider`:
//!
//! ```toml
//! [san_mateo]
//! remote = { url = "https://sm.example.com", token_env = "SM_GRANT_TOKEN" }
//!
//! [[san_mateo.integration]]
//! key = "github"
//! provider = "github"
//! ```
//!
//! A server or an app that serves the MCP sign-in can trust an enterprise
//! identity provider (ADR 0021). Its ID-JAGs then give MCP tokens with no
//! consent page:
//!
//! ```toml
//! [san_mateo]
//! environment = "prod"
//!
//! [[san_mateo.trusted_issuer]]
//! issuer = "https://acme.okta.com"
//! jwks_uri = "https://acme.okta.com/oauth2/v1/keys"
//! end_user = "sub"
//! end_user_prefix = "acme:"
//! mcp_scopes = ["environment:mcp", "environment:connections:read"]
//! integrations = [{ key = "github", write = false }]
//! expires_in_ms = 3600000
//! require_purpose = true
//! approval = "writes"
//! ```
//!
//! A server can sign a transaction token on the grant calls to some
//! integrations, so the upstream reads the end user, the agent and its
//! delegation chain (ADR 0045). The key set is at
//! `<server_url>/txn-token/<environment>/jwks`:
//!
//! ```toml
//! [san_mateo]
//! environment = "prod"
//!
//! [san_mateo.txn_token]
//! key_env = "SAN_MATEO_TXN_TOKEN_KEY"
//! kid = "txn-2026-12"
//! ttl_ms = 60000
//! intent = false
//! integrations = [{ key = "billing", audience = "billing.acme.example" }]
//! ```
//!
//! It can also trust a workload issuer (ADR 0048), for example SPIRE. Its
//! workloads then get a grant with the JWT bearer grant, or hold a child
//! grant from a token exchange:
//!
//! ```toml
//! [san_mateo]
//! environment = "prod"
//!
//! [[san_mateo.trusted_workload]]
//! issuer = "https://spire.acme.internal"
//! jwks_uri = "https://spire.acme.internal/keys"
//! trust_domain = "acme.internal"
//! subjects = ["spiffe://acme.internal/ns/agents/sa/planner"]
//! end_user_id = "acme-agents"
//! integrations = [{ key = "github", write = true }]
//! single_use = false
//! ```
//!
//! It can also take revocation signals from the same identity provider
//! (ADR 0044). A CAEP or RISC event that ends the session or the account
//! of a person then revokes the grants of that end user:
//!
//! ```toml
//! [[san_mateo.signal_issuer]]
//! issuer = "https://acme.okta.com"
//! jwks_uri = "https://acme.okta.com/oauth2/v1/keys"
//! subject = "iss_sub"
//! end_user_prefix = "acme:"
//! authorization_env = "ACME_SSF_AUTHORIZATION"
//! ```
//!
//! An environment can also send SETs when a grant ends early or a
//! connection is deleted (ADR 0044):
//!
//! ```toml
//! [san_mateo.signal_transmitter]
//! signing_key_env = "SAN_MATEO_SSF_SIGNING_KEY"
//! key_id = "ssf-1"
//!
//! [[san_mateo.signal_transmitter.stream]]
//! endpoint_url = "https://rp.example.com/ssf/push"
//! authorization_env = "RP_SSF_AUTHORIZATION"
//! ```
//!
//! A secret never sits in the file. A `*_env` key names the environment
//! variable that holds it. [`SanMateo::apply_integrations`] reads it at
//! that time.
//!
//! With the feature `schemars`, [`Settings`] and each table below it derive
//! `JsonSchema`, for an app that has the section in the schema of its own
//! config.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::PathBuf;

use serde::Deserialize;

use crate::error::{Error, Result};
use crate::secret::Secret;
use crate::service::{
    APP_LINK, DEFAULT_ID_JAG_TOKEN_TTL_MS, EndUserClaim, IntegrationPatch, NewIntegration,
    SanMateo, SignalIssuer, SignalStream, SignalSubject, SignalTransmitter, TrustedIssuer,
    TrustedWorkload, TxnTokenAudience, TxnTokenConfig,
};
use crate::store::{ApprovalMode, GrantIntegration};

/// The environment of a section with no `environment` key.
pub const DEFAULT_ENVIRONMENT: &str = "dev";

/// The `[san_mateo]` section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// The environment of the integrations. Default [`DEFAULT_ENVIRONMENT`].
    #[serde(default)]
    pub environment: Option<String>,
    /// The address of the connect pages and the OAuth callback, for an app
    /// that serves them itself.
    #[serde(default)]
    pub bind: Option<SocketAddr>,
    /// A provider catalog file. Its providers join the built-in catalog. A
    /// `.toml` name reads TOML. Each other name reads the Nango YAML format.
    #[serde(default)]
    pub catalog: Option<PathBuf>,
    /// A hosted San Mateo that keeps the connections.
    #[serde(default)]
    pub remote: Option<RemoteSettings>,
    /// The integrations.
    #[serde(default, rename = "integration")]
    pub integrations: Vec<IntegrationSettings>,
    /// The identity providers whose ID-JAGs the environment accepts (ADR 0021).
    #[serde(default, rename = "trusted_issuer")]
    pub trusted_issuers: Vec<TrustedIssuerSettings>,
    /// The workload issuers whose assertions the environment accepts (ADR
    /// 0048).
    #[serde(default, rename = "trusted_workload")]
    pub trusted_workloads: Vec<TrustedWorkloadSettings>,
    /// The transaction tokens of grant calls (ADR 0045).
    #[serde(default)]
    pub txn_token: Option<TxnTokenSettings>,
    /// The transmitters whose security events the environment accepts
    /// (ADR 0044).
    #[serde(default, rename = "signal_issuer")]
    pub signal_issuers: Vec<SignalIssuerSettings>,
    /// The SSF transmitter of the environment (ADR 0044).
    #[serde(default)]
    pub signal_transmitter: Option<SignalTransmitterSettings>,
}

/// The `[san_mateo.txn_token]` table. [`TxnTokenConfig`] tells what each
/// key does.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct TxnTokenSettings {
    /// The variable that holds the RSA private key, as PEM.
    pub key_env: String,
    /// The `kid` of the key.
    pub kid: String,
    /// The life of each token, in milliseconds. Default 1 minute.
    #[serde(default = "default_txn_ttl_ms")]
    pub ttl_ms: u64,
    /// Put the intent of the call in the token.
    #[serde(default)]
    pub intent: bool,
    /// The integrations whose calls get a token.
    pub integrations: Vec<TxnTokenIntegration>,
}

/// One integration of [`TxnTokenSettings`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct TxnTokenIntegration {
    /// The integration key.
    pub key: String,
    /// The `aud` of its tokens.
    pub audience: String,
}

const fn default_txn_ttl_ms() -> u64 {
    crate::service::DEFAULT_TXN_TOKEN_TTL_MS
}

impl TxnTokenSettings {
    /// The configuration for [`crate::service::EnvironmentConfig::txn_tokens`],
    /// with the key that `get` gives for `key_env`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `get` has no key, and for a configuration
    /// that [`TxnTokenConfig::validate`] refuses. The error never holds
    /// the key.
    pub fn to_config(&self, get: impl Fn(&str) -> Option<String>) -> Result<TxnTokenConfig> {
        let key = get(&self.key_env)
            .filter(|k| !k.trim().is_empty())
            .ok_or_else(|| invalid("txn_token.key_env", "names a variable that is not set"))?;
        let config = TxnTokenConfig {
            key: Secret::new(key),
            kid: self.kid.clone(),
            ttl_ms: self.ttl_ms,
            intent: self.intent,
            audiences: self
                .integrations
                .iter()
                .map(|i| TxnTokenAudience {
                    integration: i.key.clone(),
                    audience: i.audience.clone(),
                })
                .collect(),
        };
        config
            .validate()
            .map_err(|e| Error::Invalid(format!("san_mateo.txn_token: {e}")))?;
        Ok(config)
    }
}

/// The SSF transmitter. [`crate::service::SignalTransmitter`] tells what
/// each key does.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SignalTransmitterSettings {
    /// The variable that holds the RS256 private key, as PEM.
    pub signing_key_env: String,
    /// The `kid` of the key.
    pub key_id: String,
    /// The receivers.
    #[serde(default, rename = "stream")]
    pub streams: Vec<SignalStreamSettings>,
}

/// One receiver of the SETs.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SignalStreamSettings {
    /// The `https` push URL.
    pub endpoint_url: String,
    /// The `aud` of each SET. Default: `endpoint_url`.
    #[serde(default)]
    pub audience: Option<String>,
    /// The variable that holds the `Authorization` header of each push.
    #[serde(default)]
    pub authorization_env: Option<String>,
    /// The event types to send. Empty: each one.
    #[serde(default)]
    pub events: Vec<String>,
}

fn read_secret(secret: &impl Fn(&str) -> Option<String>, var: &str, key: &str) -> Result<Secret> {
    secret(var)
        .filter(|v| !v.is_empty())
        .map(Secret::new)
        .ok_or_else(|| Error::Invalid(format!("{var}: is not set (san_mateo.{key})")))
}

impl SignalTransmitterSettings {
    /// The transmitter for
    /// [`crate::service::EnvironmentConfig::signal_transmitter`]. `secret`
    /// reads the `*_env` variables.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a variable that is unset or empty, and a
    /// transmitter that [`SignalTransmitter::validate`] refuses. An error
    /// names the variable, never its value.
    pub fn to_transmitter(
        &self,
        secret: impl Fn(&str) -> Option<String>,
    ) -> Result<SignalTransmitter> {
        let mut streams = Vec::new();
        for s in &self.streams {
            let authorization = s
                .authorization_env
                .as_deref()
                .map(|v| read_secret(&secret, v, "signal_transmitter.stream.authorization_env"))
                .transpose()?;
            streams.push(SignalStream {
                endpoint_url: s.endpoint_url.clone(),
                audience: s.audience.clone(),
                authorization,
                events: s.events.clone(),
            });
        }
        let t = SignalTransmitter {
            signing_key: read_secret(
                &secret,
                &self.signing_key_env,
                "signal_transmitter.signing_key_env",
            )?,
            key_id: self.key_id.clone(),
            streams,
        };
        t.validate()
            .map_err(|e| Error::Invalid(format!("san_mateo.signal_transmitter: {e}")))?;
        Ok(t)
    }

    /// Checks the variable names. The key and the streams are checked when
    /// the variables are read.
    fn validate(&self) -> Result<()> {
        let names = std::iter::once(self.signing_key_env.as_str()).chain(
            self.streams
                .iter()
                .filter_map(|s| s.authorization_env.as_deref()),
        );
        for var in names {
            if !is_variable(var) {
                return Err(invalid(
                    "signal_transmitter",
                    "each *_env value must be an upper-case variable name",
                ));
            }
        }
        if self.key_id.trim().is_empty() {
            return Err(invalid("signal_transmitter.key_id", "must not be empty"));
        }
        Ok(())
    }
}

/// One transmitter of security events. [`crate::service::SignalIssuer`]
/// tells what each key does.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SignalIssuerSettings {
    /// The exact `iss`.
    pub issuer: String,
    /// The `https` URL of its key set.
    #[serde(default)]
    pub jwks_uri: Option<String>,
    /// Its key set as JSON text. Use this or `jwks_uri`.
    #[serde(default)]
    pub jwks: Option<String>,
    /// The `aud` of its SETs. Default: the push URL of the environment.
    #[serde(default)]
    pub audience: Option<String>,
    /// The subject format that names an end user: `iss_sub`, `email` or
    /// `opaque`.
    #[serde(default)]
    pub subject: SignalSubject,
    /// The `iss` of an `iss_sub` subject. Default: `issuer`.
    #[serde(default)]
    pub subject_issuer: Option<String>,
    /// The text before the end user id.
    #[serde(default)]
    pub end_user_prefix: String,
    /// The variable that holds the `Authorization` header of each push.
    #[serde(default)]
    pub authorization_env: Option<String>,
}

impl SignalIssuerSettings {
    /// The transmitter for
    /// [`crate::service::EnvironmentConfig::signal_issuers`]. `secret`
    /// reads the `authorization_env` variable.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a `jwks` text that is not JSON, an
    /// `authorization_env` variable that is unset or empty, and a
    /// transmitter that [`SignalIssuer::validate`] refuses.
    pub fn to_issuer(&self, secret: impl Fn(&str) -> Option<String>) -> Result<SignalIssuer> {
        let jwks = self
            .jwks
            .as_deref()
            .map(serde_json::from_str::<serde_json::Value>)
            .transpose()
            .map_err(|_| invalid("signal_issuer.jwks", "must be JSON text"))?;
        let authorization = match &self.authorization_env {
            Some(var) => Some(Secret::new(
                secret(var).filter(|v| !v.is_empty()).ok_or_else(|| {
                    Error::Invalid(format!(
                        "{var}: is not set (signal_issuer.authorization_env)"
                    ))
                })?,
            )),
            None => None,
        };
        let issuer = SignalIssuer {
            issuer: self.issuer.clone(),
            jwks_uri: self.jwks_uri.clone(),
            jwks,
            audience: self.audience.clone(),
            subject: self.subject,
            subject_issuer: self.subject_issuer.clone(),
            end_user_prefix: self.end_user_prefix.clone(),
            authorization,
        };
        issuer
            .validate()
            .map_err(|e| Error::Invalid(format!("san_mateo.signal_issuer: {e}")))?;
        Ok(issuer)
    }
}

/// One trusted workload issuer. [`crate::service::TrustedWorkload`] tells
/// what each key does.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct TrustedWorkloadSettings {
    /// The exact `iss`.
    pub issuer: String,
    /// The `https` URL of its key set.
    #[serde(default)]
    pub jwks_uri: Option<String>,
    /// Its key set as JSON text. Use this or `jwks_uri`.
    #[serde(default)]
    pub jwks: Option<String>,
    /// The SPIFFE trust domain of each `sub`.
    #[serde(default)]
    pub trust_domain: Option<String>,
    /// The exact subjects that it can name. Empty: each subject.
    #[serde(default)]
    pub subjects: Vec<String>,
    /// The end user of each root grant. Default: the `sub`.
    #[serde(default)]
    pub end_user_id: Option<String>,
    /// The text before the `sub` when it is the end user.
    #[serde(default)]
    pub end_user_prefix: String,
    /// The most scopes of a token for `/mcp`.
    #[serde(default)]
    pub mcp_scopes: Vec<String>,
    /// The most integrations of a grant.
    #[serde(default)]
    pub integrations: Vec<GrantIntegration>,
    /// The life of each access token, in milliseconds. Default 1 hour.
    #[serde(default = "default_token_ttl_ms")]
    pub expires_in_ms: u64,
    /// The most calls of each grant.
    #[serde(default)]
    pub max_uses: Option<u64>,
    /// Each grant refuses a call with no goal or no intent (ADR 0023).
    #[serde(default)]
    pub require_purpose: bool,
    /// The calls of each grant that wait for a person (ADR 0050):
    /// `none` (the default), `writes` or `all`.
    #[serde(default)]
    pub approval: ApprovalMode,
    /// The longest life of an assertion, in milliseconds. Default 10
    /// minutes.
    #[serde(default = "default_workload_life_ms")]
    pub max_assertion_life_ms: u64,
    /// Each assertion needs a `jti` and works one time. Default `true`.
    #[serde(default = "default_true")]
    pub single_use: bool,
}

const fn default_workload_life_ms() -> u64 {
    crate::service::DEFAULT_WORKLOAD_ASSERTION_LIFE_MS
}

const fn default_true() -> bool {
    true
}

impl TrustedWorkloadSettings {
    /// The issuer for [`crate::service::EnvironmentConfig::trusted_workloads`].
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a `jwks` text that is not JSON, and for an
    /// issuer that [`TrustedWorkload::validate`] refuses.
    pub fn to_workload(&self) -> Result<TrustedWorkload> {
        let jwks = self
            .jwks
            .as_deref()
            .map(serde_json::from_str::<serde_json::Value>)
            .transpose()
            .map_err(|_| invalid("trusted_workload.jwks", "must be JSON text"))?;
        let workload = TrustedWorkload {
            issuer: self.issuer.clone(),
            jwks_uri: self.jwks_uri.clone(),
            jwks,
            trust_domain: self.trust_domain.clone(),
            subjects: self.subjects.clone(),
            end_user_id: self.end_user_id.clone(),
            end_user_prefix: self.end_user_prefix.clone(),
            mcp_scopes: self.mcp_scopes.clone(),
            integrations: self.integrations.clone(),
            expires_in_ms: self.expires_in_ms,
            max_uses: self.max_uses,
            require_purpose: self.require_purpose,
            approval: self.approval,
            max_assertion_life_ms: self.max_assertion_life_ms,
            single_use: self.single_use,
        };
        workload
            .validate()
            .map_err(|e| Error::Invalid(format!("san_mateo.trusted_workload: {e}")))?;
        Ok(workload)
    }
}

/// One trusted ID-JAG issuer. [`crate::service::TrustedIssuer`] tells what
/// each key does.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct TrustedIssuerSettings {
    /// The exact `iss`.
    pub issuer: String,
    /// The `https` URL of its key set.
    #[serde(default)]
    pub jwks_uri: Option<String>,
    /// Its key set as JSON text. Use this or `jwks_uri`.
    #[serde(default)]
    pub jwks: Option<String>,
    /// The `tenant` claim that each ID-JAG must have.
    #[serde(default)]
    pub tenant: Option<String>,
    /// The client ids that it can name. Empty: each client.
    #[serde(default)]
    pub clients: Vec<String>,
    /// The claim that names the end user: `sub`, `aud_sub` or `email`.
    #[serde(default)]
    pub end_user: EndUserClaim,
    /// The text before the end user id.
    #[serde(default)]
    pub end_user_prefix: String,
    /// The most scopes of a token for `/mcp`.
    #[serde(default)]
    pub mcp_scopes: Vec<String>,
    /// The most integrations of a grant for `/grant/mcp`.
    #[serde(default)]
    pub integrations: Vec<GrantIntegration>,
    /// The life of each access token, in milliseconds. Default 1 hour.
    #[serde(default = "default_token_ttl_ms")]
    pub expires_in_ms: u64,
    /// The most calls of each grant.
    #[serde(default)]
    pub max_uses: Option<u64>,
    /// Each grant refuses a call with no goal or no intent (ADR 0023).
    #[serde(default)]
    pub require_purpose: bool,
    /// The calls of each grant that wait until a person approves them:
    /// `none` (the default), `writes` or `all` (ADR 0050).
    #[serde(default)]
    pub approval: ApprovalMode,
}

const fn default_token_ttl_ms() -> u64 {
    DEFAULT_ID_JAG_TOKEN_TTL_MS
}

impl TrustedIssuerSettings {
    /// The issuer for [`crate::service::EnvironmentConfig::trusted_issuers`].
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a `jwks` text that is not JSON, and for an
    /// issuer that [`TrustedIssuer::validate`] refuses.
    pub fn to_issuer(&self) -> Result<TrustedIssuer> {
        let jwks = self
            .jwks
            .as_deref()
            .map(serde_json::from_str::<serde_json::Value>)
            .transpose()
            .map_err(|_| invalid("trusted_issuer.jwks", "must be JSON text"))?;
        let issuer = TrustedIssuer {
            issuer: self.issuer.clone(),
            jwks_uri: self.jwks_uri.clone(),
            jwks,
            tenant: self.tenant.clone(),
            clients: self.clients.clone(),
            end_user: self.end_user,
            end_user_prefix: self.end_user_prefix.clone(),
            mcp_scopes: self.mcp_scopes.clone(),
            integrations: self.integrations.clone(),
            expires_in_ms: self.expires_in_ms,
            max_uses: self.max_uses,
            require_purpose: self.require_purpose,
            approval: self.approval,
        };
        issuer
            .validate()
            .map_err(|e| Error::Invalid(format!("san_mateo.trusted_issuer: {e}")))?;
        Ok(issuer)
    }
}

/// A hosted San Mateo.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schemars", schemars(transform = token_env_alias))]
#[serde(deny_unknown_fields)]
pub struct RemoteSettings {
    /// The base URL of the remote API, `https` only.
    pub url: String,
    /// The variable that holds the grant token (`smg_...`).
    #[serde(alias = "bearer_env")]
    pub token_env: String,
}

/// Adds the alias `bearer_env` to the schema of [`RemoteSettings`]. The
/// derive does not read a serde alias, and the schema refuses an unknown
/// key. The parser takes exactly one of the two names.
#[cfg(feature = "schemars")]
fn token_env_alias(schema: &mut schemars::Schema) {
    if let Some(properties) = schema
        .get_mut("properties")
        .and_then(serde_json::Value::as_object_mut)
    {
        properties.insert(
            "bearer_env".to_owned(),
            serde_json::json!({
                "description": "The older name of `token_env`.",
                "deprecated": true,
                "type": "string",
            }),
        );
    }
    schema.insert("required".to_owned(), serde_json::json!(["url"]));
    schema.insert(
        "oneOf".to_owned(),
        serde_json::json!([{ "required": ["token_env"] }, { "required": ["bearer_env"] }]),
    );
}

/// One integration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct IntegrationSettings {
    /// The integration key (`provider_config_key`).
    pub key: String,
    /// The provider name in the catalog.
    pub provider: String,
    /// The OAuth client id.
    #[serde(default)]
    pub client_id: Option<String>,
    /// The variable that holds the OAuth client secret.
    #[serde(default)]
    pub client_secret_env: Option<String>,
    /// The scopes.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// The public link of a GitHub App (`APP` auth mode), for example
    /// `https://github.com/apps/my-app`. A connect goes to its install
    /// page. For an app, `client_id` is the app id, and the variable of
    /// `client_secret_env` holds the PEM private key.
    #[serde(default)]
    pub app_link: Option<String>,
}

impl IntegrationSettings {
    fn validate(&self) -> Result<()> {
        if !is_key(&self.key) {
            return Err(invalid(
                "integration.key",
                "must be 1 to 100 of A-Z a-z 0-9 . _ -",
            ));
        }
        if self.provider.trim().is_empty() {
            return Err(invalid("integration.provider", "must not be empty"));
        }
        if let Some(var) = &self.client_secret_env
            && !is_variable(var)
        {
            return Err(invalid(
                "integration.client_secret_env",
                "must be an upper-case variable name",
            ));
        }
        if let Some(link) = &self.app_link {
            // The URL parser drops or changes these characters, and the
            // stored link keeps them.
            if link.contains(|c: char| c.is_whitespace() || c.is_control() || c == '\\') {
                return Err(invalid(
                    "integration.app_link",
                    "must have no space and no backslash",
                ));
            }
            check_https_url(
                "integration.app_link",
                link,
                "https://github.com/apps/my-app",
            )?;
        }
        Ok(())
    }

    /// The first key that the remote keeps, when the file has one.
    fn remote_only_key(&self) -> Option<&'static str> {
        [
            (self.client_id.is_some(), "integration.client_id"),
            (
                self.client_secret_env.is_some(),
                "integration.client_secret_env",
            ),
            (!self.scopes.is_empty(), "integration.scopes"),
            (self.app_link.is_some(), "integration.app_link"),
        ]
        .into_iter()
        .find_map(|(set, key)| set.then_some(key))
    }
}

/// What [`SanMateo::apply_integrations`] did to one integration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Applied {
    /// The integration was new.
    Created(String),
    /// The integration existed. Its client id and scopes now match. Its
    /// client secret and its app link match too when the settings have them.
    Updated(String),
}

impl Settings {
    /// Parses a whole file as the section.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for TOML that does not parse or for settings that
    /// [`Settings::validate`] refuses.
    pub fn from_toml_str(text: &str) -> Result<Self> {
        let settings: Self =
            toml::from_str(text).map_err(|e| Error::Invalid(format!("san_mateo settings: {e}")))?;
        settings.validate()?;
        Ok(settings)
    }

    /// Reads the `[san_mateo]` table of a whole file. The file can hold
    /// other tables for the app. This function does not read them.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for TOML that does not parse, for a file with no
    /// `[san_mateo]` table, and for settings that [`Settings::validate`]
    /// refuses.
    pub fn from_document_str(text: &str) -> Result<Self> {
        #[derive(Deserialize)]
        struct Document {
            san_mateo: Option<Settings>,
        }
        let doc: Document =
            toml::from_str(text).map_err(|e| Error::Invalid(format!("san_mateo settings: {e}")))?;
        let settings = doc
            .san_mateo
            .ok_or_else(|| Error::Invalid("the file has no [san_mateo] table".to_owned()))?;
        settings.validate()?;
        Ok(settings)
    }

    /// The trusted issuers, checked.
    ///
    /// # Errors
    ///
    /// As [`TrustedIssuerSettings::to_issuer`].
    pub fn trusted_issuers(&self) -> Result<Vec<TrustedIssuer>> {
        self.trusted_issuers
            .iter()
            .map(TrustedIssuerSettings::to_issuer)
            .collect()
    }

    /// The transmitters of security events, checked. `secret` reads each
    /// `authorization_env` variable, for example
    /// `|k| std::env::var(k).ok()`.
    ///
    /// # Errors
    ///
    /// As [`SignalIssuerSettings::to_issuer`].
    pub fn signal_issuers(
        &self,
        secret: impl Fn(&str) -> Option<String>,
    ) -> Result<Vec<SignalIssuer>> {
        self.signal_issuers
            .iter()
            .map(|t| t.to_issuer(&secret))
            .collect()
    }

    /// The trusted workload issuers, checked.
    ///
    /// # Errors
    ///
    /// As [`TrustedWorkloadSettings::to_workload`].
    pub fn trusted_workloads(&self) -> Result<Vec<TrustedWorkload>> {
        self.trusted_workloads
            .iter()
            .map(TrustedWorkloadSettings::to_workload)
            .collect()
    }

    /// The environment of the integrations.
    #[must_use]
    pub fn environment(&self) -> &str {
        self.environment.as_deref().unwrap_or(DEFAULT_ENVIRONMENT)
    }

    /// Checks the section. An app that deserializes the section inside its
    /// own config calls this after the parse.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] that names the key that is wrong:
    /// - an integration key that is empty, has a character other than
    ///   `A-Z a-z 0-9 . _ -`, or comes twice;
    /// - a `*_env` value that is not an upper-case variable name;
    /// - a remote URL or an `app_link` that is not `https`, or that has a
    ///   user, a query or a fragment;
    /// - in the remote mode, `bind`, `catalog`, `client_id`,
    ///   `client_secret_env`, `scopes`, `app_link`, a trusted issuer, a
    ///   trusted workload or `txn_token`, which the remote keeps;
    /// - a trusted workload that [`TrustedWorkloadSettings::to_workload`]
    ///   refuses;
    /// - a `txn_token.key_env` that is not an upper-case variable name;
    /// - a trusted issuer that [`TrustedIssuerSettings::to_issuer`]
    ///   refuses;
    /// - a signal issuer that [`SignalIssuerSettings::to_issuer`] refuses,
    ///   or a bad `authorization_env` name. The variable is read later.
    pub fn validate(&self) -> Result<()> {
        if let Some(env) = &self.environment
            && !is_key(env)
        {
            return Err(invalid("environment", "must be a plain id"));
        }
        let mut seen = BTreeSet::new();
        for i in &self.integrations {
            i.validate()?;
            if !seen.insert(i.key.as_str()) {
                return Err(invalid("integration.key", "must be unique"));
            }
        }
        self.validate_token_trust()?;
        if let Some(t) = &self.txn_token
            && !is_variable(&t.key_env)
        {
            return Err(invalid(
                "txn_token.key_env",
                "must be an upper-case variable name",
            ));
        }
        let mut transmitters = BTreeSet::new();
        for t in &self.signal_issuers {
            if let Some(var) = &t.authorization_env
                && !is_variable(var)
            {
                return Err(invalid(
                    "signal_issuer.authorization_env",
                    "must be an upper-case variable name",
                ));
            }
            // The check reads no variable: a placeholder stands in for it.
            t.to_issuer(|_| Some("set".to_owned()))?;
            if !transmitters.insert(t.issuer.as_str()) {
                return Err(invalid("signal_issuer.issuer", "must be unique"));
            }
        }
        if let Some(t) = &self.signal_transmitter {
            t.validate()?;
        }
        if let Some(remote) = &self.remote {
            remote.validate()?;
            if self.signal_transmitter.is_some() {
                return Err(remote_only("signal_transmitter"));
            }
            if !self.trusted_issuers.is_empty() {
                return Err(remote_only("trusted_issuer"));
            }
            if !self.trusted_workloads.is_empty() {
                return Err(remote_only("trusted_workload"));
            }
            if self.txn_token.is_some() {
                return Err(remote_only("txn_token"));
            }
            if !self.signal_issuers.is_empty() {
                return Err(remote_only("signal_issuer"));
            }
            if self.bind.is_some() {
                return Err(remote_only("bind"));
            }
            if self.catalog.is_some() {
                return Err(remote_only("catalog"));
            }
            for i in &self.integrations {
                if let Some(key) = i.remote_only_key() {
                    return Err(remote_only(key));
                }
            }
        }
        Ok(())
    }

    /// Checks the trusted ID-JAG issuers and the trusted workload issuers:
    /// each one valid, no issuer listed twice.
    fn validate_token_trust(&self) -> Result<()> {
        let mut issuers = BTreeSet::new();
        for t in &self.trusted_issuers {
            t.to_issuer()?;
            if !issuers.insert(t.issuer.as_str()) {
                return Err(invalid("trusted_issuer.issuer", "must be unique"));
            }
        }
        let mut workloads = BTreeSet::new();
        for t in &self.trusted_workloads {
            t.to_workload()?;
            if !workloads.insert(t.issuer.as_str()) {
                return Err(invalid("trusted_workload.issuer", "must be unique"));
            }
        }
        Ok(())
    }
}

impl RemoteSettings {
    /// Checks the URL and the variable name.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] that names the key that is wrong.
    pub fn validate(&self) -> Result<()> {
        check_https_url("remote.url", &self.url, "https://sm.example.com")?;
        if !is_variable(&self.token_env) {
            return Err(invalid(
                "remote.token_env",
                "must be an upper-case variable name",
            ));
        }
        Ok(())
    }
}

/// Checks that `value` is an `https` URL with a host, and with no user, no
/// password, no query and no fragment.
fn check_https_url(key: &str, value: &str, example: &str) -> Result<()> {
    let url = url::Url::parse(value)
        .map_err(|_| invalid(key, &format!("must be a URL such as {example}")))?;
    if url.scheme() != "https" || url.host_str().is_none() {
        return Err(invalid(key, "must be an https URL with a host"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(invalid(key, "must not hold a user or a password"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(invalid(key, "must have no query and no fragment"));
    }
    Ok(())
}

fn invalid(key: &str, why: &str) -> Error {
    Error::Invalid(format!("san_mateo.{key}: {why}"))
}

fn remote_only(key: &str) -> Error {
    invalid(key, "is not allowed with remote: the remote keeps it")
}

/// Whether `s` is an integration key or an environment id.
fn is_key(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Whether `name` is a plain upper-case environment variable name.
fn is_variable(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_uppercase() || b == b'_')
        && bytes.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

impl SanMateo {
    /// Makes the integrations of `env` match `settings`: adds the new ones
    /// and updates the client id, the scopes, the client secret and the app
    /// link of the others. It never deletes an integration. `secret` reads a variable,
    /// for example `|k| std::env::var(k).ok()`.
    ///
    /// An integration with no `client_secret_env` keeps its sealed secret.
    /// One with no `app_link` keeps its stored link. The link goes into the
    /// custom config under [`APP_LINK`], and the other custom keys stay.
    ///
    /// # Errors
    ///
    /// - [`Error::Invalid`] that names the variable when a
    ///   `client_secret_env` variable is unset or empty. Then nothing
    ///   changes.
    /// - [`Error::Invalid`] when a stored integration has another provider.
    /// - The errors of [`SanMateo::create_integration`] and
    ///   [`SanMateo::update_integration`].
    pub async fn apply_integrations(
        &self,
        env: &str,
        settings: &[IntegrationSettings],
        secret: impl Fn(&str) -> Option<String>,
    ) -> Result<Vec<Applied>> {
        // Read every variable first, so that a missing one changes nothing.
        let mut secrets = Vec::with_capacity(settings.len());
        for i in settings {
            secrets.push(match &i.client_secret_env {
                Some(var) => Some(Secret::new(
                    secret(var)
                        .filter(|v| !v.trim().is_empty())
                        .ok_or_else(|| {
                            Error::Invalid(format!(
                                "integration {}: the variable {var} is unset",
                                i.key
                            ))
                        })?,
                )),
                None => None,
            });
        }
        let mut applied = Vec::with_capacity(settings.len());
        for (i, client_secret) in settings.iter().zip(secrets) {
            match self.get_integration(env, &i.key).await {
                Ok(current) if current.provider != i.provider => {
                    return Err(Error::Invalid(format!(
                        "integration {}: it is stored with provider {}, not {}",
                        i.key, current.provider, i.provider
                    )));
                }
                Ok(current) => {
                    let custom = i.app_link.as_ref().map(|link| {
                        let mut custom = current.custom;
                        custom.insert(APP_LINK.to_owned(), link.clone());
                        custom
                    });
                    let patch = IntegrationPatch {
                        // An empty id clears the stored one.
                        client_id: Some(i.client_id.clone().unwrap_or_default()),
                        client_secret,
                        scopes: Some(i.scopes.clone()),
                        custom,
                        ..IntegrationPatch::default()
                    };
                    self.update_integration(env, &i.key, patch).await?;
                    applied.push(Applied::Updated(i.key.clone()));
                }
                Err(Error::UnknownIntegration(_)) => {
                    let input = NewIntegration {
                        unique_key: i.key.clone(),
                        provider: i.provider.clone(),
                        client_id: i.client_id.clone(),
                        client_secret,
                        scopes: i.scopes.clone(),
                        custom: i
                            .app_link
                            .iter()
                            .map(|link| (APP_LINK.to_owned(), link.clone()))
                            .collect(),
                        ..NewIntegration::default()
                    };
                    self.create_integration(env, input).await?;
                    applied.push(Applied::Created(i.key.clone()));
                }
                Err(e) => return Err(e),
            }
        }
        Ok(applied)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const LOCAL: &str = r#"
environment = "prod"
bind = "127.0.0.1:3003"
catalog = "providers.yaml"

[[integration]]
key = "github"
provider = "github"
client_id = "Iv1.abc"
client_secret_env = "GITHUB_CLIENT_SECRET"
scopes = ["repo"]

[[integration]]
key = "pat"
provider = "github-pat"
"#;

    #[cfg(feature = "aws-lc")]
    #[test]
    fn a_txn_token_table_reads_its_key_from_the_environment() {
        let doc = "[san_mateo]\nenvironment = \"prod\"\n\n[san_mateo.txn_token]\n\
                   key_env = \"TXN_KEY\"\nkid = \"k1\"\nintent = true\n\
                   integrations = [{ key = \"billing\", audience = \"billing.acme\" }]\n";
        let s = Settings::from_document_str(doc).unwrap();
        let t = s.txn_token.as_ref().unwrap();
        assert_eq!(t.ttl_ms, crate::service::DEFAULT_TXN_TOKEN_TTL_MS);
        let pem = crate::jwt::testing::rsa_pem();
        let config = t
            .to_config(|v| (v == "TXN_KEY").then(|| pem.clone()))
            .unwrap();
        assert_eq!(config.kid, "k1");
        assert!(config.intent);
        assert_eq!(config.audience_of("billing"), Some("billing.acme"));
        let e = t.to_config(|_| None).unwrap_err();
        assert!(e.to_string().contains("san_mateo.txn_token.key_env"));
        let e = t.to_config(|_| Some("not a key".to_owned())).unwrap_err();
        assert!(e.to_string().contains("san_mateo.txn_token"));
        assert!(!e.to_string().contains("not a key"));
    }

    #[test]
    fn a_txn_token_table_is_checked() {
        let bad_var = "[san_mateo.txn_token]\nkey_env = \"lower\"\nkid = \"k\"\n\
                       integrations = []\n";
        let e = Settings::from_document_str(bad_var).unwrap_err();
        assert!(e.to_string().contains("txn_token.key_env"));
        let remote = "[san_mateo]\nremote = { url = \"https://sm.example.com\", token_env = \"T\" }\n\n\
                      [san_mateo.txn_token]\nkey_env = \"K\"\nkid = \"k\"\nintegrations = []\n";
        let e = Settings::from_document_str(remote).unwrap_err();
        assert!(e.to_string().contains("txn_token"), "{e}");
        let unknown =
            "[san_mateo.txn_token]\nkey_env = \"K\"\nkid = \"k\"\nintegrations = []\nx = 1\n";
        assert!(Settings::from_document_str(unknown).is_err());
    }

    #[test]
    fn a_document_gives_its_san_mateo_table() {
        let doc = "[app]\nname = \"x\"\n\n[san_mateo]\nenvironment = \"prod\"\n\n\
                   [[san_mateo.integration]]\nkey = \"gh\"\nprovider = \"github\"\n";
        let s = Settings::from_document_str(doc).unwrap();
        assert_eq!(s.environment(), "prod");
        assert_eq!(s.integrations[0].key, "gh");
        let e = Settings::from_document_str("[app]\n").unwrap_err();
        assert!(e.to_string().contains("[san_mateo]"));
        let e = Settings::from_document_str("[san_mateo]\nbad = 1\n").unwrap_err();
        assert!(e.to_string().contains("unknown field"));
        let e = Settings::from_document_str("[san_mateo]\nenvironment = \"a b\"\n").unwrap_err();
        assert!(e.to_string().contains("san_mateo.environment"));
    }

    #[test]
    fn a_local_section_parses() {
        let s = Settings::from_toml_str(LOCAL).unwrap();
        assert_eq!(s.environment(), "prod");
        assert_eq!(s.integrations.len(), 2);
        assert_eq!(
            s.integrations[0].client_secret_env.as_deref(),
            Some("GITHUB_CLIENT_SECRET")
        );
        assert!(s.integrations[1].scopes.is_empty());
        assert_eq!(Settings::default().environment(), DEFAULT_ENVIRONMENT);
    }

    #[test]
    fn a_remote_section_parses_with_either_variable_key() {
        for key in ["token_env", "bearer_env"] {
            let text = format!(
                "remote = {{ url = \"https://sm.example.com/base\", {key} = \"SM_TOKEN\" }}\n\
                 [[integration]]\nkey = \"github\"\nprovider = \"github\"\n"
            );
            let s = Settings::from_toml_str(&text).unwrap();
            assert_eq!(s.remote.unwrap().token_env, "SM_TOKEN");
        }
    }

    #[test]
    fn bad_sections_name_the_key() {
        let remote = "remote = { url = \"https://sm.example.com\", token_env = \"T\" }\n";
        let one = "[[integration]]\nkey = \"github\"\nprovider = \"github\"\n";
        for (text, key) in [
            (
                "[[integration]]\nkey = \"\"\nprovider = \"x\"\n",
                "integration.key",
            ),
            (
                "[[integration]]\nkey = \"a b\"\nprovider = \"x\"\n",
                "integration.key",
            ),
            (&format!("{one}{one}"), "integration.key"),
            (
                "[[integration]]\nkey = \"a\"\nprovider = \" \"\n",
                "integration.provider",
            ),
            (
                "[[integration]]\nkey = \"a\"\nprovider = \"x\"\nclient_secret_env = \"lower\"\n",
                "integration.client_secret_env",
            ),
            ("environment = \"a/b\"\n", "environment"),
            (
                "remote = { url = \"http://sm.example.com\", token_env = \"T\" }\n",
                "remote.url",
            ),
            (
                "remote = { url = \"https://u:p@sm.example.com\", token_env = \"T\" }\n",
                "remote.url",
            ),
            (
                "remote = { url = \"https://sm.example.com/?a=1\", token_env = \"T\" }\n",
                "remote.url",
            ),
            (
                "remote = { url = \"not a url\", token_env = \"T\" }\n",
                "remote.url",
            ),
            (
                "remote = { url = \"https://sm.example.com\", token_env = \"t\" }\n",
                "remote.token_env",
            ),
            (&format!("bind = \"127.0.0.1:1\"\n{remote}"), "bind"),
            (&format!("catalog = \"c.yaml\"\n{remote}"), "catalog"),
            (
                &format!(
                    "{remote}[[integration]]\nkey = \"a\"\nprovider = \"x\"\nclient_id = \"i\"\n"
                ),
                "integration.client_id",
            ),
            (
                &format!(
                    "{remote}[[integration]]\nkey = \"a\"\nprovider = \"x\"\nclient_secret_env = \"S\"\n"
                ),
                "integration.client_secret_env",
            ),
            (
                &format!(
                    "{remote}[[integration]]\nkey = \"a\"\nprovider = \"x\"\nscopes = [\"r\"]\n"
                ),
                "integration.scopes",
            ),
            (
                &format!("{remote}{one}app_link = \"https://github.com/apps/a\"\n"),
                "integration.app_link",
            ),
        ] {
            let e = Settings::from_toml_str(text).unwrap_err().to_string();
            assert!(e.contains(&format!("san_mateo.{key}")), "{key}: {e}");
        }
    }

    #[test]
    fn an_app_link_is_an_https_url_with_no_query() {
        let file = |link: &str| {
            format!(
                "[[integration]]\nkey = \"app\"\nprovider = \"github-app\"\napp_link = '{link}'\n"
            )
        };
        for link in [
            "https://github.com/apps/a",
            "https://github.example.com/github-apps/a/",
        ] {
            let s = Settings::from_toml_str(&file(link)).unwrap();
            assert_eq!(s.integrations[0].app_link.as_deref(), Some(link));
        }
        for link in [
            "",
            "github.com/apps/a",
            "http://github.com/apps/a",
            "https://u:p@github.com/apps/a",
            "https://github.com/apps/a?",
            "https://github.com/apps/a?state=x",
            "https://github.com/apps/a#x",
            "https://github.com/apps/a ",
            "https://github.com\\apps\\a",
        ] {
            let e = Settings::from_toml_str(&file(link))
                .unwrap_err()
                .to_string();
            assert!(e.contains("san_mateo.integration.app_link"), "{link}: {e}");
        }
    }

    const ISSUER: &str = r#"
[[trusted_issuer]]
issuer = "https://acme.okta.com"
jwks_uri = "https://acme.okta.com/oauth2/v1/keys"
end_user = "aud_sub"
end_user_prefix = "acme:"
clients = ["https://agent.example.com/client.json"]
mcp_scopes = ["environment:mcp"]
integrations = [{ key = "github", write = true }]
max_uses = 100
require_purpose = true
approval = "writes"
"#;

    #[test]
    fn a_trusted_issuer_parses_with_defaults() {
        let s = Settings::from_toml_str(ISSUER).unwrap();
        let issuers = s.trusted_issuers().unwrap();
        assert_eq!(issuers.len(), 1);
        let t = &issuers[0];
        assert_eq!(t.issuer, "https://acme.okta.com");
        assert_eq!(t.end_user, EndUserClaim::AudSub);
        assert_eq!(t.expires_in_ms, DEFAULT_ID_JAG_TOKEN_TTL_MS);
        assert_eq!(t.max_uses, Some(100));
        assert!(t.require_purpose);
        assert_eq!(t.approval, ApprovalMode::Writes);
        assert!(t.integrations[0].write);
        let inline = "[[trusted_issuer]]
issuer = \"https://idp\"\n\
                      jwks = '{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\",\
                      \"x\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\
                      \"y\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}]}'\n\
                      integrations = [{ key = \"a\", write = false }]\n";
        let s = Settings::from_toml_str(inline).unwrap();
        let t = &s.trusted_issuers().unwrap()[0];
        assert!(t.jwks.is_some());
        assert!(!t.require_purpose, "the default asks for no purpose");
        assert_eq!(t.approval, ApprovalMode::None, "the default holds no call");
    }

    const TRANSMITTER: &str = r#"
[[signal_issuer]]
issuer = "https://acme.okta.com"
jwks_uri = "https://acme.okta.com/oauth2/v1/keys"
subject = "email"
end_user_prefix = "acme:"
authorization_env = "ACME_SSF_AUTH"
"#;

    #[test]
    fn a_signal_issuer_parses_and_reads_its_secret() {
        let s = Settings::from_toml_str(TRANSMITTER).unwrap();
        let get = |k: &str| (k == "ACME_SSF_AUTH").then(|| "Bearer abc".to_owned());
        let t = &s.signal_issuers(get).unwrap()[0];
        assert_eq!(t.issuer, "https://acme.okta.com");
        assert_eq!(t.subject, SignalSubject::Email);
        assert_eq!(t.end_user_prefix, "acme:");
        assert_eq!(
            t.authorization.as_ref().map(Secret::expose),
            Some("Bearer abc")
        );
        assert_eq!(t.audience, None);
        let e = s.signal_issuers(|_| None).unwrap_err().to_string();
        assert!(e.contains("ACME_SSF_AUTH"), "{e}");
        assert!(!e.contains("abc"));
        let e = s.signal_issuers(|_| Some(String::new())).unwrap_err();
        assert!(e.to_string().contains("ACME_SSF_AUTH"));
        let plain = Settings::from_toml_str(
            "[[signal_issuer]]\nissuer = \"https://idp\"\njwks_uri = \"https://idp/keys\"\n",
        )
        .unwrap();
        let t = &plain.signal_issuers(|_| None).unwrap()[0];
        assert_eq!(t.subject, SignalSubject::IssSub);
        assert!(t.authorization.is_none());
    }

    #[test]
    fn a_signal_transmitter_reads_its_key_and_stream_secrets() {
        let text = "[signal_transmitter]\nsigning_key_env = \"SSF_KEY\"\nkey_id = \"k1\"\n\
                    [[signal_transmitter.stream]]\nendpoint_url = \"https://rp.example.com/ssf\"\n\
                    authorization_env = \"RP_AUTH\"\n";
        let s = Settings::from_toml_str(text).unwrap();
        let t = s.signal_transmitter.as_ref().unwrap();
        let pem = include_str!("../tests/data/test-only-rsa-pkcs1.pem");
        let get = |k: &str| match k {
            "SSF_KEY" => Some(pem.to_owned()),
            "RP_AUTH" => Some("Bearer rp".to_owned()),
            _ => None,
        };
        let built = t.to_transmitter(get).unwrap();
        assert_eq!(built.key_id, "k1");
        assert_eq!(built.streams.len(), 1);
        assert_eq!(
            built.streams[0].authorization.as_ref().map(Secret::expose),
            Some("Bearer rp")
        );
        let e = t
            .to_transmitter(|k| get(k).filter(|_| k != "RP_AUTH"))
            .unwrap_err();
        assert!(e.to_string().contains("RP_AUTH"), "{e}");
        let e = t
            .to_transmitter(|k| {
                (k == "SSF_KEY")
                    .then(|| "not a key".to_owned())
                    .or_else(|| get(k))
            })
            .unwrap_err()
            .to_string();
        assert!(e.contains("signing_key"), "{e}");
        assert!(!e.contains("not a key"));
        for bad in [
            "[signal_transmitter]\nsigning_key_env = \"lower\"\nkey_id = \"k\"\n",
            "[signal_transmitter]\nsigning_key_env = \"K\"\nkey_id = \" \"\n",
            "remote = { url = \"https://sm.example.com\", token_env = \"T\" }\n\
             [signal_transmitter]\nsigning_key_env = \"K\"\nkey_id = \"k\"\n",
        ] {
            assert!(Settings::from_toml_str(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn bad_signal_issuers_are_refused() {
        let remote = "remote = { url = \"https://sm.example.com\", token_env = \"T\" }\n";
        for (text, why) in [
            (format!("{TRANSMITTER}{TRANSMITTER}"), "must be unique"),
            (format!("{remote}{TRANSMITTER}"), "remote"),
            (
                "[[signal_issuer]]\nissuer = \"https://idp\"\njwks = \"not json\"\n".to_owned(),
                "JSON",
            ),
            (
                "[[signal_issuer]]\nissuer = \"https://idp\"\n".to_owned(),
                "jwks_uri or jwks",
            ),
            (
                "[[signal_issuer]]\nissuer = \"https://idp\"\n\
                 jwks_uri = \"https://idp/keys\"\nauthorization_env = \"lower\"\n"
                    .to_owned(),
                "authorization_env",
            ),
            (
                "[[signal_issuer]]\nissuer = \"https://idp\"\n\
                 jwks_uri = \"https://idp/keys\"\nsubject = \"phone\"\n"
                    .to_owned(),
                "unknown variant",
            ),
        ] {
            let e = Settings::from_toml_str(&text).unwrap_err().to_string();
            assert!(e.contains(why), "{why}: {e}");
        }
    }

    #[test]
    fn a_trusted_workload_parses_with_defaults() {
        let keys = crate::jwt::testing::SigningKey::p256("k")
            .jwks()
            .to_string();
        let text = format!(
            "[[trusted_workload]]\nissuer = \"https://spire.example.org\"\n\
             jwks = '{keys}'\ntrust_domain = \"example.org\"\n\
             integrations = [{{ key = \"github\", write = true }}]\n"
        );
        let s = Settings::from_toml_str(&text).unwrap();
        let w = &s.trusted_workloads().unwrap()[0];
        assert_eq!(w.trust_domain.as_deref(), Some("example.org"));
        assert!(w.single_use, "single use by default");
        assert_eq!(
            w.max_assertion_life_ms,
            crate::service::DEFAULT_WORKLOAD_ASSERTION_LIFE_MS
        );
        assert_eq!(w.expires_in_ms, DEFAULT_ID_JAG_TOKEN_TTL_MS);
        assert_eq!(w.approval, ApprovalMode::None, "no call waits by default");
        let held = Settings::from_toml_str(&format!("{text}approval = \"writes\"\n")).unwrap();
        assert_eq!(
            held.trusted_workloads().unwrap()[0].approval,
            ApprovalMode::Writes
        );
        let twice = format!("{text}{text}");
        assert!(Settings::from_toml_str(&twice).is_err(), "an issuer twice");
        let remote =
            format!("{text}[remote]\nurl = \"https://sm.example.com\"\ntoken_env = \"SM_TOKEN\"\n");
        assert!(Settings::from_toml_str(&remote).is_err(), "remote mode");
        let bad = text.replace("example.org\"\n", "Example.org\"\n");
        assert!(Settings::from_toml_str(&bad).is_err(), "a bad trust domain");
    }

    #[test]
    fn bad_trusted_issuers_are_refused() {
        let remote = "remote = { url = \"https://sm.example.com\", token_env = \"T\" }\n";
        for (text, why) in [
            (format!("{ISSUER}{ISSUER}"), "must be unique"),
            (format!("{remote}{ISSUER}"), "remote"),
            (
                "[[trusted_issuer]]\nissuer = \"https://idp\"\njwks = \"not json\"\n\
                 mcp_scopes = [\"environment:mcp\"]\n"
                    .to_owned(),
                "JSON",
            ),
            (
                "[[trusted_issuer]]\nissuer = \"https://idp\"\n\
                 jwks_uri = \"https://idp/keys\"\n"
                    .to_owned(),
                "mcp_scopes or integrations",
            ),
            (
                "[[trusted_issuer]]\nissuer = \"https://idp\"\n\
                 jwks_uri = \"https://idp/keys\"\nend_user = \"name\"\n"
                    .to_owned(),
                "unknown variant",
            ),
        ] {
            let e = Settings::from_toml_str(&text).unwrap_err().to_string();
            assert!(e.contains(why), "{why}: {e}");
        }
    }

    #[test]
    fn an_unknown_key_and_a_secret_value_are_refused() {
        for text in [
            "unknown = 1\n",
            "[[integration]]\nkey = \"a\"\nprovider = \"x\"\nclient_secret = \"plain\"\n",
            "remote = { url = \"https://sm.example.com\", token = \"smg_plain\" }\n",
        ] {
            let e = Settings::from_toml_str(text).unwrap_err().to_string();
            assert!(e.contains("unknown field"), "{e}");
            assert!(!e.contains("smg_plain") || e.contains("unknown field `token`"));
        }
    }
}
