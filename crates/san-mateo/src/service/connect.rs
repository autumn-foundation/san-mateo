//! Connect sessions and auth flows: `OAuth2`, client credentials, API key,
//! Basic and no auth.

use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::Duration;
use serde_json::{Map, Value, json};

use super::{
    CONNECT_TOKEN_PREFIX, ConnectOptions, ConnectSession, ConnectSessionCreated,
    ConnectSessionInput, Connection, ImportConnection, OAuthStart, OWN_CALLBACK, SanMateo, invalid,
};
use crate::credentials::{ClientCredentials, Credentials, OAuth2Credentials};
use crate::error::{Error, Result};
use crate::model::{ConnectionKey, IntegrationDefaults};
use crate::oauth2;
use crate::policy::session_live;
use crate::provider::{AuthMode, Provider, compile_pattern};
use crate::secret::Secret;
use crate::store::{ConnectSessionRow, ConnectionRow, IntegrationRow, OAuthSessionRow};
use crate::template;
use crate::transport::{HttpRequest, HttpResponse};
use crate::webhook::{AuthEvent, AuthOperation, ErrorPayload, WebhookEvent};

/// The largest length of a connection id.
const MAX_CONNECTION_ID_LEN: usize = 255;

/// Authorization parameters that only San Mateo sets. An end user cannot set
/// them. Session defaults from the developer can.
const RESERVED_PARAMS: &[&str] = &[
    "client_id",
    "client_secret",
    "redirect_uri",
    "state",
    "scope",
    "response_type",
    "code_challenge",
    "code_challenge_method",
];

/// Providers that take user scopes in a `user_scope` parameter.
const USER_SCOPE_PROVIDERS: &[&str] = &["slack"];

/// Hosts that no safe host pattern accepts.
const PROBE_HOSTS: &[&str] = &["san-mateo-probe.invalid", "sanmateoprobe"];

/// Returns `true` when `pattern` fixes the domain of the host in `value`.
///
/// The pattern must reject all probe hosts. It must also reject `value`
/// with its host, or the last two labels of its host, replaced by a probe
/// host. A pattern for a full URL, such as `^https://.*$`, rejects a bare
/// probe host, but it accepts `https://san-mateo-probe.invalid`. Thus it
/// does not fix the domain.
fn pattern_fixes_domain(pattern: &str, value: &str) -> bool {
    let Ok(re) = compile_pattern(pattern) else {
        return false;
    };
    // A match that stops at the step limit does not prove a refusal.
    let accepts = |host: &str| re.is_match(host).unwrap_or(true);
    if PROBE_HOSTS.iter().any(|h| accepts(h)) {
        return false;
    }
    domain_probes(value).is_some_and(|probes| !probes.iter().any(|p| accepts(p)))
}

/// Returns `value` with another domain in it: once with its host replaced
/// by a probe host, and once with the last two labels of its host replaced.
/// Returns `None` when the host has no dot, or when the host of `value` as
/// a URL is not in its text (for example a punycode, percent-encoded or
/// numeric host). Then the check cannot swap the domain, so the pattern
/// does not fix it.
fn domain_probes(value: &str) -> Option<Vec<String>> {
    let lower = value.to_ascii_lowercase();
    let host = url::Url::parse(&lower)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .map_or_else(
            || {
                lower
                    .split(['/', ':', '?', '#', '@'])
                    .next()
                    .unwrap_or_default()
                    .to_owned()
            },
            |h| h.trim_start_matches('[').trim_end_matches(']').to_owned(),
        );
    if !host.contains('.') {
        return None;
    }
    let at = lower.find(&host)?;
    let labels: Vec<&str> = host.split('.').collect();
    let keep = labels.len().saturating_sub(2);
    let probe = PROBE_HOSTS[0];
    let site = if keep == 0 {
        probe.to_owned()
    } else {
        format!("{}.{probe}", labels[..keep].join("."))
    };
    let (head, tail) = (&value[..at], &value[at + host.len()..]);
    Some(
        [probe.to_owned(), site]
            .iter()
            .map(|h| format!("{head}{h}{tail}"))
            .collect(),
    )
}

/// Returns the URL templates of a provider.
///
/// `MCP_OAUTH2` has none here: the end user can give any public MCP server.
/// Its token goes only to that server, and the client secret of the
/// integration goes only to the pinned issuer (ADR 0064).
///
/// `ATPROTO_OAUTH2` has none too: the server of an account is where its DID
/// document says. A client assertion is good only for the server that gets
/// it, and a token only with the key of its connection (ADR 0066).
fn url_templates(provider: &Provider) -> Vec<&str> {
    if matches!(
        provider.auth_mode,
        AuthMode::McpOAuth2 | AuthMode::AtprotoOAuth2
    ) {
        return Vec::new();
    }
    let mut out: Vec<&str> = Vec::new();
    out.extend(provider.authorization_url.as_deref());
    match &provider.token_url {
        Some(crate::provider::TokenUrl::One(u)) => out.push(u),
        Some(crate::provider::TokenUrl::ByMode(m)) => out.extend(m.values().map(String::as_str)),
        None => {}
    }
    out.extend(provider.refresh_url.as_deref());
    out.extend(step_url_templates(provider));
    out.extend(provider.request_url.as_deref());
    out.extend(provider.base_url());
    if let Some(v) = provider
        .proxy
        .as_ref()
        .and_then(|p| p.verification.as_ref())
    {
        out.extend(v.base_url_override.as_deref());
    }
    out
}

/// The URL templates of the additional token calls. A URL that starts with a
/// value of an earlier reply is not here: the provider sets its host.
fn step_url_templates(provider: &Provider) -> impl Iterator<Item = &str> {
    let steps = provider.additional_steps.iter();
    steps
        .map(|s| s.token_url.as_str())
        .filter(|u| !u.starts_with("${step"))
}

/// Returns the URL templates that get a secret of the integration: the
/// token URLs and the refresh URL. A token request sends the client
/// secret, or a JWT signed with the app key, to them.
///
/// For `OAUTH1`, each URL of the provider gets a request signed with the
/// consumer secret, and a `PLAINTEXT` signature is the consumer secret.
/// Thus all URL templates get a secret of the integration.
pub(super) fn secret_url_templates(provider: &Provider) -> Vec<&str> {
    if matches!(provider.auth_mode, AuthMode::OAuth1 | AuthMode::McpOAuth2) {
        return url_templates(provider);
    }
    let mut out: Vec<&str> = Vec::new();
    match &provider.token_url {
        Some(crate::provider::TokenUrl::One(u)) => out.push(u),
        Some(crate::provider::TokenUrl::ByMode(m)) => out.extend(m.values().map(String::as_str)),
        None => {}
    }
    out.extend(provider.refresh_url.as_deref());
    out.extend(step_url_templates(provider));
    out
}

/// Checks one connection config value against its catalog schema.
fn check_field(name: &str, schema: &crate::provider::FieldSchema, value: &str) -> Result<()> {
    if let Some(pattern) = &schema.pattern {
        let re = compile_pattern(pattern)
            .map_err(|_| Error::Internal(format!("the catalog pattern of {name} is not valid")))?;
        // A match that stops at the step limit is a refusal.
        let fits = |text: &str| re.is_match(text).unwrap_or(false);
        if !fits(value) {
            // The pattern is hard to read. Give the catalog example too, but
            // only one that passes.
            let example = schema
                .example
                .as_deref()
                .filter(|e| fits(e))
                .map(|e| format!(" (example: {e})"))
                .unwrap_or_default();
            return Err(invalid(format!(
                "connection config {name} does not match its pattern {pattern}{example}"
            )));
        }
    }
    if !schema.allowed.is_empty() && !schema.allowed.iter().any(|a| a == value) {
        return Err(invalid(format!(
            "connection config {name} is not an allowed value; use one of: {}",
            schema.allowed.join(", ")
        )));
    }
    Ok(())
}

/// Returns `true` for a connection config key that an end user must not
/// set: a key that San Mateo fills (`automated`), or a key that routes
/// inbound webhooks. Such a value binds the connection to an account at the
/// provider. An end user who sets it can get the webhooks of another
/// tenant. The session defaults of the developer can still set it.
fn bound_key(provider: &Provider, key: &str) -> bool {
    provider
        .connection_config
        .get(key)
        .is_some_and(|s| s.automated.unwrap_or(false))
        || provider
            .inbound_webhook
            .as_ref()
            .is_some_and(|w| w.routing.iter().any(|r| r.connection_config == key))
}

/// Returns `true` for a connection config value that is not given: null or
/// an empty text. A template reads both as a missing value.
fn is_blank(value: &Value) -> bool {
    value.is_null() || value.as_str().is_some_and(str::is_empty)
}

/// Returns `true` when the holder of a connect session token can read a
/// session default for the connection config key `key`.
///
/// A person can type a value for a declared field that is not `secret` and
/// not `automated`, so its value is no secret of the developer. Only the
/// developer can set the other keys.
fn default_is_readable(provider: Option<&Provider>, key: &str) -> bool {
    provider
        .and_then(|p| p.connection_config.get(key))
        .is_some_and(|s| !s.secret.unwrap_or(false) && !s.automated.unwrap_or(false))
}

/// Returns `true` for a valid connection id: 1 to 255 printable chars.
pub(crate) fn valid_connection_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_CONNECTION_ID_LEN && !id.chars().any(char::is_control)
}

/// The state of a flow from a provider URL or a callback query. An
/// `OAuth1` flow has no state: its temporary token finds the flow.
///
/// RFC 5849 defines no callback for a denial. X/Twitter sends the temporary
/// token only as `denied`, with no `oauth_token`.
fn flow_state(query: &BTreeMap<String, String>) -> Option<String> {
    let get = |k: &str| query.get(k).filter(|s| !s.is_empty());
    get("state").cloned().or_else(|| {
        get("oauth_token")
            .or_else(|| get("denied"))
            .map(|t| super::modes::oauth1_state(t))
    })
}

fn to_session(row: ConnectSessionRow) -> ConnectSession {
    ConnectSession {
        id: row.id,
        environment: row.environment,
        end_user: row.end_user,
        organization: row.organization,
        allowed_integrations: row.allowed_integrations,
        integrations_config_defaults: row.integrations_config_defaults,
        tags: row.tags,
        webhook_url_override: row.webhook_url_override,
        reconnect: row.reconnect,
        expires_at: row.expires_at,
    }
}

/// The callback that a browser came to.
#[derive(Clone, Copy)]
enum Callback<'a> {
    /// The callback of all integrations.
    Shared,
    /// The callback of one integration, by its key.
    Integration(&'a str),
    /// The callback of one issuer: the integration key and the issuer tag.
    Issuer(&'a str, &'a str),
}

/// The parts of a connect call after the session and integration checks.
pub(super) struct Target {
    pub(super) session: ConnectSession,
    pub(super) integration: IntegrationRow,
    pub(super) provider: Arc<Provider>,
    pub(super) defaults: IntegrationDefaults,
}

impl Target {
    pub(super) fn connection_id(&self, san: &SanMateo) -> String {
        self.session.reconnect.as_ref().map_or_else(
            || san.inner.entropy.uuid().to_string(),
            |k| k.connection_id.clone(),
        )
    }
}

impl SanMateo {
    /// Checks a webhook URL from a caller: HTTPS and a public host.
    pub(crate) fn check_webhook_url(&self, url: &str) -> Result<()> {
        let parsed = url::Url::parse(url).map_err(|_| invalid("the webhook URL is not valid"))?;
        match parsed.scheme() {
            "https" => {}
            "http" if self.inner.config.proxy.allow_plain_http => {}
            _ => return Err(invalid("the webhook URL must use https")),
        }
        // No internal hosts: a webhook carries a signed body.
        crate::proxy::check_upstream(url, None, false, &self.inner.config.proxy)
    }

    fn connect_link(&self, token: &str) -> String {
        let base = self.inner.config.connect_url.clone().unwrap_or_else(|| {
            format!(
                "{}/connect",
                self.inner.config.server_url.trim_end_matches('/')
            )
        });
        format!("{base}?session_token={token}")
    }

    async fn insert_session(
        &self,
        env: &str,
        input: ConnectSessionInput,
        reconnect: Option<ConnectionKey>,
    ) -> Result<ConnectSessionCreated> {
        self.environment(env)?;
        for key in &input.allowed_integrations {
            self.integration_row(env, key).await?;
        }
        if let Some(url) = &input.webhook_url_override {
            self.check_webhook_url(url)?;
        }
        let token = format!("{CONNECT_TOKEN_PREFIX}{}", self.inner.entropy.hex(32));
        let now = self.now();
        let ttl = Duration::from_std(self.inner.config.connect_session_ttl)
            .unwrap_or(Duration::minutes(30));
        let expires_at = now + ttl;
        let allowed = match &reconnect {
            Some(k) => vec![k.provider_config_key.clone()],
            None => input.allowed_integrations,
        };
        self.inner
            .store
            .insert_connect_session(ConnectSessionRow {
                id: self.inner.entropy.uuid(),
                environment: env.to_owned(),
                token_hash: self.inner.keys.lookup_hash(&token),
                end_user: input.end_user,
                organization: input.organization,
                allowed_integrations: allowed,
                integrations_config_defaults: input.integrations_config_defaults,
                tags: input.tags,
                webhook_url_override: input.webhook_url_override,
                reconnect,
                created_at: now,
                expires_at,
            })
            .await?;
        Ok(ConnectSessionCreated {
            connect_link: self.connect_link(&token),
            token: Secret::new(token),
            expires_at,
        })
    }

    /// Makes a connect session.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownIntegration`] for an allowed integration that does not
    /// exist. [`Error::Invalid`] for a webhook URL that is not HTTPS, and
    /// [`Error::ForbiddenHost`] for an internal webhook host.
    pub async fn create_connect_session(
        &self,
        env: &str,
        input: ConnectSessionInput,
    ) -> Result<ConnectSessionCreated> {
        self.insert_session(env, input, None).await
    }

    /// Makes a connect session that reconnects one connection.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownConnection`] when the connection does not exist.
    pub async fn create_reconnect_session(
        &self,
        env: &str,
        key: &ConnectionKey,
        input: ConnectSessionInput,
    ) -> Result<ConnectSessionCreated> {
        self.connection_row(env, key).await?;
        self.insert_session(env, input, Some(key.clone())).await
    }

    /// Reads a live connect session.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConnectSession`] when the token is unknown, wrong or expired.
    pub async fn connect_session(&self, token: &str) -> Result<ConnectSession> {
        if !token.starts_with(CONNECT_TOKEN_PREFIX) {
            return Err(Error::InvalidConnectSession);
        }
        let row = self
            .inner
            .store
            .get_connect_session(&self.inner.keys.lookup_hash(token))
            .await?
            .ok_or(Error::InvalidConnectSession)?;
        if !session_live(self.now_ms(), crate::clock::to_ms(row.expires_at)) {
            return Err(Error::InvalidConnectSession);
        }
        Ok(to_session(row))
    }

    /// Reads a live connect session for the holder of its token: the end
    /// user has the token in the connect link.
    ///
    /// The session defaults can hold a secret that the developer sends to
    /// the provider, such as the developer token of an ads API. Such a value
    /// is [`REDACTED`](super::REDACTED). Its key stays, so a frontend knows
    /// that the field is set. The connect calls use
    /// [`Self::connect_session`], which has the values.
    ///
    /// # Errors
    ///
    /// Those of [`Self::connect_session`], and store errors.
    pub(crate) async fn connect_session_for_holder(&self, token: &str) -> Result<ConnectSession> {
        let mut session = self.connect_session(token).await?;
        for (integration, defaults) in &mut session.integrations_config_defaults {
            if defaults.connection_config.is_empty() {
                continue;
            }
            let row = self
                .inner
                .store
                .get_integration(&session.environment, integration)
                .await?;
            let provider = row.and_then(|r| self.catalog().get(&r.provider));
            for (key, value) in &mut defaults.connection_config {
                if !default_is_readable(provider.as_deref(), key) {
                    *value = json!(super::REDACTED);
                }
            }
        }
        Ok(session)
    }

    /// Deletes a connect session.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConnectSession`].
    pub async fn delete_connect_session(&self, token: &str) -> Result<()> {
        let s = self.connect_session(token).await?;
        self.inner.store.delete_connect_session(s.id).await?;
        Ok(())
    }

    /// Checks the session and the integration, and gives the defaults.
    pub(super) async fn target(
        &self,
        token: &str,
        integration: &str,
        modes: &[AuthMode],
    ) -> Result<Target> {
        let session = self.connect_session(token).await?;
        let allowed = match &session.reconnect {
            Some(k) => k.provider_config_key == integration,
            None => {
                session.allowed_integrations.is_empty()
                    || session
                        .allowed_integrations
                        .iter()
                        .any(|a| a == integration)
            }
        };
        if !allowed {
            return Err(Error::IntegrationNotAllowed(integration.to_owned()));
        }
        let row = self
            .integration_row(&session.environment, integration)
            .await?;
        let provider = self.catalog().require(&row.provider)?;
        if !modes.contains(&provider.auth_mode) {
            return Err(Error::UnsupportedAuthMode(format!(
                "{} uses {}",
                integration,
                provider.auth_mode.as_str()
            )));
        }
        let defaults = session
            .integrations_config_defaults
            .get(integration)
            .cloned()
            .unwrap_or_default();
        Ok(Target {
            session,
            integration: row,
            provider,
            defaults,
        })
    }

    /// Merges and checks connection config: end-user values, then the
    /// session defaults (they win). See [`Self::check_user_hosts`] for the
    /// end-user values that can set a host.
    pub(super) fn connection_config(
        &self,
        provider: &Provider,
        mut user: Map<String, Value>,
        defaults: &Map<String, Value>,
    ) -> Result<Map<String, Value>> {
        // A browser form sends each empty field. Remove it before the
        // checks, so that it gives the same result as a field not sent.
        user.retain(|_, v| !is_blank(v));
        let user_keys: Vec<String> = user
            .keys()
            .filter(|k| !defaults.contains_key(*k))
            .cloned()
            .collect();
        if let Some(key) = user_keys.iter().find(|k| bound_key(provider, k)) {
            return Err(invalid(format!(
                "connection config {key} is set by San Mateo, not by the end user"
            )));
        }
        let mut cfg = user;
        for (k, v) in defaults {
            cfg.insert(k.clone(), v.clone());
        }
        for (name, schema) in &provider.connection_config {
            let value = match cfg.get(name) {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) if s.is_empty() => None,
                Some(Value::String(s)) => Some(s.clone()),
                Some(Value::Number(n)) => Some(n.to_string()),
                Some(Value::Bool(b)) => Some(b.to_string()),
                Some(_) => return Err(invalid(format!("connection config {name} must be text"))),
            };
            let Some(value) = value else {
                let optional =
                    schema.optional.unwrap_or(false) || schema.automated.unwrap_or(false);
                if let Some(d) = &schema.default_value {
                    cfg.insert(name.clone(), json!(d));
                } else if !optional {
                    return Err(Error::MissingField(name.clone()));
                }
                continue;
            };
            check_field(name, schema, &value)?;
        }
        self.check_user_hosts(provider, &cfg, &user_keys)?;
        Ok(cfg)
    }

    /// Checks end-user values that can set the host of a provider URL. Else
    /// the client secret or the tokens can go to a host of the end user.
    ///
    /// Such a value needs one of: an `allowed` list, a `pattern` that fixes
    /// the domain, or a host in the allowed hosts. Values from the session
    /// defaults come from the developer. They need no check.
    pub(super) fn check_user_hosts(
        &self,
        provider: &Provider,
        cfg: &Map<String, Value>,
        keys: &[String],
    ) -> Result<()> {
        self.check_hosts(provider, cfg, keys, &url_templates(provider))
    }

    /// Checks the connection config of an import. Each value must fit its
    /// catalog schema, as in the connect flow. A value that sets the host
    /// of a token or refresh URL needs the same rule as an end-user value:
    /// the refresh sends the client secret of the integration to that host,
    /// and the scope `environment:connections:create` does not give the
    /// client secret (ADR 0011). Values for other URLs, such as the proxy
    /// base URL, carry only the credentials of the import. `OAUTH1` is
    /// different: each signed request carries the consumer secret, so each
    /// of its URLs gets this rule.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a value that does not fit its schema or that
    /// sets a token URL host that is not permitted.
    pub(super) fn check_import_config(
        &self,
        provider: &Provider,
        cfg: &Map<String, Value>,
    ) -> Result<()> {
        for (name, schema) in &provider.connection_config {
            let value = match cfg.get(name) {
                None | Some(Value::Null) => continue,
                Some(Value::String(s)) if s.is_empty() => continue,
                Some(Value::String(s)) => s.clone(),
                Some(Value::Number(n)) => n.to_string(),
                Some(Value::Bool(b)) => b.to_string(),
                Some(_) => return Err(invalid(format!("connection config {name} must be text"))),
            };
            check_field(name, schema, &value)?;
        }
        // A template reads a blank value as missing, so it sets no host.
        let keys: Vec<String> = cfg
            .iter()
            .filter(|(_, v)| !is_blank(v))
            .map(|(k, _)| k.clone())
            .collect();
        self.check_hosts(provider, cfg, &keys, &secret_url_templates(provider))
    }

    /// Checks the values `keys` of `cfg` that can set the host of one of
    /// `templates`. See [`Self::check_user_hosts`].
    fn check_hosts(
        &self,
        provider: &Provider,
        cfg: &Map<String, Value>,
        keys: &[String],
        templates: &[&str],
    ) -> Result<()> {
        let vars = json!({ "connectionConfig": cfg });
        for key in keys {
            let value = match cfg.get(key) {
                Some(Value::String(s)) => s.clone(),
                Some(other) => other.to_string(),
                None => String::new(),
            };
            let safe = provider.connection_config.get(key).is_some_and(|s| {
                !s.allowed.is_empty()
                    || s.pattern
                        .as_deref()
                        .is_some_and(|p| pattern_fixes_domain(p, &value))
            });
            if safe {
                continue;
            }
            let path = format!("connectionConfig.{key}");
            for t in templates {
                if !template::value_sets_host(t, &vars, &path) {
                    continue;
                }
                let allowed = template::render_url(t, &vars)
                    .ok()
                    .and_then(|u| url::Url::parse(&u).ok())
                    .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
                    .is_some_and(|h| {
                        crate::proxy::host_allowed(&h, &self.inner.config.proxy.allowed_hosts)
                    });
                if !allowed {
                    return Err(invalid(format!(
                        "connection config {key} sets the host of a provider URL: use a value that the catalog permits, set it in the session defaults, or add the host to the allowed hosts"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Returns the scopes to ask for: the integration scopes, or the
    /// provider default scopes when the integration has none.
    pub(crate) fn requested_scopes(
        integration: &IntegrationRow,
        provider: &Provider,
    ) -> Vec<String> {
        if integration.scopes.is_empty() {
            provider.default_scopes.clone()
        } else {
            integration.scopes.clone()
        }
    }

    /// The callback route below `server_url`. The browser holds the flow
    /// cookie for this URL.
    pub(crate) fn server_callback_url(&self) -> String {
        format!(
            "{}/oauth/callback",
            self.inner.config.server_url.trim_end_matches('/')
        )
    }

    fn shared_redirect_uri(&self, env: &str) -> Result<String> {
        Ok(self
            .environment(env)?
            .callback_url
            .clone()
            .unwrap_or_else(|| self.server_callback_url()))
    }

    /// The redirect URI of an integration with [`OWN_CALLBACK`]: the
    /// callback URL of the environment with the integration key as one more
    /// path segment.
    fn own_redirect_uri(&self, env: &str, key: &str) -> Result<String> {
        let mut url = url::Url::parse(&self.shared_redirect_uri(env)?)
            .map_err(|_| invalid("the callback URL of the environment is not valid"))?;
        url.path_segments_mut()
            .map_err(|()| invalid("the callback URL of the environment has no path"))?
            .pop_if_empty()
            .push(key);
        Ok(url.into())
    }

    /// The redirect URI for one issuer of an `MCP_OAUTH2` integration: the
    /// callback of the integration with the issuer tag as one more segment.
    pub(super) fn issuer_redirect_uri(&self, env: &str, key: &str, tag: &str) -> Result<String> {
        let mut url = url::Url::parse(&self.own_redirect_uri(env, key)?)
            .map_err(|_| invalid("the callback URL of the environment is not valid"))?;
        url.path_segments_mut()
            .map_err(|()| invalid("the callback URL of the environment has no path"))?
            .push(tag);
        Ok(url.into())
    }

    /// The redirect URI that a flow of `integration` sends to the provider.
    pub(super) fn redirect_uri(&self, integration: &IntegrationRow) -> Result<String> {
        if integration
            .custom
            .get(OWN_CALLBACK)
            .is_some_and(|v| v == "true")
        {
            self.own_redirect_uri(&integration.environment, &integration.unique_key)
        } else {
            self.shared_redirect_uri(&integration.environment)
        }
    }

    /// True when a callback at `callback` can end the flow `row`.
    ///
    /// The provider sends the code to the redirect URI of the flow that it
    /// saw. So a code that arrives at another callback than the one of `row`
    /// is a code of another flow, and the token endpoint of `row` must not
    /// get it (mix-up, RFC 9700, section 4.4).
    fn callback_fits(&self, row: &OAuthSessionRow, callback: Callback<'_>) -> bool {
        let (env, key) = (&row.environment, &row.provider_config_key);
        let is = |uri: Result<String>| uri.is_ok_and(|uri| uri == row.redirect_uri);
        let own = || is(self.own_redirect_uri(env, key));
        let of_issuer = |tag: &str| {
            crate::discovery::is_issuer_tag(tag) && is(self.issuer_redirect_uri(env, key, tag))
        };
        match callback {
            Callback::Shared => {
                let last = url::Url::parse(&row.redirect_uri)
                    .ok()
                    .and_then(|u| u.path_segments()?.next_back().map(str::to_owned));
                !own() && !last.is_some_and(|tag| of_issuer(&tag))
            }
            Callback::Integration(c) => c == key && own(),
            Callback::Issuer(c, tag) => c == key && of_issuer(tag),
        }
    }

    /// True when an environment has a callback URL on another origin or
    /// path than [`Self::server_callback_url`].
    pub(crate) fn has_other_callback_url(&self) -> bool {
        let place = |url: &str| {
            url::Url::parse(url)
                .ok()
                .map(|u| (u.origin(), u.path().to_owned()))
        };
        let server = place(&self.server_callback_url());
        self.inner
            .config
            .environments
            .iter()
            .filter_map(|e| e.callback_url.as_deref())
            .any(|url| place(url) != server)
    }

    /// Starts a flow in the browser. Returns the provider URL for the browser.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConnectSession`], [`Error::IntegrationNotAllowed`],
    /// [`Error::UnknownIntegration`], [`Error::UnsupportedAuthMode`],
    /// [`Error::MissingField`], [`Error::Template`]. [`Error::Invalid`] for a
    /// reserved authorization parameter, or for an end-user host value that
    /// fails the host check. [`Error::Provider`] when the discovery of an
    /// MCP server or of an AT Protocol account fails, or when a server
    /// refuses the client.
    pub async fn oauth_start(
        &self,
        token: &str,
        integration: &str,
        options: ConnectOptions,
    ) -> Result<String> {
        let started = self.oauth_start_flow(token, integration, options).await?;
        Ok(started.url)
    }

    /// Starts a flow as [`Self::oauth_start`], and gives its browser binding
    /// too. The provider URL of an `ATPROTO_OAUTH2` flow has no state, so
    /// [`Self::oauth_browser_binding`] cannot read the binding from it.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::oauth_start`].
    pub async fn oauth_start_flow(
        &self,
        token: &str,
        integration: &str,
        options: ConnectOptions,
    ) -> Result<OAuthStart> {
        let t = self
            .target(
                token,
                integration,
                &[
                    AuthMode::OAuth2,
                    AuthMode::App,
                    AuthMode::OAuth1,
                    AuthMode::McpOAuth2,
                    AuthMode::AtprotoOAuth2,
                ],
            )
            .await?;
        if let Some(k) = options
            .authorization_params
            .keys()
            .find(|k| RESERVED_PARAMS.contains(&k.as_str()))
        {
            return Err(invalid(format!(
                "the authorization parameter {k} is reserved"
            )));
        }
        let mut cfg = self.connection_config(
            &t.provider,
            options.connection_config,
            &t.defaults.connection_config,
        )?;
        // As in Nango: only the session defaults set user scopes.
        let user_scope = t.defaults.user_scopes.clone().filter(|s| !s.is_empty());
        if let Some(us) = &user_scope {
            cfg.insert("user_scope".to_owned(), json!(us));
        }
        match t.provider.auth_mode {
            AuthMode::App => {
                return self.app_start(&t, cfg).await.map(|url| self.started(url));
            }
            AuthMode::OAuth1 => {
                return self
                    .oauth1_start(&t, cfg, options.authorization_params)
                    .await
                    .map(|url| self.started(url));
            }
            AuthMode::McpOAuth2 => {
                return self
                    .mcp_start(&t, cfg, options.authorization_params)
                    .await
                    .map(|url| self.started(url));
            }
            AuthMode::AtprotoOAuth2 => {
                return self
                    .atproto_start(&t, cfg, options.authorization_params)
                    .await;
            }
            _ => {}
        }
        self.oauth2_start(&t, cfg, options.authorization_params, user_scope)
            .await
            .map(|url| self.started(url))
    }

    /// Starts an `OAUTH2` flow. Returns the URL for the browser.
    async fn oauth2_start(
        &self,
        t: &Target,
        cfg: Map<String, Value>,
        user_params: BTreeMap<String, String>,
        user_scope: Option<String>,
    ) -> Result<String> {
        let vars = json!({ "connectionConfig": cfg });
        let auth_url = t.provider.authorization_url.as_deref().ok_or_else(|| {
            Error::Internal(format!(
                "provider {} has no authorization URL",
                t.provider.name
            ))
        })?;
        let auth_url = template::render_url(auth_url, &vars)?;
        let mut params = t
            .provider
            .render_params(&t.provider.authorization_params, &vars)?;
        params.extend(user_params);
        if let Some(us) =
            user_scope.filter(|_| USER_SCOPE_PROVIDERS.contains(&t.provider.name.as_str()))
        {
            params.insert("user_scope".to_owned(), us);
        }
        params.extend(t.defaults.authorization_params.clone());
        let client_id = t
            .integration
            .client_id
            .clone()
            .ok_or_else(|| Error::MissingField("client_id".to_owned()))?;
        let scopes = Self::requested_scopes(&t.integration, &t.provider);
        let redirect_uri = self.redirect_uri(&t.integration)?;
        let state = self.random_token(32);
        let state_hash = self.inner.keys.lookup_hash(&state);
        let verifier = t.provider.uses_pkce().then(|| self.random_token(32));
        let challenge = verifier.as_deref().map(oauth2::pkce_challenge);
        let url = oauth2::authorize_url(&oauth2::AuthorizeRequest {
            authorization_url: &auth_url,
            client_id: &client_id,
            redirect_uri: &redirect_uri,
            scopes: &scopes,
            scope_separator: t.provider.scope_separator(),
            state: &state,
            code_challenge: challenge.as_deref(),
            params: &params,
        })?;
        let code_verifier = verifier
            .map(|v| {
                self.inner
                    .keys
                    .seal(v.as_bytes(), &crate::crypto::aad(&["oauth", &state_hash]))
            })
            .transpose()?;
        self.insert_flow(t, state_hash, code_verifier, cfg, redirect_uri)
            .await?;
        Ok(url)
    }

    /// Adds the browser binding to a provider URL with a state.
    fn started(&self, url: String) -> OAuthStart {
        let browser_binding = url::Url::parse(&url)
            .ok()
            .and_then(|u| self.oauth_browser_binding(&u.query_pairs().into_owned().collect()));
        OAuthStart {
            url,
            browser_binding,
        }
    }

    /// Stores the state of a browser flow. The flow ends with its connect
    /// session.
    pub(super) async fn insert_flow(
        &self,
        t: &Target,
        state_hash: String,
        code_verifier: Option<String>,
        cfg: Map<String, Value>,
        redirect_uri: String,
    ) -> Result<()> {
        let now = self.now();
        let ttl = Duration::from_std(self.inner.config.oauth_session_ttl)
            .unwrap_or(Duration::minutes(15));
        self.inner
            .store
            .insert_oauth_session(OAuthSessionRow {
                connection_id: t.connection_id(self),
                state_hash,
                environment: t.session.environment.clone(),
                provider_config_key: t.integration.unique_key.clone(),
                connect_session_id: Some(t.session.id),
                code_verifier,
                connection_config: Value::Object(cfg),
                redirect_uri,
                created_at: now,
                expires_at: (now + ttl).min(t.session.expires_at),
            })
            .await
    }

    /// Sends an `auth` failure event for a connect call.
    fn auth_failure(
        &self,
        env: &str,
        key: &ConnectionKey,
        provider: &Provider,
        session: Option<&ConnectSession>,
        err: &Error,
    ) {
        let event = WebhookEvent::Auth(AuthEvent {
            connection_id: key.connection_id.clone(),
            provider_config_key: key.provider_config_key.clone(),
            provider: provider.name.clone(),
            auth_mode: provider.auth_mode.as_str().to_owned(),
            environment: env.to_owned(),
            operation: AuthOperation::Creation,
            success: false,
            error: Some(ErrorPayload {
                kind: err.code().to_owned(),
                description: err.to_string(),
            }),
            tags: session.map(|s| s.tags.clone()).unwrap_or_default(),
            end_user: session.and_then(|s| s.end_user.clone()),
        });
        self.spawn_webhook(
            env,
            session.and_then(|s| s.webhook_url_override.clone()),
            event,
        );
    }

    /// Gives the browser binding of a flow: a keyed hash of its state.
    ///
    /// `query` is the query of the provider URL that
    /// [`Self::oauth_start`] gives, or the query of the callback. Both give
    /// the same value for one flow. The URL of an `ATPROTO_OAUTH2` flow has
    /// none: see [`Self::oauth_start_flow`]. The router keeps it in a cookie of the
    /// browser that starts the flow, and the callback requires that cookie
    /// (RFC 9700, section 4.7.1). So a provider URL that an end user sends
    /// to another person cannot connect the account of that person to the
    /// end user. `None` when the query has no state and no `OAuth1` temporary
    /// token.
    #[must_use]
    pub fn oauth_browser_binding(&self, query: &BTreeMap<String, String>) -> Option<String> {
        flow_state(query).map(|state| {
            let state_hash = self.inner.keys.lookup_hash(&state);
            self.inner
                .keys
                .lookup_hash(&format!("oauth-browser:{state_hash}"))
        })
    }

    /// Ends an `OAuth2` flow with the query of the shared callback
    /// (`/oauth/callback`).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidOAuthState`], also for a flow of an integration with
    /// [`OWN_CALLBACK`]. [`Error::Provider`] when the provider gives an error
    /// or the code exchange fails.
    pub async fn oauth_callback(&self, query: &BTreeMap<String, String>) -> Result<Connection> {
        self.end_flow(Callback::Shared, query).await
    }

    /// Ends an `OAuth2` flow with the query of the callback of one
    /// integration (`/oauth/callback/{key}`, see [`OWN_CALLBACK`]).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidOAuthState`], also for a flow of another integration
    /// or of the shared callback. [`Error::Provider`] when the provider
    /// gives an error or the code exchange fails.
    pub async fn oauth_callback_of(
        &self,
        integration: &str,
        query: &BTreeMap<String, String>,
    ) -> Result<Connection> {
        self.end_flow(Callback::Integration(integration), query)
            .await
    }

    /// Ends an `MCP_OAUTH2` flow with the query of the callback of one
    /// issuer (`/oauth/callback/{key}/{issuer_tag}`, ADR 0064).
    ///
    /// # Errors
    ///
    /// The errors of [`Self::oauth_callback_of`].
    pub async fn oauth_callback_of_issuer(
        &self,
        integration: &str,
        issuer_tag: &str,
        query: &BTreeMap<String, String>,
    ) -> Result<Connection> {
        self.end_flow(Callback::Issuer(integration, issuer_tag), query)
            .await
    }

    async fn end_flow(
        &self,
        callback: Callback<'_>,
        query: &BTreeMap<String, String>,
    ) -> Result<Connection> {
        let state = flow_state(query).ok_or(Error::InvalidOAuthState)?;
        let state_hash = self.inner.keys.lookup_hash(&state);
        let row = self
            .inner
            .store
            .take_oauth_session(&state_hash)
            .await?
            .ok_or(Error::InvalidOAuthState)?;
        if !session_live(self.now_ms(), crate::clock::to_ms(row.expires_at)) {
            return Err(Error::InvalidOAuthState);
        }
        if !self.callback_fits(&row, callback) {
            tracing::warn!(
                integration = %row.provider_config_key,
                "an OAuth callback came to the callback URL of another flow"
            );
            return Err(Error::InvalidOAuthState);
        }
        // The state is now used. Finish in a tracked task: a dropped request
        // must not lose the code exchange or the failure event.
        let this = self.clone();
        let query = query.clone();
        self.spawn_tracked_with_result(async move { this.finish_callback(row, &query).await })
            .await
            .map_err(|_| Error::Internal("the OAuth callback task failed".to_owned()))?
    }

    async fn finish_callback(
        &self,
        row: OAuthSessionRow,
        query: &BTreeMap<String, String>,
    ) -> Result<Connection> {
        let env = row.environment.clone();
        let session = match row.connect_session_id {
            Some(id) => {
                // A deleted or expired connect session ends its flows.
                let s = self
                    .inner
                    .store
                    .get_connect_session_by_id(id)
                    .await?
                    .map(to_session)
                    .ok_or(Error::InvalidConnectSession)?;
                if !session_live(self.now_ms(), crate::clock::to_ms(s.expires_at)) {
                    return Err(Error::InvalidConnectSession);
                }
                Some(s)
            }
            None => None,
        };
        let integration = self.integration_row(&env, &row.provider_config_key).await?;
        let provider = self.catalog().require(&integration.provider)?;
        let key = ConnectionKey::new(&row.provider_config_key, &row.connection_id);
        let s = session.as_ref();
        let result = match provider.auth_mode {
            AuthMode::App => {
                self.app_callback(&row, &integration, &provider, query, s)
                    .await
            }
            AuthMode::OAuth1 => {
                self.oauth1_callback(&row, &integration, &provider, query, s)
                    .await
            }
            AuthMode::McpOAuth2 => {
                self.mcp_callback(&row, &integration, &provider, query, s)
                    .await
            }
            AuthMode::AtprotoOAuth2 => {
                self.atproto_callback(&row, &integration, &provider, query, s)
                    .await
            }
            _ => {
                self.exchange_code(&row, &integration, &provider, query, s)
                    .await
            }
        };
        match result {
            Ok(conn) => Ok(conn),
            Err(e) => {
                self.auth_failure(&env, &key, &provider, session.as_ref(), &e);
                Err(e)
            }
        }
    }

    async fn exchange_code(
        &self,
        row: &OAuthSessionRow,
        integration: &IntegrationRow,
        provider: &Provider,
        query: &BTreeMap<String, String>,
        session: Option<&ConnectSession>,
    ) -> Result<Connection> {
        if let Some(e) = super::modes::redirect_error(query) {
            return Err(e);
        }
        let code_param = provider
            .authorization_code_param_in_callback
            .as_deref()
            .unwrap_or("code");
        let code = query
            .get(code_param)
            .filter(|c| !c.is_empty())
            .ok_or_else(|| invalid("the callback has no authorization code"))?;
        let mut cfg = match &row.connection_config {
            Value::Object(m) => m.clone(),
            _ => Map::new(),
        };
        // Values from the callback can go into the token URL. The end user
        // controls them, so check them first.
        let mut from_callback = Vec::new();
        for name in &provider.redirect_uri_metadata {
            if let Some(v) = query.get(name).filter(|v| !v.is_empty()) {
                if let Some(schema) = provider.connection_config.get(name) {
                    check_field(name, schema, v)?;
                }
                cfg.insert(name.clone(), json!(v));
                from_callback.push(name.clone());
            }
        }
        self.check_user_hosts(provider, &cfg, &from_callback)?;
        let vars = json!({ "connectionConfig": cfg });
        let token_url = provider.token_url_for(&AuthMode::OAuth2).ok_or_else(|| {
            Error::Internal(format!("provider {} has no token URL", provider.name))
        })?;
        let token_url = template::render_url(token_url, &vars)?;
        crate::proxy::check_upstream(&token_url, None, false, &self.inner.config.proxy)?;
        let verifier = row
            .code_verifier
            .as_deref()
            .map(|sealed| {
                let bytes = self
                    .inner
                    .keys
                    .open(sealed, &crate::crypto::aad(&["oauth", &row.state_hash]))?;
                String::from_utf8(bytes).map_err(|_| Error::Crypto)
            })
            .transpose()?;
        let token_params = provider.render_params(&provider.token_params, &vars)?;
        let params = oauth2::code_exchange_params(
            code,
            &row.redirect_uri,
            verifier.as_deref(),
            &token_params,
        );
        let client_id = integration.client_id.clone().unwrap_or_default();
        let client_secret = self.client_secret(integration)?.unwrap_or_default();
        let request = oauth2::token_request(
            provider,
            &token_url,
            &client_id,
            client_secret.expose(),
            params,
        );
        let reply = self
            .token_call(request, provider, "token_exchange_failed")
            .await?;
        cfg.extend(oauth2::extract_metadata(
            &reply.raw,
            &provider.token_response_metadata,
        ));
        let creds = Credentials::OAuth2(OAuth2Credentials {
            access_token: reply.access_token,
            refresh_token: reply.refresh_token,
            expires_at: reply.expires_at,
            raw: reply.raw,
        });
        let key = ConnectionKey::new(&row.provider_config_key, &row.connection_id);
        self.save_connection(&row.environment, &key, provider, creds, cfg, session, None)
            .await
    }

    /// Sends a token request and parses the reply.
    pub(crate) async fn token_call(
        &self,
        request: HttpRequest,
        provider: &Provider,
        code: &'static str,
    ) -> Result<oauth2::TokenReply> {
        let reply = self
            .inner
            .transport
            .send(request)
            .await
            .map_err(|e| Error::Provider {
                code,
                status: None,
                message: e.to_string(),
            })?;
        self.token_reply(&reply, provider, code)
    }

    /// Parses the reply of a token request.
    pub(super) fn token_reply(
        &self,
        reply: &HttpResponse,
        provider: &Provider,
        code: &'static str,
    ) -> Result<oauth2::TokenReply> {
        if !(200..300).contains(&reply.status) {
            return Err(Error::Provider {
                code,
                status: Some(reply.status),
                message: oauth2::reply_error(&reply.body)
                    .unwrap_or_else(|| format!("HTTP {}", reply.status)),
            });
        }
        oauth2::parse_token_reply(
            &reply.body,
            provider.alternate_access_token_response_path.as_deref(),
            provider.expires_in_ms(),
            self.now(),
            code,
        )
    }

    /// Stores a connection and sends the `auth` event.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn save_connection(
        &self,
        env: &str,
        key: &ConnectionKey,
        provider: &Provider,
        credentials: Credentials,
        connection_config: Map<String, Value>,
        session: Option<&ConnectSession>,
        import: Option<&ImportConnection>,
    ) -> Result<Connection> {
        let now = self.now();
        let existing = self
            .inner
            .store
            .get_connection(env, &key.provider_config_key, &key.connection_id)
            .await?
            .map(ConnectionRow::without_nul);
        let sealed = self.inner.keys.seal_json(
            &credentials,
            &Self::connection_aad(env, &key.provider_config_key, &key.connection_id),
        )?;
        let pick_tags = |new: Option<&crate::model::Tags>| {
            new.filter(|t| !t.is_empty())
                .cloned()
                .or_else(|| existing.as_ref().map(|e| e.tags.clone()))
                .unwrap_or_default()
        };
        // An import sets all fields. A connect call keeps the stored fields
        // that the session does not set.
        let (metadata, tags, end_user, webhook_url_override) = import.map_or_else(
            || {
                (
                    existing
                        .as_ref()
                        .map_or_else(|| json!({}), |e| e.metadata.clone()),
                    pick_tags(session.map(|s| &s.tags)),
                    session
                        .and_then(|s| s.end_user.clone())
                        .or_else(|| existing.as_ref().and_then(|e| e.end_user.clone())),
                    session
                        .and_then(|s| s.webhook_url_override.clone())
                        .or_else(|| {
                            existing
                                .as_ref()
                                .and_then(|e| e.webhook_url_override.clone())
                        }),
                )
            },
            |i| {
                (
                    Value::Object(i.metadata.clone()),
                    i.tags.clone(),
                    i.end_user.clone(),
                    i.webhook_url_override.clone(),
                )
            },
        );
        let row = ConnectionRow {
            id: self.inner.entropy.uuid(),
            environment: env.to_owned(),
            provider_config_key: key.provider_config_key.clone(),
            connection_id: key.connection_id.clone(),
            provider: provider.name.clone(),
            credentials: sealed,
            credentials_expires_at: credentials.expires_at(),
            refreshable: super::connections::refreshable(&credentials),
            connection_config: Value::Object(connection_config),
            metadata,
            tags,
            end_user,
            webhook_url_override,
            created_at: now,
            updated_at: now,
            last_fetched_at: None,
            last_refresh_success: None,
            last_refresh_failure: None,
            refresh_attempts: 0,
            refresh_exhausted: false,
            version: 0,
        };
        let up = self.inner.store.upsert_connection(row).await?;
        let conn = Self::to_connection(up.row, credentials);
        self.spawn_webhook(
            env,
            conn.webhook_url_override.clone(),
            WebhookEvent::Auth(AuthEvent {
                connection_id: conn.connection_id.clone(),
                provider_config_key: conn.provider_config_key.clone(),
                provider: conn.provider.clone(),
                auth_mode: provider.auth_mode.as_str().to_owned(),
                environment: env.to_owned(),
                operation: if up.created {
                    AuthOperation::Creation
                } else {
                    AuthOperation::Override
                },
                success: true,
                error: None,
                tags: conn.tags.clone(),
                end_user: conn.end_user.clone(),
            }),
        );
        Ok(conn)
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
        let Some(check) = provider
            .proxy
            .as_ref()
            .and_then(|p| p.verification.as_ref())
        else {
            return Ok(());
        };
        if check.endpoints.is_empty() {
            return Ok(());
        }
        let vars = Self::vars_for(credentials, cfg, &Map::new());
        let base = match check
            .base_url_override
            .as_deref()
            .or_else(|| provider.base_url())
        {
            Some(b) => template::render_url(b, &vars)?,
            None => return Ok(()),
        };
        let mut headers = crate::proxy::merge_headers(
            crate::proxy::auth_headers(credentials, provider),
            crate::proxy::provider_headers(provider, &vars)?,
        );
        headers = crate::proxy::merge_headers(
            headers,
            check
                .headers
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
                .collect(),
        );
        let body = check
            .data
            .as_ref()
            .map(serde_json::to_vec)
            .transpose()
            .map_err(|e| Error::Internal(format!("verification data: {e}")))?;
        let mut last = None;
        for endpoint in &check.endpoints {
            let endpoint = template::render_url(endpoint, &vars)?;
            let url = crate::proxy::add_query(
                &crate::proxy::join_url(&base, &endpoint)?,
                &crate::proxy::provider_query(provider, &vars)?,
            )?;
            crate::proxy::check_upstream(&url, None, false, &self.inner.config.proxy)?;
            let mut req = HttpRequest::new(&check.method, url);
            req.headers.clone_from(&headers);
            if let Some(b) = &body {
                req = req
                    .header("content-type", "application/json")
                    .body(b.clone());
            }
            match self.inner.transport.send(req).await {
                Ok(r) if (200..300).contains(&r.status) => return Ok(()),
                Ok(r) => last = Some(r.status),
                Err(_) => last = None,
            }
        }
        Err(Error::Provider {
            code: "connection_test_failed",
            status: last,
            message: "the provider did not accept the credentials".to_owned(),
        })
    }

    /// Fills an empty credential field from the catalog: its default, or
    /// an empty value for an optional field.
    fn credential_or_default(provider: &Provider, name: &str, value: String) -> Result<String> {
        if !value.is_empty() {
            return Ok(value);
        }
        provider
            .credentials
            .get(name)
            .filter(|s| s.can_be_empty())
            .map(|s| s.default_value.clone().unwrap_or_default())
            .ok_or_else(|| Error::MissingField(name.to_owned()))
    }

    /// The same as [`Self::credential_or_default`], for a secret.
    fn secret_or_default(provider: &Provider, name: &str, value: Secret) -> Result<Secret> {
        if !value.is_empty() {
            return Ok(value);
        }
        Self::credential_or_default(provider, name, String::new()).map(Secret::new)
    }

    async fn connect_with(
        &self,
        token: &str,
        integration: &str,
        mode: AuthMode,
        options: ConnectOptions,
        make: impl FnOnce(&Target) -> Result<Credentials>,
    ) -> Result<Connection> {
        let t = self.target(token, integration, &[mode]).await?;
        let cfg = self.connection_config(
            &t.provider,
            options.connection_config,
            &t.defaults.connection_config,
        )?;
        let creds = make(&t)?;
        self.verify_credentials(&t.provider, &creds, &cfg).await?;
        let key = ConnectionKey::new(integration, t.connection_id(self));
        let env = t.session.environment.clone();
        self.save_connection(&env, &key, &t.provider, creds, cfg, Some(&t.session), None)
            .await
    }

    /// Makes an API key connection.
    ///
    /// # Errors
    ///
    /// Session errors. [`Error::Provider`] with `connection_test_failed`
    /// (HTTP 400) when the provider check rejects the key.
    pub async fn connect_api_key(
        &self,
        token: &str,
        integration: &str,
        api_key: Secret,
        options: ConnectOptions,
    ) -> Result<Connection> {
        self.connect_with(token, integration, AuthMode::ApiKey, options, |t| {
            let api_key = Self::secret_or_default(&t.provider, "apiKey", api_key)?;
            Ok(Credentials::ApiKey { api_key })
        })
        .await
    }

    /// Makes a Basic auth connection. An empty user name or password gets
    /// the default of the catalog.
    ///
    /// # Errors
    ///
    /// Session errors. [`Error::Provider`] with `connection_test_failed`
    /// (HTTP 400) when the provider check rejects the credentials.
    pub async fn connect_basic(
        &self,
        token: &str,
        integration: &str,
        username: String,
        password: Secret,
        options: ConnectOptions,
    ) -> Result<Connection> {
        self.connect_with(token, integration, AuthMode::Basic, options, |t| {
            let username = Self::credential_or_default(&t.provider, "username", username)?;
            // An empty password with no default is valid: many providers
            // take a key as the user name.
            let password =
                Self::secret_or_default(&t.provider, "password", password).unwrap_or_default();
            Ok(Credentials::Basic { username, password })
        })
        .await
    }

    /// Makes a connection with no auth.
    ///
    /// # Errors
    ///
    /// Session errors. [`Error::Provider`] with `connection_test_failed`
    /// when the provider has a check and the check fails.
    pub async fn connect_unauthenticated(
        &self,
        token: &str,
        integration: &str,
        options: ConnectOptions,
    ) -> Result<Connection> {
        self.connect_with(token, integration, AuthMode::None, options, |_| {
            Ok(Credentials::Unauthenticated)
        })
        .await
    }

    /// Gets a client credentials token.
    pub(crate) async fn client_credentials_token(
        &self,
        provider: &Provider,
        scopes: &[String],
        cfg: &Map<String, Value>,
        client_id: &str,
        client_secret: &Secret,
        code: &'static str,
    ) -> Result<ClientCredentials> {
        let vars = json!({ "connectionConfig": cfg });
        let url = provider
            .token_url_for(&AuthMode::OAuth2ClientCredentials)
            .ok_or_else(|| {
                Error::Internal(format!("provider {} has no token URL", provider.name))
            })?;
        let url = template::render_url(url, &vars)?;
        crate::proxy::check_upstream(&url, None, false, &self.inner.config.proxy)?;
        let token_params = provider.render_params(&provider.token_params, &vars)?;
        let params =
            oauth2::client_credentials_params(scopes, provider.scope_separator(), &token_params);
        let request =
            oauth2::token_request(provider, &url, client_id, client_secret.expose(), params);
        let reply = self.token_call(request, provider, code).await?;
        Ok(ClientCredentials {
            token: reply.access_token,
            expires_at: reply.expires_at,
            client_id: client_id.to_owned(),
            client_secret: client_secret.clone(),
            raw: reply.raw,
        })
    }

    /// Makes an `OAuth2` client credentials connection.
    ///
    /// # Errors
    ///
    /// Session errors, and [`Error::Provider`] with `token_exchange_failed`.
    pub async fn connect_client_credentials(
        &self,
        token: &str,
        integration: &str,
        client_id: String,
        client_secret: Secret,
        options: ConnectOptions,
    ) -> Result<Connection> {
        let t = self
            .target(token, integration, &[AuthMode::OAuth2ClientCredentials])
            .await?;
        let client_id = Self::credential_or_default(&t.provider, "client_id", client_id)?;
        let client_secret = Self::secret_or_default(&t.provider, "client_secret", client_secret)?;
        let cfg = self.connection_config(
            &t.provider,
            options.connection_config,
            &t.defaults.connection_config,
        )?;
        let scopes = Self::requested_scopes(&t.integration, &t.provider);
        let creds = self
            .client_credentials_token(
                &t.provider,
                &scopes,
                &cfg,
                &client_id,
                &client_secret,
                "token_exchange_failed",
            )
            .await?;
        let key = ConnectionKey::new(integration, t.connection_id(self));
        let env = t.session.environment.clone();
        self.save_connection(
            &env,
            &key,
            &t.provider,
            Credentials::OAuth2ClientCredentials(creds),
            cfg,
            Some(&t.session),
            None,
        )
        .await
    }

    /// Imports a connection with known credentials.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownIntegration`]. [`Error::Invalid`] when the credentials
    /// do not match the auth mode, the connection id is not valid, or the
    /// webhook URL is not HTTPS. [`Error::ForbiddenHost`] for an internal
    /// webhook host.
    pub async fn import_connection(
        &self,
        env: &str,
        input: ImportConnection,
    ) -> Result<Connection> {
        self.import_connection_as(env, input, true).await
    }

    /// Imports a connection. When `may_replace` is `false`, the import
    /// refuses a connection that exists: to replace its credentials is an
    /// update, not a create (ADR 0011).
    ///
    /// # Errors
    ///
    /// The errors of [`Self::import_connection`]. [`Error::Forbidden`] when
    /// `may_replace` is `false` and the connection exists.
    pub(crate) async fn import_connection_as(
        &self,
        env: &str,
        input: ImportConnection,
        may_replace: bool,
    ) -> Result<Connection> {
        let integration = self
            .integration_row(env, &input.provider_config_key)
            .await?;
        let provider = self.catalog().require(&integration.provider)?;
        if input.credentials.auth_mode() != provider.auth_mode {
            return Err(invalid(format!(
                "the credentials are {} but the integration uses {}",
                input.credentials.auth_mode().as_str(),
                provider.auth_mode.as_str()
            )));
        }
        if let Some(url) = &input.webhook_url_override {
            self.check_webhook_url(url)?;
        }
        self.check_import_config(&provider, &input.connection_config)?;
        let connection_id = match &input.connection_id {
            Some(id) if valid_connection_id(id) => id.clone(),
            Some(_) => {
                return Err(invalid(
                    "the connection id must be 1 to 255 printable chars",
                ));
            }
            None => self.inner.entropy.uuid().to_string(),
        };
        let key = ConnectionKey::new(&input.provider_config_key, connection_id);
        if !may_replace
            && self
                .inner
                .store
                .get_connection(env, &key.provider_config_key, &key.connection_id)
                .await?
                .is_some()
        {
            return Err(Error::Forbidden(
                "the connection exists: to replace it, the API key must have the scope environment:connections:update".to_owned(),
            ));
        }
        let credentials = self
            .import_aws_role(&integration, &key.connection_id, input.credentials.clone())
            .await?;
        self.save_connection(
            env,
            &key,
            &provider,
            credentials,
            input.connection_config.clone(),
            None,
            Some(&input),
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_config_value_shows_what_is_right() {
        let mut schema = crate::provider::FieldSchema {
            pattern: Some("^[a-z]+$".to_owned()),
            example: Some("acme".to_owned()),
            ..Default::default()
        };
        let message = |schema: &crate::provider::FieldSchema| {
            check_field("team", schema, "ACME!")
                .unwrap_err()
                .to_string()
        };
        assert_eq!(
            message(&schema),
            "invalid input: connection config team does not match its pattern ^[a-z]+$ (example: acme)"
        );
        // An example that fails the pattern does not help the person.
        schema.example = Some("ACME.example".to_owned());
        assert!(message(&schema).ends_with("its pattern ^[a-z]+$"));
        schema.pattern = None;
        schema.allowed = vec!["eu".to_owned(), "us".to_owned()];
        assert!(message(&schema).ends_with("use one of: eu, us"));
    }

    const SALESFORCE: &str = r"^[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)*\.(salesforce|force)\.com$";

    #[test]
    fn a_domain_pattern_fixes_the_domain_of_its_values() {
        assert!(pattern_fixes_domain(SALESFORCE, "acme.my.salesforce.com"));
        assert!(pattern_fixes_domain(SALESFORCE, "Acme.My.Salesforce.com"));
        assert!(pattern_fixes_domain(
            r"^https://[a-z0-9-]+\.example\.com$",
            "https://acme.example.com"
        ));
    }

    #[test]
    fn a_url_pattern_does_not_fix_the_domain() {
        for value in [
            "https://attacker.example.com",
            "https://acme.my.salesforce.com",
            "https://1.2.3.4",
        ] {
            assert!(!pattern_fixes_domain("^https://.*$", value), "{value}");
        }
        assert!(!pattern_fixes_domain(
            r"^https?://.+[^/]$",
            "http://attacker.example.com:8443/x"
        ));
    }

    #[test]
    fn a_host_that_is_not_in_the_text_does_not_pass() {
        // A numeric, percent-encoded or non-ASCII host gets another form in
        // the URL: the check cannot swap its domain.
        for value in [
            "https://16909060",
            "https://attacker%2Eexample.com",
            "https://\u{430}ttacker.example.com",
            "https://intranet",
        ] {
            assert!(!pattern_fixes_domain("^https://.*$", value), "{value}");
        }
    }

    #[test]
    fn a_pattern_that_accepts_a_probe_host_does_not_fix_the_domain() {
        assert!(!pattern_fixes_domain(
            "^[a-z0-9.-]+$",
            "acme.my.salesforce.com"
        ));
        assert!(!pattern_fixes_domain("(", "acme.example.com"));
        assert!(!pattern_fixes_domain(
            "^(?!bad)[a-z0-9.-]+$",
            "acme.my.salesforce.com"
        ));
    }

    /// A pattern that backtracks past the step limit on a run of `a`.
    const COSTLY: &str = "^(?:a|a)+(?!b)c$";

    #[test]
    fn a_value_that_costs_too_many_steps_is_refused() {
        let schema = crate::provider::FieldSchema {
            pattern: Some(COSTLY.to_owned()),
            ..Default::default()
        };
        assert!(check_field("team", &schema, "aac").is_ok());
        let e = check_field("team", &schema, &"a".repeat(64)).unwrap_err();
        assert!(matches!(e, Error::Invalid(_)), "{e:?}");
    }

    #[test]
    fn a_probe_that_costs_too_many_steps_does_not_fix_the_domain() {
        // The swapped value reaches the limit. That is no proof that the
        // pattern refuses the other domain.
        let pattern = r"^(?:a|a)+(?!b)\.crm\.example$";
        let value = format!("{}.crm.example", "a".repeat(64));
        assert!(!pattern_fixes_domain(pattern, &value));
        assert!(pattern_fixes_domain(pattern, "aa.crm.example"));
    }
}
