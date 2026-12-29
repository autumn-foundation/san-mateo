//! The auth modes that San Mateo makes tokens for: `TWO_STEP`, `JWT`,
//! `APP` (GitHub App installations) and `OAUTH1`.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use super::connect::Target;
use super::{ConnectOptions, ConnectSession, Connection, SanMateo, invalid};
use crate::credentials::{AppCredentials, Credentials, OAuth1Credentials, TokenCredentials};
use crate::error::{Error, Result};
use crate::model::ConnectionKey;
use crate::oauth1::{self, Signer};
use crate::provider::{AuthMode, Provider};
use crate::secret::Secret;
use crate::store::{ConnectionFilter, IntegrationRow, OAuthSessionRow};
use crate::template;
use crate::tokens;
use crate::transport::HttpRequest;

/// Credential field names that San Mateo uses itself. An end user cannot
/// set them.
const RESERVED_FIELDS: &[&str] = &["type", "token", "expires_at", "raw"];

/// The integration `custom` key with the public link of a GitHub App, for
/// example `https://github.com/apps/my-app`.
pub const APP_LINK: &str = "app_link";

/// The integration `custom` key that gives the integration its own callback
/// URL, `<callback URL>/<integration key>`. The values are `true` and
/// `false` (the default: the shared callback URL).
///
/// With one callback URL for all integrations, a malicious provider can get
/// a code of another integration (mix-up, RFC 9700, section 4.4). Register
/// only the new URL at the provider, and remove the shared one.
pub const OWN_CALLBACK: &str = "own_callback";

/// Refuses a value of [`OWN_CALLBACK`] that is not `true` or `false`, so a
/// wrong value does not look like the option is on.
pub(super) fn check_own_callback(custom: &BTreeMap<String, String>) -> Result<()> {
    match custom.get(OWN_CALLBACK).map(String::as_str) {
        None | Some("true" | "false") => Ok(()),
        Some(_) => Err(invalid(format!(
            "custom {OWN_CALLBACK} must be \"true\" or \"false\""
        ))),
    }
}

/// Returns the flow state of an `OAuth1` temporary token. A random state
/// never has the `oauth1:` prefix.
pub(super) fn oauth1_state(oauth_token: &str) -> String {
    format!("oauth1:{oauth_token}")
}

fn provider_error(code: &'static str, status: Option<u16>, message: impl Into<String>) -> Error {
    Error::Provider {
        code,
        status,
        message: message.into(),
    }
}

/// Reads the `error` that a provider puts in the callback query, if any.
///
/// `server_error` and `temporarily_unavailable` are failures of the provider
/// (RFC 6749, section 4.1.2.1), so they are `authorization_failed`. Each
/// other value is a refusal: `authorization_denied`.
pub(super) fn redirect_error(query: &BTreeMap<String, String>) -> Option<Error> {
    let error = query.get("error")?;
    let code = match error.as_str() {
        "server_error" | "temporarily_unavailable" => "authorization_failed",
        _ => "authorization_denied",
    };
    let message = query
        .get("error_description")
        .filter(|d| !d.is_empty())
        .map_or_else(|| error.clone(), |d| format!("{error}: {d}"));
    Some(provider_error(code, None, message))
}

/// Reads a reply error message, if any: `message`, `error_description` or
/// `error`.
fn reply_message(body: &[u8]) -> Option<String> {
    crate::oauth2::reply_error(body).or_else(|| {
        serde_json::from_slice::<Value>(body)
            .ok()
            .and_then(|v| v.get("message").and_then(Value::as_str).map(str::to_owned))
    })
}

/// Checks the inputs of the end user against the fields of the provider, see
/// [`Provider::person_fields`]. An empty field gets its catalog default.
fn check_fields(provider: &Provider, mut fields: Map<String, Value>) -> Result<Map<String, Value>> {
    if let Some(k) = fields
        .keys()
        .find(|k| RESERVED_FIELDS.contains(&k.as_str()))
    {
        return Err(invalid(format!("the credential field {k} is reserved")));
    }
    if provider.signed_assertion().is_some() {
        fields.remove("assertion");
    }
    for (name, schema) in provider.person_fields() {
        let present = match fields.get(name) {
            None | Some(Value::Null) => false,
            Some(Value::String(s)) => !s.is_empty(),
            Some(_) => true,
        };
        if present {
            continue;
        }
        if let Some(d) = &schema.default_value {
            fields.insert(name.clone(), json!(d));
        } else if !schema.can_be_empty() {
            return Err(Error::MissingField(name.clone()));
        }
    }
    Ok(fields)
}

/// Sets the values that the developer gives on the integration
/// (`integration_config`) in the credential fields. They win over a value of
/// the end user.
///
/// `clientId` is the client id of the integration, a secret value is its
/// client secret, and each other value is in `custom`. `scope` can also come
/// from the scopes of the integration.
fn add_integration_values(
    provider: &Provider,
    integration: &IntegrationRow,
    client_secret: Option<&Secret>,
    fields: &mut Map<String, Value>,
) -> Result<()> {
    for (name, schema) in &provider.integration_config {
        let (value, place) = if schema.secret.unwrap_or(false) {
            let secret = client_secret.map(|s| s.expose().to_owned());
            (secret, "client_secret".to_owned())
        } else if matches!(name.as_str(), "clientId" | "client_id") {
            (integration.client_id.clone(), "client_id".to_owned())
        } else {
            let scopes = || {
                (name == "scope").then(|| {
                    SanMateo::requested_scopes(integration, provider)
                        .join(provider.scope_separator())
                })
            };
            let value = integration.custom.get(name).cloned().or_else(scopes);
            (value, format!("custom.{name}"))
        };
        if let Some(v) = value.filter(|v| !v.is_empty()) {
            fields.insert(name.clone(), json!(v));
        } else if !fields.contains_key(name) && !schema.can_be_empty() {
            return Err(invalid(format!(
                "the integration {} has no {place}: the developer of the app must set it",
                integration.unique_key
            )));
        }
    }
    Ok(())
}

impl SanMateo {
    /// Sends a token call and returns the body of a 2xx reply.
    async fn token_body(&self, request: HttpRequest, code: &'static str) -> Result<Vec<u8>> {
        crate::proxy::check_upstream(&request.url, None, false, &self.inner.config.proxy)?;
        let reply = self
            .inner
            .transport
            .send(request)
            .await
            .map_err(|e| provider_error(code, None, e.to_string()))?;
        if !(200..300).contains(&reply.status) {
            return Err(provider_error(
                code,
                Some(reply.status),
                reply_message(&reply.body).unwrap_or_else(|| format!("HTTP {}", reply.status)),
            ));
        }
        Ok(reply.body)
    }

    async fn token_json(&self, request: HttpRequest, code: &'static str) -> Result<Value> {
        let body = self.token_body(request, code).await?;
        serde_json::from_slice(&body)
            .map_err(|_| provider_error(code, None, "the token reply is not JSON"))
    }

    /// Gets a `TWO_STEP` token with the inputs of the end user. It also
    /// returns the `token_response_metadata` of the replies.
    pub(super) async fn two_step_credentials(
        &self,
        provider: &Provider,
        integration: &IntegrationRow,
        cfg: &Map<String, Value>,
        fields: Map<String, Value>,
        code: &'static str,
    ) -> Result<(Credentials, Map<String, Value>)> {
        // The values of the integration and the signed assertion are not
        // stored with the connection: each token call gets the current ones.
        let mut values = fields.clone();
        if !provider.integration_config.is_empty() {
            let secret = self.client_secret(integration)?;
            add_integration_values(provider, integration, secret.as_ref(), &mut values)?;
        }
        let mut vars = json!({
            "connectionConfig": cfg,
            "assertionOption": values,
            "credentials": values,
            "random": self.random_token(16),
        });
        tokens::sign_two_step(provider, &mut vars, self.now())?;
        let mut raw = Value::Null;
        let mut metadata = Map::new();
        for (i, call) in tokens::two_step_calls(provider)?.iter().enumerate() {
            let request = tokens::two_step_call_request(provider, call, &vars)?;
            raw = self.token_json(request, code).await?;
            metadata.extend(crate::oauth2::extract_metadata(
                &raw,
                &provider.token_response_metadata,
            ));
            vars[format!("step{}", i + 1)] = raw.clone();
        }
        let (token, expires_at) = tokens::two_step_token(provider, &raw, self.now())
            .map_err(|_| provider_error(code, None, "the reply has no token"))?;
        let creds = Credentials::TwoStep(TokenCredentials {
            token,
            expires_at,
            raw,
            fields,
        });
        Ok((creds, metadata))
    }

    /// Signs a `JWT` mode token with the inputs of the end user.
    pub(super) fn jwt_credentials(
        &self,
        provider: &Provider,
        cfg: &Map<String, Value>,
        fields: Map<String, Value>,
    ) -> Result<Credentials> {
        let vars = json!({
            "connectionConfig": cfg,
            "credentials": fields,
            "random": self.random_token(16),
        });
        let (token, expires_at) = tokens::jwt_token(provider, &vars, self.now())?;
        Ok(Credentials::Jwt(TokenCredentials {
            token,
            expires_at: Some(expires_at),
            raw: Value::Null,
            fields,
        }))
    }

    /// Gets a GitHub App installation token. The integration client id is
    /// the app id. The client secret is the PEM private key of the app.
    pub(super) async fn app_credentials(
        &self,
        provider: &Provider,
        integration: &IntegrationRow,
        cfg: &Map<String, Value>,
        code: &'static str,
    ) -> Result<Credentials> {
        let app_id = integration
            .client_id
            .clone()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::MissingField("client_id".to_owned()))?;
        let key = self
            .client_secret(integration)?
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::MissingField("client_secret".to_owned()))?;
        let jwt = tokens::github_app_jwt(&app_id, key.expose(), self.now())?;
        let url = provider.token_url_for(&AuthMode::App).ok_or_else(|| {
            Error::Internal(format!("provider {} has no token URL", provider.name))
        })?;
        let url = template::render_url(url, &json!({ "connectionConfig": cfg }))?;
        let request = HttpRequest::new("POST", url)
            .header("accept", "application/vnd.github+json")
            .header("authorization", format!("Bearer {jwt}"))
            .header("user-agent", crate::oauth2::USER_AGENT);
        let raw = self.token_json(request, code).await?;
        let (access_token, expires_at) = tokens::app_token(&raw, self.now())
            .map_err(|_| provider_error(code, None, "the reply has no token"))?;
        Ok(Credentials::App(AppCredentials {
            access_token,
            expires_at,
            raw,
        }))
    }

    async fn connect_fields(
        &self,
        token: &str,
        integration: &str,
        mode: AuthMode,
        fields: Map<String, Value>,
        options: ConnectOptions,
    ) -> Result<Connection> {
        let t = self
            .target(token, integration, std::slice::from_ref(&mode))
            .await?;
        let fields = check_fields(&t.provider, fields)?;
        let mut cfg = self.connection_config(
            &t.provider,
            options.connection_config,
            &t.defaults.connection_config,
        )?;
        let creds = if mode == AuthMode::Jwt {
            self.jwt_credentials(&t.provider, &cfg, fields)?
        } else {
            let (creds, metadata) = self
                .two_step_credentials(
                    &t.provider,
                    &t.integration,
                    &cfg,
                    fields,
                    "token_exchange_failed",
                )
                .await?;
            cfg.extend(metadata);
            creds
        };
        self.verify_credentials(&t.provider, &creds, &cfg).await?;
        let key = ConnectionKey::new(integration, t.connection_id(self));
        let env = t.session.environment.clone();
        self.save_connection(&env, &key, &t.provider, creds, cfg, Some(&t.session), None)
            .await
    }

    /// Makes a `TWO_STEP` connection. San Mateo keeps `fields` (sealed) to
    /// get the next token.
    ///
    /// # Errors
    ///
    /// Session errors, [`Error::MissingField`] for a required credential
    /// field, [`Error::Provider`] with `token_exchange_failed`.
    pub async fn connect_two_step(
        &self,
        token: &str,
        integration: &str,
        fields: Map<String, Value>,
        options: ConnectOptions,
    ) -> Result<Connection> {
        self.connect_fields(token, integration, AuthMode::TwoStep, fields, options)
            .await
    }

    /// Makes a `JWT` connection. San Mateo keeps `fields` (sealed) to sign
    /// the next token.
    ///
    /// # Errors
    ///
    /// Session errors, [`Error::MissingField`] for a required credential
    /// field, [`Error::Invalid`] for a key that cannot sign.
    pub async fn connect_jwt(
        &self,
        token: &str,
        integration: &str,
        fields: Map<String, Value>,
        options: ConnectOptions,
    ) -> Result<Connection> {
        self.connect_fields(token, integration, AuthMode::Jwt, fields, options)
            .await
    }

    /// Starts a GitHub App install. Returns the install URL.
    pub(super) async fn app_start(
        &self,
        t: &Target,
        mut cfg: Map<String, Value>,
    ) -> Result<String> {
        let link = t
            .integration
            .custom
            .get(APP_LINK)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::MissingField(APP_LINK.to_owned()))?;
        // The developer sets the link. It replaces an end-user value.
        cfg.insert(
            "appPublicLink".to_owned(),
            json!(link.trim_end_matches('/')),
        );
        let template = t
            .provider
            .authorization_url
            .as_deref()
            .unwrap_or("${connectionConfig.appPublicLink}/installations/new");
        let auth_url = template::render_url(template, &json!({ "connectionConfig": cfg }))?;
        let mut url =
            url::Url::parse(&auth_url).map_err(|_| invalid("the app install URL is not valid"))?;
        let state = self.random_token(32);
        url.query_pairs_mut().append_pair("state", &state);
        let state_hash = self.inner.keys.lookup_hash(&state);
        let redirect_uri = self.redirect_uri(&t.integration)?;
        self.insert_flow(t, state_hash, None, cfg, redirect_uri)
            .await?;
        Ok(url.into())
    }

    /// Ends a GitHub App install: GitHub sends `installation_id`.
    pub(super) async fn app_callback(
        &self,
        row: &OAuthSessionRow,
        integration: &IntegrationRow,
        provider: &Provider,
        query: &BTreeMap<String, String>,
        session: Option<&ConnectSession>,
    ) -> Result<Connection> {
        if let Some(e) = redirect_error(query) {
            return Err(e);
        }
        let id = query
            .get("installation_id")
            .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
            .ok_or_else(|| invalid("the callback has no valid installation_id"))?;
        let mut cfg = match &row.connection_config {
            Value::Object(m) => m.clone(),
            _ => Map::new(),
        };
        cfg.insert("installation_id".to_owned(), json!(id));
        self.check_installation_owner(row, id, session).await?;
        let creds = self
            .app_credentials(provider, integration, &cfg, "token_exchange_failed")
            .await?;
        let key = ConnectionKey::new(&row.provider_config_key, &row.connection_id);
        self.save_connection(&row.environment, &key, provider, creds, cfg, session, None)
            .await
    }

    /// Refuses an installation that a connection of another end user holds.
    ///
    /// The callback query comes from the browser, so an end user can send
    /// the `installation_id` of another tenant. The app key makes a token
    /// for each installation of the app. This check stops a takeover of an
    /// installation that is already connected. It does not prove that the
    /// end user owns a new installation: that needs the user authorization
    /// of GitHub during the install.
    async fn check_installation_owner(
        &self,
        row: &OAuthSessionRow,
        id: &str,
        session: Option<&ConnectSession>,
    ) -> Result<()> {
        let filter = ConnectionFilter {
            provider_config_key: Some(row.provider_config_key.clone()),
            connection_config: Some(("installation_id".to_owned(), id.to_owned())),
            ..ConnectionFilter::default()
        };
        let user = session
            .and_then(|s| s.end_user.as_ref())
            .map(|u| u.id.as_str());
        let held = self
            .inner
            .store
            .list_connections(&row.environment, &filter)
            .await?
            .into_iter()
            .any(|c| {
                c.connection_id != row.connection_id
                    && c.end_user.as_ref().map(|u| u.id.as_str()) != user
            });
        if held {
            return Err(invalid(
                "the installation belongs to a connection of another end user",
            ));
        }
        Ok(())
    }

    fn oauth1_signer<'a>(
        &self,
        provider: &Provider,
        consumer: (&'a str, &'a str),
        token: Option<(&'a str, &'a str)>,
        nonce: &'a str,
        extra: Vec<(String, String)>,
    ) -> Signer<'a> {
        Signer {
            consumer_key: consumer.0,
            consumer_secret: consumer.1,
            token: token.map(|t| t.0),
            token_secret: token.map_or("", |t| t.1),
            method: provider.signature_method.unwrap_or_default(),
            timestamp: self.now().timestamp(),
            nonce,
            extra,
        }
    }

    fn consumer(&self, integration: &IntegrationRow) -> Result<(String, Secret)> {
        let key = integration
            .client_id
            .clone()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::MissingField("client_id".to_owned()))?;
        let secret = self
            .client_secret(integration)?
            .ok_or_else(|| Error::MissingField("client_secret".to_owned()))?;
        Ok((key, secret))
    }

    /// Reads `oauth_token` and `oauth_token_secret` from a form reply.
    fn oauth1_pair(
        body: &[u8],
        code: &'static str,
    ) -> Result<(Map<String, Value>, Secret, Secret)> {
        let raw = oauth1::parse_reply(body);
        let get = |k: &str| {
            raw.get(k)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(Secret::new)
        };
        match (get("oauth_token"), get("oauth_token_secret")) {
            (Some(t), Some(s)) => Ok((raw, t, s)),
            _ => Err(provider_error(code, None, "the reply has no OAuth1 token")),
        }
    }

    /// Starts an `OAuth1` flow: gets a temporary token, then returns the
    /// authorization URL.
    pub(super) async fn oauth1_start(
        &self,
        t: &Target,
        cfg: Map<String, Value>,
        extra: BTreeMap<String, String>,
    ) -> Result<String> {
        let (key, secret) = self.consumer(&t.integration)?;
        let vars = json!({ "connectionConfig": cfg });
        let request_url = t.provider.request_url.as_deref().ok_or_else(|| {
            Error::Internal(format!("provider {} has no request URL", t.provider.name))
        })?;
        let request_url = crate::proxy::add_query(
            &template::render_url(request_url, &vars)?,
            &t.provider
                .render_params(&t.provider.request_params, &vars)?
                .into_iter()
                .collect::<Vec<_>>(),
        )?;
        let redirect_uri = self.redirect_uri(&t.integration)?;
        let nonce = self.random_token(16);
        let signer = self.oauth1_signer(
            &t.provider,
            (&key, secret.expose()),
            None,
            &nonce,
            vec![("oauth_callback".to_owned(), redirect_uri.clone())],
        );
        let request = signer.sign(
            HttpRequest::new("POST", request_url).header("user-agent", crate::oauth2::USER_AGENT),
        )?;
        let body = self.token_body(request, "request_token_failed").await?;
        let (_, temp, temp_secret) = Self::oauth1_pair(&body, "request_token_failed")?;
        let state_hash = self.inner.keys.lookup_hash(&oauth1_state(temp.expose()));
        let sealed = self.inner.keys.seal(
            temp_secret.expose().as_bytes(),
            &crate::crypto::aad(&["oauth", &state_hash]),
        )?;
        let auth_url = t.provider.authorization_url.as_deref().ok_or_else(|| {
            Error::Internal(format!(
                "provider {} has no authorization URL",
                t.provider.name
            ))
        })?;
        let mut url = url::Url::parse(&template::render_url(auth_url, &vars)?)
            .map_err(|_| invalid("the authorization URL is not valid"))?;
        {
            let mut q = url.query_pairs_mut();
            for (k, v) in t
                .provider
                .render_params(&t.provider.authorization_params, &vars)?
                .into_iter()
                .chain(extra)
                .chain(t.defaults.authorization_params.clone())
                .filter(|(k, _)| k != "oauth_token")
            {
                q.append_pair(&k, &v);
            }
            q.append_pair("oauth_token", temp.expose());
        }
        self.insert_flow(t, state_hash, Some(sealed), cfg, redirect_uri)
            .await?;
        Ok(url.into())
    }

    /// Ends an `OAuth1` flow: trades the verifier for an access token.
    pub(super) async fn oauth1_callback(
        &self,
        row: &OAuthSessionRow,
        integration: &IntegrationRow,
        provider: &Provider,
        query: &BTreeMap<String, String>,
        session: Option<&ConnectSession>,
    ) -> Result<Connection> {
        // `denied` holds the temporary token. Keep it out of the message: the
        // message goes to the result page and to the failure webhook.
        if query.contains_key("denied") {
            return Err(provider_error(
                "authorization_denied",
                None,
                "the user denied the authorization",
            ));
        }
        if let Some(e) = redirect_error(query) {
            return Err(e);
        }
        let temp = query
            .get("oauth_token")
            .filter(|v| !v.is_empty())
            .ok_or_else(|| invalid("the callback has no oauth_token"))?;
        let verifier = query
            .get("oauth_verifier")
            .filter(|v| !v.is_empty())
            .ok_or_else(|| invalid("the callback has no oauth_verifier"))?;
        let sealed = row
            .code_verifier
            .as_deref()
            .ok_or_else(|| Error::Internal("the OAuth1 flow has no token secret".to_owned()))?;
        let temp_secret = String::from_utf8(
            self.inner
                .keys
                .open(sealed, &crate::crypto::aad(&["oauth", &row.state_hash]))?,
        )
        .map_err(|_| Error::Crypto)?;
        let cfg = match &row.connection_config {
            Value::Object(m) => m.clone(),
            _ => Map::new(),
        };
        let token_url = provider.token_url_for(&AuthMode::OAuth1).ok_or_else(|| {
            Error::Internal(format!("provider {} has no token URL", provider.name))
        })?;
        let token_url = template::render_url(token_url, &json!({ "connectionConfig": cfg }))?;
        let (key, secret) = self.consumer(integration)?;
        let nonce = self.random_token(16);
        let signer = self.oauth1_signer(
            provider,
            (&key, secret.expose()),
            Some((temp, &temp_secret)),
            &nonce,
            vec![("oauth_verifier".to_owned(), verifier.clone())],
        );
        let request = signer.sign(
            HttpRequest::new("POST", token_url).header("user-agent", crate::oauth2::USER_AGENT),
        )?;
        let body = self.token_body(request, "token_exchange_failed").await?;
        let (raw, oauth_token, oauth_token_secret) =
            Self::oauth1_pair(&body, "token_exchange_failed")?;
        let creds = Credentials::OAuth1(OAuth1Credentials {
            oauth_token,
            oauth_token_secret,
            raw: Value::Object(raw),
        });
        let key = ConnectionKey::new(&row.provider_config_key, &row.connection_id);
        self.save_connection(&row.environment, &key, provider, creds, cfg, session, None)
            .await
    }

    /// Signs a proxy request of an `OAuth1` connection.
    pub(super) fn oauth1_sign(
        &self,
        provider: &Provider,
        credentials: &Credentials,
        consumer: (Option<&str>, Option<&str>),
        request: HttpRequest,
    ) -> Result<HttpRequest> {
        let Credentials::OAuth1(c) = credentials else {
            return Ok(request);
        };
        let nonce = self.random_token(16);
        let signer = self.oauth1_signer(
            provider,
            (
                consumer.0.unwrap_or_default(),
                consumer.1.unwrap_or_default(),
            ),
            Some((c.oauth_token.expose(), c.oauth_token_secret.expose())),
            &nonce,
            Vec::new(),
        );
        signer.sign(request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_and_required_fields() {
        let c = crate::provider::Catalog::from_yaml_str(
            "p:\n  auth_mode: TWO_STEP\n  credentials:\n    username: {type: string}\n    otp: {type: string, optional: true}\n",
        )
        .unwrap();
        let p = c.get("p").unwrap();
        let m = |v: Value| v.as_object().cloned().unwrap();
        assert!(check_fields(&p, m(json!({"username": "u"}))).is_ok());
        assert!(matches!(
            check_fields(&p, m(json!({"username": ""}))),
            Err(Error::MissingField(f)) if f == "username"
        ));
        assert!(matches!(
            check_fields(&p, m(json!({"username": "u", "type": "x"}))),
            Err(Error::Invalid(_))
        ));
        assert_eq!(oauth1_state("t"), "oauth1:t");
        assert_eq!(
            reply_message(br#"{"message":"Bad credentials"}"#).as_deref(),
            Some("Bad credentials")
        );
    }
}
