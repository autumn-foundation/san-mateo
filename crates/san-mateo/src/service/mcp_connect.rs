//! `MCP_OAUTH2`: signs an end user in to a remote MCP server and refreshes
//! the token. See ADR 0064.
//!
//! [`super::mcp_auth`] is the opposite direction: there San Mateo is the MCP
//! server.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use url::Url;

use super::connect::Target;
use super::discovery::{AuthServer, discovery_error};
use super::{ConnectSession, Connection, SanMateo, invalid};
use crate::credentials::{ClientRegistration, Credentials, McpClient, McpOAuth2Credentials};
use crate::discovery::{self, ClientAuthMethod, ClientMetadata};
use crate::error::{Error, Result};
use crate::model::ConnectionKey;
use crate::oauth2;
use crate::policy;
use crate::provider::{AuthMode, BodyFormat, Provider};
use crate::secret::Secret;
use crate::store::{ConnectionRow, IntegrationRow, OAuthSessionRow};
use crate::template;
use crate::transport::HttpRequest;

/// The integration `custom` key with the issuer of the authorization server.
///
/// An `MCP_OAUTH2` integration with a `client_id` needs it: the client goes
/// only to this issuer. With no `client_id`, it selects one of the
/// authorization servers that the MCP server names.
pub const MCP_ISSUER: &str = "mcp_issuer";

/// The integration `custom` key that permits dynamic client registration.
/// The values are `true` and `false` (the default).
pub const MCP_DYNAMIC_REGISTRATION: &str = "mcp_dynamic_registration";

/// The integration `custom` key with the client name that an authorization
/// server shows to the end user. The default is `San Mateo`.
pub const MCP_CLIENT_NAME: &str = "mcp_client_name";

/// The scope that asks for a refresh token.
const OFFLINE_ACCESS: &str = "offline_access";

/// The secrets of a flow between the start and the callback.
#[derive(Serialize, Deserialize)]
struct McpFlow {
    verifier: Secret,
    token_endpoint: String,
    /// The server says that each callback has `iss`.
    iss_supported: bool,
    /// The auth method. The client of the integration has none in `client`.
    auth_method: ClientAuthMethod,
    client: McpClient,
}

/// What San Mateo knows of an MCP server before the client choice.
struct Discovered {
    resource: String,
    scopes: Vec<String>,
    server: std::sync::Arc<AuthServer>,
}

/// Refuses wrong values of [`MCP_ISSUER`] and [`MCP_DYNAMIC_REGISTRATION`].
pub(super) fn check_custom(custom: &BTreeMap<String, String>) -> Result<()> {
    if let Some(v) = custom.get(MCP_DYNAMIC_REGISTRATION)
        && !matches!(v.as_str(), "true" | "false")
    {
        return Err(invalid(format!(
            "custom {MCP_DYNAMIC_REGISTRATION} must be \"true\" or \"false\""
        )));
    }
    if let Some(v) = custom.get(MCP_ISSUER) {
        let ok = Url::parse(v).is_ok_and(|u| {
            // `http` is for a server on the computer of the developer. The
            // discovery refuses it unless the proxy settings permit it.
            let local = matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
            (u.scheme() == "https" || (u.scheme() == "http" && local))
                && u.query().is_none()
                && u.fragment().is_none()
        });
        if !ok {
            return Err(invalid(format!(
                "custom {MCP_ISSUER} must be the https URL of an issuer, with no query"
            )));
        }
    }
    Ok(())
}

/// Returns the cache owner of the dynamic clients of an integration.
fn owner(integration: &IntegrationRow) -> String {
    format!("{}\n{}", integration.environment, integration.unique_key)
}

/// Reads a scope list with spaces.
fn split(scopes: &str) -> Vec<String> {
    scopes.split_whitespace().map(str::to_owned).collect()
}

impl SanMateo {
    /// Returns the URL of the MCP server of a connection.
    fn mcp_server_url(&self, provider: &Provider, cfg: &Map<String, Value>) -> Result<Url> {
        let base = provider
            .base_url()
            .ok_or_else(|| invalid(format!("provider {} has no proxy base URL", provider.name)))?;
        let text = template::render_url(base, &json!({ "connectionConfig": cfg }))?;
        crate::proxy::check_upstream(&text, None, false, &self.inner.config.proxy)?;
        Url::parse(&text)
            .ok()
            .filter(|u| u.fragment().is_none() && u.username().is_empty() && u.password().is_none())
            .ok_or_else(|| {
                invalid("the MCP server URL must have no user name, password or fragment")
            })
    }

    /// Asks the MCP server for its sign-in, then its authorization server.
    async fn mcp_discover(&self, url: &Url, pinned: Option<&str>) -> Result<Discovered> {
        // A server answers a request with no token with a 401 before it reads
        // the body. A server with no sign-in sees a usual first message.
        let probe = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "san-mateo", "version": env!("CARGO_PKG_VERSION")},
            },
        });
        let request = HttpRequest::new("POST", url.as_str())
            .header("accept", "application/json, text/event-stream")
            .header("content-type", "application/json")
            .body(probe.to_string().into_bytes());
        // A probe that fails is not the end: the well-known URLs can answer.
        let challenge = self
            .send_discovery(request)
            .await?
            .ok()
            .filter(|r| r.status == 401)
            .and_then(|r| discovery::bearer_challenge(&r.headers))
            .unwrap_or_default();
        let meta = self
            .resource_metadata(url, challenge.resource_metadata)
            .await?;
        let (resource, issuers, supported) = match meta {
            Some(m) => (
                m.resource,
                m.authorization_servers.unwrap_or_default(),
                m.scopes_supported.unwrap_or_default(),
            ),
            None => (url.to_string(), Vec::new(), Vec::new()),
        };
        let issuer = match pinned {
            Some(pin) if issuers.is_empty() => pin.to_owned(),
            Some(pin) => issuers
                .iter()
                .find(|i| discovery::same_issuer(i, pin))
                .cloned()
                .ok_or_else(|| {
                    invalid(format!(
                        "custom {MCP_ISSUER} is {pin}, but the MCP server uses {}",
                        issuers.join(", ")
                    ))
                })?,
            None => issuers
                .into_iter()
                .next()
                .unwrap_or_else(|| url.origin().ascii_serialization()),
        };
        let server = self.auth_server(&issuer).await?;
        let scopes = challenge.scope.map_or(supported, |s| split(&s));
        Ok(Discovered {
            resource,
            scopes,
            server,
        })
    }

    /// Starts the flow of an `MCP_OAUTH2` integration. Returns the URL for
    /// the browser.
    pub(super) async fn mcp_start(
        &self,
        t: &Target,
        cfg: Map<String, Value>,
        user_params: BTreeMap<String, String>,
    ) -> Result<String> {
        if user_params.contains_key("resource") {
            return Err(invalid("the authorization parameter resource is reserved"));
        }
        let integration = &t.integration;
        let url = self.mcp_server_url(&t.provider, &cfg)?;
        let pinned = integration.custom.get(MCP_ISSUER).map(String::as_str);
        let found = self.mcp_discover(&url, pinned).await?;
        let mut scopes = Self::requested_scopes(integration, &t.provider);
        if scopes.is_empty() {
            scopes = found.scopes;
        }
        let meta = &found.server.meta;
        let offline = meta
            .scopes_supported
            .iter()
            .flatten()
            .any(|s| s == OFFLINE_ACCESS);
        // With no scopes, the server chooses its default ones. One scope more
        // would replace them.
        if offline && !scopes.is_empty() && !scopes.iter().any(|s| s == OFFLINE_ACCESS) {
            scopes.push(OFFLINE_ACCESS.to_owned());
        }
        let (client, auth_method, redirect_uri) = self
            .mcp_client(integration, &found.server, found.resource, &scopes)
            .await?;

        let vars = json!({ "connectionConfig": cfg });
        let mut params = t
            .provider
            .render_params(&t.provider.authorization_params, &vars)?;
        params.extend(user_params);
        params.extend(t.defaults.authorization_params.clone());
        params.insert("resource".to_owned(), client.resource.clone());
        let state = self.random_token(32);
        let state_hash = self.inner.keys.lookup_hash(&state);
        let verifier = self.random_token(32);
        let to = oauth2::authorize_url(&oauth2::AuthorizeRequest {
            authorization_url: &found.server.authorization_endpoint,
            client_id: &client.client_id,
            redirect_uri: &redirect_uri,
            scopes: &scopes,
            scope_separator: " ",
            state: &state,
            code_challenge: Some(&oauth2::pkce_challenge(&verifier)),
            params: &params,
        })?;
        let flow = McpFlow {
            verifier: Secret::new(verifier),
            token_endpoint: found.server.token_endpoint.clone(),
            iss_supported: meta
                .authorization_response_iss_parameter_supported
                .unwrap_or(false),
            auth_method,
            client,
        };
        let sealed = self
            .inner
            .keys
            .seal_json(&flow, &Self::mcp_flow_aad(&state_hash))?;
        self.insert_flow(t, state_hash, Some(sealed), cfg, redirect_uri)
            .await?;
        Ok(to)
    }

    /// Not the AAD of an `OAUTH2` verifier: a catalog change during a flow
    /// must not send this value to a token endpoint as a verifier.
    fn mcp_flow_aad(state_hash: &str) -> Vec<u8> {
        crate::crypto::aad(&["mcp_oauth", state_hash])
    }

    /// Chooses the client of a flow, its auth method and its redirect URI.
    async fn mcp_client(
        &self,
        integration: &IntegrationRow,
        server: &AuthServer,
        resource: String,
        scopes: &[String],
    ) -> Result<(McpClient, ClientAuthMethod, String)> {
        let meta = &server.meta;
        let issuer = &meta.issuer;
        let (env, key) = (&integration.environment, &integration.unique_key);
        let tag = discovery::issuer_tag(issuer);
        let document =
            meta.client_id_metadata_document_supported.unwrap_or(false) && self.has_public_url();
        let dynamic_on = integration
            .custom
            .get(MCP_DYNAMIC_REGISTRATION)
            .is_some_and(|v| v == "true");
        let choice = policy::oauth_client_choice(
            integration.client_id.is_some(),
            integration
                .custom
                .get(MCP_ISSUER)
                .is_some_and(|pin| discovery::same_issuer(pin, issuer)),
            document,
            dynamic_on,
            meta.registration_endpoint.is_some(),
        );
        let client = |registration, client_id: String| McpClient {
            registration,
            issuer: issuer.clone(),
            resource,
            client_id,
            client_secret: None,
            auth_method: None,
        };
        match choice {
            policy::OAUTH_CLIENT_REGISTERED => {
                let id = integration.client_id.clone().unwrap_or_default();
                Ok((
                    client(ClientRegistration::Registered, id),
                    registered_auth_method(server, integration.client_secret.is_some())?,
                    self.redirect_uri(integration)?,
                ))
            }
            policy::OAUTH_CLIENT_WRONG_ISSUER => Err(invalid(format!(
                "the MCP server uses the authorization server {issuer}: set custom {MCP_ISSUER} \
                 to it when the client_id of the integration is from there"
            ))),
            policy::OAUTH_CLIENT_DOCUMENT => Ok((
                client(
                    ClientRegistration::Document,
                    self.client_document_url(env, key, &tag),
                ),
                ClientAuthMethod::None,
                self.issuer_redirect_uri(env, key, &tag)?,
            )),
            policy::OAUTH_CLIENT_DYNAMIC => {
                let redirect_uri = self.issuer_redirect_uri(env, key, &tag)?;
                let mut metadata = self.client_metadata(integration, redirect_uri.clone());
                metadata.scope = Some(scopes.join(" ")).filter(|s| !s.is_empty());
                let made = self
                    .dynamic_client(server, &owner(integration), metadata)
                    .await?;
                let client = McpClient {
                    client_secret: made.client_secret,
                    auth_method: Some(made.auth_method),
                    ..client(ClientRegistration::Dynamic, made.client_id)
                };
                Ok((client, made.auth_method, redirect_uri))
            }
            _ => {
                let or = if meta.registration_endpoint.is_some() {
                    format!(", or set custom {MCP_DYNAMIC_REGISTRATION} to \"true\"")
                } else {
                    String::new()
                };
                Err(invalid(format!(
                    "the authorization server {issuer} needs a registered client: register one \
                     and set the client_id and custom {MCP_ISSUER} of the integration{or}"
                )))
            }
        }
    }

    /// `true` when another server can read the client document at
    /// `server_url`.
    pub(super) fn has_public_url(&self) -> bool {
        let url = &self.inner.config.server_url;
        url.starts_with("https://")
            && crate::proxy::check_upstream(url, None, false, &self.inner.config.proxy).is_ok()
    }

    /// The URL of the client document for one issuer. It is the client id.
    fn client_document_url(&self, env: &str, key: &str, tag: &str) -> String {
        format!(
            "{}/oauth/client/{}/{}/{tag}",
            self.inner.config.server_url.trim_end_matches('/'),
            template::encode_component(env),
            template::encode_component(key),
        )
    }

    fn client_metadata(
        &self,
        integration: &IntegrationRow,
        redirect_uri: String,
    ) -> ClientMetadata {
        let name = integration
            .custom
            .get(MCP_CLIENT_NAME)
            .map(|n| n.trim())
            .filter(|n| !n.is_empty())
            .unwrap_or("San Mateo");
        ClientMetadata::new(name, &self.inner.config.server_url, redirect_uri)
    }

    /// Returns the published client document of an `MCP_OAUTH2` integration
    /// for one issuer (`GET /oauth/client/{env}/{key}/{issuer_tag}`).
    ///
    /// # Errors
    ///
    /// [`Error::UnknownIntegration`] also for an unknown environment, for an
    /// integration of another auth mode and for a wrong tag.
    pub async fn client_document(
        &self,
        env: &str,
        key: &str,
        issuer_tag: &str,
    ) -> Result<ClientMetadata> {
        let unknown = || Error::UnknownIntegration(key.to_owned());
        if !discovery::is_issuer_tag(issuer_tag) || self.environment(env).is_err() {
            return Err(unknown());
        }
        let integration = self.integration_row(env, key).await?;
        if self.catalog().require(&integration.provider)?.auth_mode != AuthMode::McpOAuth2 {
            return Err(unknown());
        }
        let redirect_uri = self.issuer_redirect_uri(env, key, issuer_tag)?;
        let mut doc = self.client_metadata(&integration, redirect_uri);
        doc.client_id = Some(self.client_document_url(env, key, issuer_tag));
        Ok(doc)
    }

    /// Ends the flow of an `MCP_OAUTH2` integration.
    pub(super) async fn mcp_callback(
        &self,
        row: &OAuthSessionRow,
        integration: &IntegrationRow,
        provider: &Provider,
        query: &BTreeMap<String, String>,
        session: Option<&ConnectSession>,
    ) -> Result<Connection> {
        let sealed = row.code_verifier.as_deref().ok_or(Error::Crypto)?;
        let flow: McpFlow = self
            .inner
            .keys
            .open_json(sealed, &Self::mcp_flow_aad(&row.state_hash))?;
        // First of all: an error text of another server is not for the
        // person.
        let iss = query.get("iss");
        if !policy::iss_accepted(
            flow.iss_supported,
            iss.is_some(),
            iss.is_some_and(|i| *i == flow.client.issuer),
        ) {
            tracing::warn!(
                integration = %row.provider_config_key,
                "an OAuth callback has no iss, or the iss of another issuer"
            );
            return Err(Error::InvalidOAuthState);
        }
        if let Some(e) = super::modes::redirect_error(query) {
            return Err(e);
        }
        let code = query
            .get("code")
            .filter(|c| !c.is_empty())
            .ok_or_else(|| invalid("the callback has no authorization code"))?;
        let params = oauth2::code_exchange_params(
            code,
            &row.redirect_uri,
            Some(flow.verifier.expose()),
            &BTreeMap::new(),
        );
        let creds = self
            .mcp_client_token(
                integration,
                provider,
                &flow.token_endpoint,
                flow.auth_method,
                flow.client.clone(),
                params,
                "token_exchange_failed",
            )
            .await
            .inspect_err(|_| {
                if flow.client.registration == ClientRegistration::Dynamic {
                    self.forget_dynamic_client(
                        &owner(integration),
                        &flow.client.issuer,
                        &row.redirect_uri,
                    );
                }
            })?;
        let cfg = match &row.connection_config {
            Value::Object(m) => m.clone(),
            _ => Map::new(),
        };
        let key = ConnectionKey::new(&row.provider_config_key, &row.connection_id);
        self.save_connection(
            &row.environment,
            &key,
            provider,
            Credentials::McpOAuth2(creds),
            cfg,
            session,
            None,
        )
        .await
    }

    /// Sends a token request with the client and the `resource` of `client`.
    #[allow(clippy::too_many_arguments)]
    async fn mcp_client_token(
        &self,
        integration: &IntegrationRow,
        provider: &Provider,
        token_endpoint: &str,
        auth_method: ClientAuthMethod,
        client: McpClient,
        mut params: Vec<(String, String)>,
        code: &'static str,
    ) -> Result<McpOAuth2Credentials> {
        crate::proxy::check_upstream(token_endpoint, None, false, &self.inner.config.proxy)?;
        params.push(("resource".to_owned(), client.resource.clone()));
        let secret = match (auth_method, client.registration) {
            (ClientAuthMethod::None, _) => None,
            (_, ClientRegistration::Registered) => self.client_secret(integration)?,
            _ => client.client_secret.clone(),
        }
        .unwrap_or_default();
        let request = oauth2::client_request(
            token_endpoint,
            auth_method == ClientAuthMethod::ClientSecretBasic,
            BodyFormat::Form,
            &client.client_id,
            secret.expose(),
            params,
        );
        let reply = self.token_call(request, provider, code).await?;
        let dpop = reply
            .raw
            .get("token_type")
            .and_then(Value::as_str)
            .is_some_and(|t| t.eq_ignore_ascii_case("dpop"));
        if dpop {
            return Err(Error::Provider {
                code,
                status: None,
                message: "the server gave a DPoP token, and this mode sends bearer tokens"
                    .to_owned(),
            });
        }
        Ok(McpOAuth2Credentials {
            access_token: reply.access_token,
            refresh_token: reply.refresh_token,
            expires_at: reply.expires_at,
            raw: reply.raw,
            client: Some(client),
        })
    }

    /// Asks the authorization server of a connection for a new token.
    pub(super) async fn mcp_refresh_credentials(
        &self,
        row: &ConnectionRow,
        provider: &Provider,
        old: &McpOAuth2Credentials,
    ) -> Result<Credentials> {
        const CODE: &str = "refresh_failed";
        let refresh_token = old
            .refresh_token
            .as_ref()
            .ok_or_else(|| invalid("the connection has no refresh token"))?;
        let mut client = old
            .client
            .clone()
            .ok_or_else(|| invalid("the connection has no OAuth client: connect again"))?;
        let integration = self
            .integration_row(&row.environment, &row.provider_config_key)
            .await?;
        if client.registration == ClientRegistration::Registered {
            // The secret of the integration goes only to its own issuer. An
            // import can name any issuer.
            let pin = integration.custom.get(MCP_ISSUER);
            if !pin.is_some_and(|p| discovery::same_issuer(p, &client.issuer)) {
                return Err(invalid(format!(
                    "the connection is from {}, and custom {MCP_ISSUER} of the integration is \
                     another issuer",
                    client.issuer
                )));
            }
            client.client_id = integration
                .client_id
                .clone()
                .ok_or_else(|| Error::MissingField("client_id".to_owned()))?;
        }
        let server = self
            .auth_server(&client.issuer)
            .await
            .map_err(|e| match e {
                Error::Provider {
                    status, message, ..
                } => Error::Provider {
                    code: CODE,
                    status,
                    message,
                },
                other => other,
            })?;
        let auth_method = match client.registration {
            ClientRegistration::Registered => {
                registered_auth_method(&server, integration.client_secret.is_some())?
            }
            ClientRegistration::Document => ClientAuthMethod::None,
            ClientRegistration::Dynamic => client.auth_method.unwrap_or(ClientAuthMethod::None),
        };
        let params =
            oauth2::refresh_params(refresh_token.expose(), &BTreeMap::new(), &BTreeMap::new());
        let mut fresh = self
            .mcp_client_token(
                &integration,
                provider,
                &server.token_endpoint,
                auth_method,
                client,
                params,
                CODE,
            )
            .await?;
        // A server that does not rotate the refresh token gives none.
        fresh.refresh_token = fresh.refresh_token.or_else(|| old.refresh_token.clone());
        Ok(Credentials::McpOAuth2(fresh))
    }
}

/// The auth method of the client of the integration.
fn registered_auth_method(server: &AuthServer, has_secret: bool) -> Result<ClientAuthMethod> {
    if !has_secret {
        return Ok(ClientAuthMethod::None);
    }
    server
        .meta
        .auth_method(&[
            ClientAuthMethod::ClientSecretBasic,
            ClientAuthMethod::ClientSecretPost,
        ])
        .ok_or_else(|| {
            discovery_error(format!(
                "{} does not take a client secret at its token endpoint",
                server.meta.issuer
            ))
        })
}
