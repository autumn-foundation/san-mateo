//! Connection credentials. The JSON shape is the same as in the Nango API.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::atproto::Did;
use crate::discovery::ClientAuthMethod;
use crate::provider::AuthMode;
use crate::secret::Secret;

/// `OAuth2` authorization code credentials.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuth2Credentials {
    /// The access token.
    pub access_token: Secret,
    /// The refresh token, if the provider gave one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<Secret>,
    /// The expiry instant, if the provider gave one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    /// The token reply as it came from the provider.
    #[serde(default)]
    pub raw: Value,
}

/// `OAuth2` client credentials.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientCredentials {
    /// The access token.
    pub token: Secret,
    /// The expiry instant, if the provider gave one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    /// The client id.
    pub client_id: String,
    /// The client secret.
    pub client_secret: Secret,
    /// The token reply as it came from the provider.
    #[serde(default)]
    pub raw: Value,
}

/// A token that San Mateo makes or gets again from stored inputs:
/// `TWO_STEP` and `JWT` credentials.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenCredentials {
    /// The token.
    pub token: Secret,
    /// The expiry instant, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    /// The token reply as it came from the provider. `null` for a JWT.
    #[serde(default)]
    pub raw: Value,
    /// The inputs of the end user, for example `username` and `password`
    /// or `privateKey`. San Mateo uses them to make the next token.
    #[serde(flatten)]
    pub fields: Map<String, Value>,
}

/// GitHub App installation credentials (`APP`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppCredentials {
    /// The installation access token.
    pub access_token: Secret,
    /// The expiry instant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    /// The token reply as it came from the provider.
    #[serde(default)]
    pub raw: Value,
}

/// OAuth 1.0a credentials.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuth1Credentials {
    /// The access token.
    pub oauth_token: Secret,
    /// The token secret.
    pub oauth_token_secret: Secret,
    /// The token reply as it came from the provider.
    #[serde(default)]
    pub raw: Value,
}

/// AWS keys (`AWS_SIGV4`): the temporary keys of a role, or the access keys
/// of a user.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwsCredentials {
    /// The access key id.
    pub access_key_id: String,
    /// The secret access key.
    pub secret_access_key: Secret,
    /// The session token of temporary keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_token: Option<Secret>,
    /// The expiry instant of temporary keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    /// The role that San Mateo assumes to get the next keys. With no role,
    /// the keys do not refresh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role_arn: Option<String>,
    /// The external id that the role requires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
}

/// Where the client of an `MCP_OAUTH2` connection comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientRegistration {
    /// The client of the integration. Its secret stays in the integration.
    Registered,
    /// The client document that San Mateo publishes.
    Document,
    /// A dynamic client registration.
    Dynamic,
}

/// The OAuth client of an `MCP_OAUTH2` connection. A refresh needs it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpClient {
    /// Where the client comes from.
    pub registration: ClientRegistration,
    /// The issuer of the authorization server.
    pub issuer: String,
    /// The `resource` of the tokens (RFC 8707).
    pub resource: String,
    /// The client id.
    pub client_id: String,
    /// The client secret of a dynamic registration. It is never the secret
    /// of the integration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<Secret>,
    /// The client auth method of a dynamic registration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_method: Option<ClientAuthMethod>,
}

/// Credentials of a remote MCP server (`MCP_OAUTH2`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpOAuth2Credentials {
    /// The access token.
    pub access_token: Secret,
    /// The refresh token, if the server gave one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<Secret>,
    /// The expiry instant, if the server gave one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    /// The token reply as it came from the server.
    #[serde(default)]
    pub raw: Value,
    /// The client of the tokens. An import with no client does not refresh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<McpClient>,
}

/// Credentials of an AT Protocol account (`ATPROTO_OAUTH2`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AtprotoCredentials {
    /// The access token. It is good only with a proof of `dpop_key`.
    pub access_token: Secret,
    /// The refresh token. A server takes it one time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<Secret>,
    /// The expiry instant, if the server gave one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    /// The token reply as it came from the server.
    #[serde(default)]
    pub raw: Value,
    /// The DID: the permanent id of the account.
    pub did: Did,
    /// The origin of the server of the account (its PDS).
    pub pds_url: String,
    /// The issuer of the tokens.
    pub issuer: String,
    /// The OAuth client of the tokens.
    pub client_id: String,
    /// The P-256 private key of the DPoP proofs, as base64url.
    pub dpop_key: Secret,
}

/// The credentials of one connection.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum Credentials {
    /// `OAuth2` authorization code.
    #[serde(rename = "OAUTH2")]
    OAuth2(OAuth2Credentials),
    /// `OAuth2` client credentials.
    #[serde(rename = "OAUTH2_CC")]
    OAuth2ClientCredentials(ClientCredentials),
    /// An API key.
    #[serde(rename = "API_KEY")]
    ApiKey {
        /// The key.
        #[serde(rename = "apiKey")]
        api_key: Secret,
    },
    /// HTTP Basic auth.
    #[serde(rename = "BASIC")]
    Basic {
        /// The user name.
        username: String,
        /// The password.
        password: Secret,
    },
    /// No auth.
    #[serde(rename = "NONE")]
    Unauthenticated,
    /// A token from a token request with the inputs of the end user.
    #[serde(rename = "TWO_STEP")]
    TwoStep(TokenCredentials),
    /// A JSON Web Token that San Mateo signs.
    #[serde(rename = "JWT")]
    Jwt(TokenCredentials),
    /// A GitHub App installation token.
    #[serde(rename = "APP")]
    App(AppCredentials),
    /// OAuth 1.0a.
    #[serde(rename = "OAUTH1")]
    OAuth1(OAuth1Credentials),
    /// AWS keys that sign each request.
    #[serde(rename = "AWS_SIGV4")]
    AwsSigV4(AwsCredentials),
    /// A token of a remote MCP server.
    #[serde(rename = "MCP_OAUTH2")]
    McpOAuth2(McpOAuth2Credentials),
    /// A token of an AT Protocol account.
    #[serde(rename = "ATPROTO_OAUTH2")]
    AtprotoOAuth2(AtprotoCredentials),
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Only the mode, the expiry and the client id show. Tokens and `raw` do not.
        let mut d = f.debug_struct("Credentials");
        d.field("type", &self.auth_mode().as_str());
        if let Some(t) = self.expires_at() {
            d.field("expires_at", &t);
        }
        match self {
            Self::OAuth2(c) => d.field("has_refresh_token", &c.refresh_token.is_some()),
            Self::McpOAuth2(c) => d.field("has_refresh_token", &c.refresh_token.is_some()),
            Self::AtprotoOAuth2(c) => d
                .field("did", &c.did)
                .field("has_refresh_token", &c.refresh_token.is_some()),
            Self::OAuth2ClientCredentials(c) => d.field("client_id", &c.client_id),
            Self::Basic { username, .. } => d.field("username", username),
            Self::AwsSigV4(c) => d.field("role_arn", &c.role_arn),
            Self::TwoStep(_) | Self::Jwt(_) | Self::App(_) | Self::OAuth1(_) => {
                d.field("mode", &self.auth_mode().as_str().to_owned())
            }
            Self::ApiKey { .. } | Self::Unauthenticated => &mut d,
        };
        d.finish_non_exhaustive()
    }
}

impl Credentials {
    /// Returns the auth mode of these credentials.
    #[must_use]
    pub const fn auth_mode(&self) -> AuthMode {
        match self {
            Self::OAuth2(_) => AuthMode::OAuth2,
            Self::OAuth2ClientCredentials(_) => AuthMode::OAuth2ClientCredentials,
            Self::ApiKey { .. } => AuthMode::ApiKey,
            Self::Basic { .. } => AuthMode::Basic,
            Self::Unauthenticated => AuthMode::None,
            Self::TwoStep(_) => AuthMode::TwoStep,
            Self::Jwt(_) => AuthMode::Jwt,
            Self::App(_) => AuthMode::App,
            Self::OAuth1(_) => AuthMode::OAuth1,
            Self::AwsSigV4(_) => AuthMode::AwsSigV4,
            Self::McpOAuth2(_) => AuthMode::McpOAuth2,
            Self::AtprotoOAuth2(_) => AuthMode::AtprotoOAuth2,
        }
    }

    /// Returns the expiry instant, if any.
    #[must_use]
    pub const fn expires_at(&self) -> Option<DateTime<Utc>> {
        match self {
            Self::OAuth2(c) => c.expires_at,
            Self::OAuth2ClientCredentials(c) => c.expires_at,
            Self::TwoStep(c) | Self::Jwt(c) => c.expires_at,
            Self::App(c) => c.expires_at,
            Self::AwsSigV4(c) => c.expires_at,
            Self::McpOAuth2(c) => c.expires_at,
            Self::AtprotoOAuth2(c) => c.expires_at,
            _ => None,
        }
    }

    /// Returns the bearer token for the token modes: `OAuth2`, client
    /// credentials, `TWO_STEP`, `JWT`, `APP` and `MCP_OAUTH2`. The token of
    /// `ATPROTO_OAUTH2` is not a bearer token: it needs a proof.
    #[must_use]
    pub fn bearer_token(&self) -> Option<&str> {
        match self {
            Self::OAuth2(c) => Some(c.access_token.expose()),
            Self::OAuth2ClientCredentials(c) => Some(c.token.expose()),
            Self::TwoStep(c) | Self::Jwt(c) => Some(c.token.expose()),
            Self::App(c) => Some(c.access_token.expose()),
            Self::McpOAuth2(c) => Some(c.access_token.expose()),
            _ => None,
        }
    }

    /// Returns the refresh token, if any.
    #[must_use]
    pub fn refresh_token(&self) -> Option<&str> {
        match self {
            Self::OAuth2(c) => c.refresh_token.as_ref().map(Secret::expose),
            Self::McpOAuth2(c) => c.refresh_token.as_ref().map(Secret::expose),
            Self::AtprotoOAuth2(c) => c.refresh_token.as_ref().map(Secret::expose),
            _ => None,
        }
    }

    /// Turns the credentials into their JSON shape: the value of
    /// `serde_json::to_value`, with no copy of the token reply (`raw`).
    pub(crate) fn into_json(mut self) -> serde_json::Result<Value> {
        let raw = match &mut self {
            Self::OAuth2(c) => Some(c.raw.take()),
            Self::OAuth2ClientCredentials(c) => Some(c.raw.take()),
            Self::TwoStep(c) | Self::Jwt(c) => Some(c.raw.take()),
            Self::App(c) => Some(c.raw.take()),
            Self::OAuth1(c) => Some(c.raw.take()),
            Self::McpOAuth2(c) => Some(c.raw.take()),
            Self::AtprotoOAuth2(c) => Some(c.raw.take()),
            Self::ApiKey { .. }
            | Self::Basic { .. }
            | Self::Unauthenticated
            | Self::AwsSigV4(_) => None,
        };
        let mut json = serde_json::to_value(&self)?;
        if let (Some(raw), Value::Object(map)) = (raw, &mut json) {
            map.insert("raw".to_owned(), raw);
        }
        Ok(json)
    }

    /// Returns the template variables of the mode: `apiKey`, `accessToken`,
    /// `clientId`, `clientSecret` and `credentials.*`. For `OAuth2`,
    /// [`add_client_vars`] adds the integration client.
    #[must_use]
    pub fn template_vars(&self) -> Value {
        match self {
            Self::OAuth2(c) => json!({
                "accessToken": c.access_token.expose(),
                "credentials": {"access_token": c.access_token.expose(), "raw": c.raw},
            }),
            Self::OAuth2ClientCredentials(c) => json!({
                "accessToken": c.token.expose(),
                "clientId": c.client_id,
                "clientSecret": c.client_secret.expose(),
                "credentials": {"token": c.token.expose(), "client_id": c.client_id, "raw": c.raw},
            }),
            Self::ApiKey { api_key } => json!({
                "apiKey": api_key.expose(),
                "credentials": {"apiKey": api_key.expose()},
            }),
            Self::Basic { username, password } => json!({
                "credentials": {"username": username, "password": password.expose()},
            }),
            Self::Unauthenticated => json!({"credentials": {}}),
            Self::TwoStep(c) | Self::Jwt(c) => {
                let mut creds = c.fields.clone();
                creds.insert("token".to_owned(), json!(c.token.expose()));
                json!({"accessToken": c.token.expose(), "credentials": creds})
            }
            Self::App(c) => json!({
                "accessToken": c.access_token.expose(),
                "credentials": {"access_token": c.access_token.expose(), "raw": c.raw},
            }),
            Self::McpOAuth2(c) => json!({
                "accessToken": c.access_token.expose(),
                "credentials": {"access_token": c.access_token.expose(), "raw": c.raw},
            }),
            Self::AtprotoOAuth2(c) => json!({
                "accessToken": c.access_token.expose(),
                "credentials": {
                    "access_token": c.access_token.expose(),
                    "did": c.did,
                    "pds_url": c.pds_url,
                    "raw": c.raw,
                },
            }),
            Self::OAuth1(c) => json!({
                "credentials": {"oauth_token": c.oauth_token.expose(), "raw": c.raw},
            }),
            Self::AwsSigV4(c) => json!({
                "credentials": {
                    "access_key_id": c.access_key_id,
                    "secret_access_key": c.secret_access_key.expose(),
                    "session_token": c.session_token.as_ref().map(Secret::expose),
                    "role_arn": c.role_arn,
                },
            }),
        }
    }
}

/// Adds the integration client to template `vars`: `clientId` and
/// `clientSecret`. It does not replace a key that `vars` has. It skips an
/// empty value.
pub fn add_client_vars(vars: &mut Value, client_id: Option<&str>, client_secret: Option<&str>) {
    let Value::Object(map) = vars else {
        return;
    };
    for (key, value) in [("clientId", client_id), ("clientSecret", client_secret)] {
        if let Some(v) = value.filter(|v| !v.is_empty()) {
            map.entry(key)
                .or_insert_with(|| Value::String(v.to_owned()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use serde_json::json;

    fn oauth() -> Credentials {
        Credentials::OAuth2(OAuth2Credentials {
            access_token: "at-1".into(),
            refresh_token: Some("rt-1".into()),
            expires_at: Some(Utc.timestamp_opt(1_700_000_000, 0).unwrap()),
            raw: json!({"access_token": "at-1", "scope": "a b"}),
        })
    }

    #[test]
    fn json_shapes_match_the_nango_api() {
        assert_eq!(
            serde_json::to_value(oauth()).unwrap(),
            json!({"type": "OAUTH2", "access_token": "at-1", "refresh_token": "rt-1", "expires_at": "2023-11-14T22:13:20Z", "raw": {"access_token": "at-1", "scope": "a b"}})
        );
        assert_eq!(
            serde_json::to_value(Credentials::ApiKey {
                api_key: "k".into()
            })
            .unwrap(),
            json!({"type": "API_KEY", "apiKey": "k"})
        );
        assert_eq!(
            serde_json::to_value(Credentials::Basic {
                username: "u".into(),
                password: "p".into()
            })
            .unwrap(),
            json!({"type": "BASIC", "username": "u", "password": "p"})
        );
        assert_eq!(
            serde_json::to_value(Credentials::Unauthenticated).unwrap(),
            json!({"type": "NONE"})
        );
        let cc: Credentials = serde_json::from_value(
            json!({"type": "OAUTH2_CC", "token": "t", "client_id": "id", "client_secret": "s"}),
        )
        .unwrap();
        assert_eq!(cc.auth_mode(), AuthMode::OAuth2ClientCredentials);
        let back: Credentials =
            serde_json::from_value(serde_json::to_value(oauth()).unwrap()).unwrap();
        assert_eq!(back, oauth());
    }

    #[test]
    fn into_json_gives_the_serde_value_of_each_mode() {
        let raw = json!({"scope": "a b", "n": {"refresh_token": "rt-1"}});
        let expires_at = Some(Utc.timestamp_opt(1_700_000_000, 0).unwrap());
        let Credentials::TwoStep(token) = two_step() else {
            unreachable!()
        };
        let parse = |v: Value| serde_json::from_value::<Credentials>(v).unwrap();
        for c in [
            parse(json!({
                "type": "MCP_OAUTH2", "access_token": "at", "refresh_token": "rt", "raw": raw,
                "client": {
                    "registration": "registered", "issuer": "https://a.example.com",
                    "resource": "https://m.example.com/mcp", "client_id": "id",
                },
            })),
            parse(json!({
                "type": "ATPROTO_OAUTH2", "access_token": "at", "raw": raw,
                "did": "did:web:alice.example.com", "pds_url": "https://pds.example.com",
                "issuer": "https://a.example.com", "client_id": "id", "dpop_key": "k",
            })),
            parse(json!({
                "type": "AWS_SIGV4", "access_key_id": "id", "secret_access_key": "s",
            })),
            oauth(),
            Credentials::OAuth2ClientCredentials(ClientCredentials {
                token: "t".into(),
                expires_at: None,
                client_id: "id".to_owned(),
                client_secret: "s".into(),
                raw: raw.clone(),
            }),
            Credentials::ApiKey {
                api_key: "k".into(),
            },
            Credentials::Basic {
                username: "u".to_owned(),
                password: "p".into(),
            },
            Credentials::Unauthenticated,
            Credentials::TwoStep(token.clone()),
            Credentials::Jwt(TokenCredentials {
                raw: Value::Null,
                ..token
            }),
            Credentials::App(AppCredentials {
                access_token: "at".into(),
                expires_at,
                raw: raw.clone(),
            }),
            Credentials::OAuth1(OAuth1Credentials {
                oauth_token: "ot".into(),
                oauth_token_secret: "os".into(),
                raw,
            }),
        ] {
            let mode = c.auth_mode();
            let want = serde_json::to_value(&c).unwrap();
            assert!(c.into_json().unwrap() == want, "{mode:?}");
        }
    }

    fn two_step() -> Credentials {
        let mut fields = Map::new();
        fields.insert("username".into(), json!("u"));
        fields.insert("password".into(), json!("pw-secret"));
        Credentials::TwoStep(TokenCredentials {
            token: "tok-2".into(),
            expires_at: Some(Utc.timestamp_opt(1_700_000_000, 0).unwrap()),
            raw: json!({"token": "tok-2"}),
            fields,
        })
    }

    #[test]
    fn new_mode_json_shapes() {
        assert_eq!(
            serde_json::to_value(two_step()).unwrap(),
            json!({"type": "TWO_STEP", "token": "tok-2", "expires_at": "2023-11-14T22:13:20Z",
                   "raw": {"token": "tok-2"}, "username": "u", "password": "pw-secret"})
        );
        let back: Credentials =
            serde_json::from_value(serde_json::to_value(two_step()).unwrap()).unwrap();
        assert_eq!(back, two_step());
        let jwt: Credentials = serde_json::from_value(
            json!({"type": "JWT", "token": "j", "privateKey": {"id": "k", "secret": "s"}}),
        )
        .unwrap();
        assert_eq!(jwt.auth_mode(), AuthMode::Jwt);
        assert_eq!(jwt.bearer_token(), Some("j"));
        assert_eq!(jwt.template_vars()["credentials"]["privateKey"]["id"], "k");
        let app: Credentials = serde_json::from_value(
            json!({"type": "APP", "access_token": "ghs", "expires_at": "2023-11-14T22:13:20Z"}),
        )
        .unwrap();
        assert_eq!(app.auth_mode(), AuthMode::App);
        assert_eq!(app.bearer_token(), Some("ghs"));
        assert!(app.expires_at().is_some());
        let o1: Credentials = serde_json::from_value(
            json!({"type": "OAUTH1", "oauth_token": "t", "oauth_token_secret": "ts"}),
        )
        .unwrap();
        assert_eq!(o1.auth_mode(), AuthMode::OAuth1);
        assert_eq!(o1.bearer_token(), None);
        assert_eq!(o1.template_vars()["credentials"]["oauth_token"], "t");
        let v = two_step().template_vars();
        assert_eq!(v["accessToken"], "tok-2");
        assert_eq!(v["credentials"]["username"], "u");
        for c in [two_step(), jwt, app, o1] {
            let d = format!("{c:?}");
            for s in ["tok-2", "pw-secret", "ghs", "\"ts\""] {
                assert!(!d.contains(s), "{d}");
            }
        }
    }

    #[test]
    fn atproto_credentials_hide_the_key() {
        let v = json!({
            "type": "ATPROTO_OAUTH2", "access_token": "at-secret", "refresh_token": "rt-secret",
            "expires_at": "2023-11-14T22:13:20Z", "raw": {"scope": "atproto"},
            "did": "did:web:alice.example.com", "pds_url": "https://pds.example.com",
            "issuer": "https://entry.example.com", "client_id": "https://sm.example.com/c",
            "dpop_key": "key-secret",
        });
        let c: Credentials = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(c.auth_mode(), AuthMode::AtprotoOAuth2);
        assert_eq!(serde_json::to_value(&c).unwrap(), v);
        assert!(c.expires_at().is_some());
        assert_eq!(c.refresh_token(), Some("rt-secret"));
        // The token needs a proof, so it is not a bearer token.
        assert_eq!(c.bearer_token(), None);
        let vars = c.template_vars();
        assert_eq!(vars["credentials"]["pds_url"], "https://pds.example.com");
        assert!(vars["credentials"].get("dpop_key").is_none());
        let shown = format!("{c:?}");
        assert!(shown.contains("did:web:alice.example.com") && !shown.contains("secret"));
    }

    #[test]
    fn debug_hides_secrets() {
        let all = [
            oauth(),
            Credentials::ApiKey {
                api_key: "key-secret".into(),
            },
            Credentials::Basic {
                username: "u".into(),
                password: "pw-secret".into(),
            },
            Credentials::OAuth2ClientCredentials(ClientCredentials {
                token: "tok-secret".into(),
                expires_at: None,
                client_id: "cid".into(),
                client_secret: "cs-secret".into(),
                raw: json!({"access_token": "tok-secret"}),
            }),
        ];
        for c in all {
            let d = format!("{c:?}");
            for s in [
                "at-1",
                "rt-1",
                "key-secret",
                "pw-secret",
                "tok-secret",
                "cs-secret",
            ] {
                assert!(!d.contains(s), "{d}");
            }
        }
    }

    #[test]
    fn accessors() {
        let o = oauth();
        assert_eq!(o.auth_mode(), AuthMode::OAuth2);
        assert_eq!(o.bearer_token(), Some("at-1"));
        assert_eq!(o.refresh_token(), Some("rt-1"));
        assert!(o.expires_at().is_some());
        let k = Credentials::ApiKey {
            api_key: "k".into(),
        };
        assert_eq!(k.auth_mode(), AuthMode::ApiKey);
        assert_eq!(k.bearer_token(), None);
        assert_eq!(k.expires_at(), None);
        assert_eq!(Credentials::Unauthenticated.auth_mode(), AuthMode::None);
        assert_eq!(
            Credentials::Basic {
                username: "u".into(),
                password: "p".into()
            }
            .auth_mode(),
            AuthMode::Basic
        );
    }

    #[test]
    fn template_vars_by_mode() {
        let v = Credentials::ApiKey {
            api_key: "k".into(),
        }
        .template_vars();
        assert_eq!(v["apiKey"], "k");
        assert_eq!(v["credentials"]["apiKey"], "k");
        let v = Credentials::Basic {
            username: "u".into(),
            password: "p".into(),
        }
        .template_vars();
        assert_eq!(v["credentials"]["username"], "u");
        assert_eq!(v["credentials"]["password"], "p");
        let v = oauth().template_vars();
        assert_eq!(v["accessToken"], "at-1");
        assert_eq!(v["credentials"]["access_token"], "at-1");
        let v = Credentials::OAuth2ClientCredentials(ClientCredentials {
            token: "t".into(),
            expires_at: None,
            client_id: "cid".into(),
            client_secret: "cs".into(),
            raw: Value::Null,
        })
        .template_vars();
        assert_eq!(v["accessToken"], "t");
        assert_eq!(v["clientId"], "cid");
        assert_eq!(v["clientSecret"], "cs");
        assert!(Credentials::Unauthenticated.template_vars().is_object());
    }

    #[test]
    fn client_vars_for_oauth2_templates() {
        let mut v = oauth().template_vars();
        add_client_vars(&mut v, Some("cid"), Some("cs"));
        assert_eq!(v["clientId"], "cid");
        assert_eq!(v["clientSecret"], "cs");
        assert_eq!(v["accessToken"], "at-1");
        let mut v = oauth().template_vars();
        add_client_vars(&mut v, Some(""), None);
        assert!(v.get("clientId").is_none() && v.get("clientSecret").is_none());
        // Client credentials keep their own client.
        let mut v = Credentials::OAuth2ClientCredentials(ClientCredentials {
            token: "t".into(),
            expires_at: None,
            client_id: "own".into(),
            client_secret: "own-s".into(),
            raw: Value::Null,
        })
        .template_vars();
        add_client_vars(&mut v, Some("cid"), Some("cs"));
        assert_eq!(v["clientId"], "own");
        assert_eq!(v["clientSecret"], "own-s");
        let mut not_a_map = Value::Null;
        add_client_vars(&mut not_a_map, Some("cid"), None);
        assert_eq!(not_a_map, Value::Null);
    }
}
