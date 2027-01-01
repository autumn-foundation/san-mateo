//! The provider catalog. It reads the Nango `providers.yaml` format, and
//! the same schema in TOML (ADR 0043).
//!
//! In TOML, each provider is a table with the provider name:
//!
//! ```toml
//! [acme]
//! display_name = "Acme"
//! auth_mode = "API_KEY"
//! proxy = { base_url = "https://api.acme.example", headers = { authorization = "Bearer ${apiKey}" } }
//!
//! [acme-eu]
//! alias = "acme"
//! proxy = { base_url = "https://eu.acme.example" }
//! ```
//!
//! San Mateo reads only the fields that it uses. It ignores other fields.
//! An entry with `alias: base` starts from the `base` entry. Its own keys
//! replace the keys of the base (a shallow merge).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Deserializer, Serialize};

use crate::error::{Error, Result};
use crate::paginate::PaginationConfig;
use crate::template;

/// The built-in catalog source. It comes from public provider docs.
pub const BUILTIN_YAML: &str = include_str!("../providers/providers.yaml");

/// How a provider authenticates.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AuthMode {
    /// OAuth 2.0 authorization code flow.
    OAuth2,
    /// OAuth 2.0 client credentials flow.
    OAuth2ClientCredentials,
    /// An API key.
    ApiKey,
    /// HTTP Basic auth.
    Basic,
    /// No auth.
    None,
    /// A token request with the inputs of the end user.
    TwoStep,
    /// A JSON Web Token that San Mateo signs.
    Jwt,
    /// A GitHub App installation.
    App,
    /// OAuth 1.0a.
    OAuth1,
    /// AWS Signature Version 4, with a role or with access keys.
    AwsSigV4,
    /// Sign-in to a remote MCP server. San Mateo discovers the OAuth server
    /// (ADR 0064).
    McpOAuth2,
    /// Sign-in with an AT Protocol account, for example Bluesky (ADR 0066).
    AtprotoOAuth2,
    /// A mode that San Mateo reads but does not support.
    Other(String),
}

impl Default for AuthMode {
    fn default() -> Self {
        Self::Other(String::new())
    }
}

impl AuthMode {
    /// Returns the catalog name, for example `OAUTH2`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::OAuth2 => "OAUTH2",
            Self::OAuth2ClientCredentials => "OAUTH2_CC",
            Self::ApiKey => "API_KEY",
            Self::Basic => "BASIC",
            Self::None => "NONE",
            Self::TwoStep => "TWO_STEP",
            Self::Jwt => "JWT",
            Self::App => "APP",
            Self::OAuth1 => "OAUTH1",
            Self::AwsSigV4 => "AWS_SIGV4",
            Self::McpOAuth2 => "MCP_OAUTH2",
            Self::AtprotoOAuth2 => "ATPROTO_OAUTH2",
            Self::Other(s) => s,
        }
    }

    /// Returns `true` when San Mateo can make connections with this mode.
    #[must_use]
    pub const fn is_supported(&self) -> bool {
        !matches!(self, Self::Other(_))
    }

    /// Parses a catalog name. Unknown names give [`AuthMode::Other`].
    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s {
            "OAUTH2" => Self::OAuth2,
            "OAUTH2_CC" => Self::OAuth2ClientCredentials,
            "API_KEY" => Self::ApiKey,
            "BASIC" => Self::Basic,
            "NONE" => Self::None,
            "TWO_STEP" => Self::TwoStep,
            "JWT" => Self::Jwt,
            "APP" => Self::App,
            "OAUTH1" => Self::OAuth1,
            "AWS_SIGV4" => Self::AwsSigV4,
            "MCP_OAUTH2" => Self::McpOAuth2,
            "ATPROTO_OAUTH2" => Self::AtprotoOAuth2,
            other => Self::Other(other.to_owned()),
        }
    }
}

impl Serialize for AuthMode {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for AuthMode {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Ok(Self::parse(&s))
    }
}

/// The token request body format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BodyFormat {
    /// `application/x-www-form-urlencoded`.
    #[default]
    Form,
    /// `application/json`.
    Json,
}

/// How the client authenticates at the token endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum TokenAuthMethod {
    /// `client_id` and `client_secret` in the body.
    #[default]
    Body,
    /// `Authorization: Basic base64(client_id:client_secret)`.
    Basic,
    /// A method that San Mateo does not support.
    Other(String),
}

impl<'de> Deserialize<'de> for TokenAuthMethod {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Ok(match s.as_str() {
            "basic" => Self::Basic,
            "body" => Self::Body,
            _ => Self::Other(s),
        })
    }
}

impl Serialize for TokenAuthMethod {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(match self {
            Self::Body => "body",
            Self::Basic => "basic",
            Self::Other(o) => o,
        })
    }
}

/// The Nango `authorization_method` field: where the client puts its id and
/// secret at the token endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum AuthorizationMethod {
    /// In the body.
    #[default]
    Body,
    /// In an `Authorization: Basic` header.
    Header,
    /// A method that San Mateo does not support.
    Other(String),
}

impl<'de> Deserialize<'de> for AuthorizationMethod {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Ok(match s.as_str() {
            "header" => Self::Header,
            "body" => Self::Body,
            _ => Self::Other(s),
        })
    }
}

impl Serialize for AuthorizationMethod {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(match self {
            Self::Body => "body",
            Self::Header => "header",
            Self::Other(o) => o,
        })
    }
}

/// A token URL: one URL, or one URL for each auth mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum TokenUrl {
    /// One URL for all modes.
    One(String),
    /// URLs by auth mode name (`OAUTH2`, `OAUTH2CC`, ...).
    ByMode(BTreeMap<String, String>),
}

/// A schema for one connection config or credential field.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldSchema {
    /// The JSON type. Always `string` in the Nango format.
    #[serde(default, rename = "type", deserialize_with = "de_opt_string")]
    pub kind: Option<String>,
    /// A short title.
    #[serde(default, deserialize_with = "de_opt_string")]
    pub title: Option<String>,
    /// A description.
    #[serde(default, deserialize_with = "de_opt_string")]
    pub description: Option<String>,
    /// An example value.
    #[serde(default, deserialize_with = "de_opt_string")]
    pub example: Option<String>,
    /// A regular expression that the value must match. It can have
    /// look-around, as in the Nango catalog.
    #[serde(default, deserialize_with = "de_opt_string")]
    pub pattern: Option<String>,
    /// `true` when the field can be empty.
    #[serde(default, deserialize_with = "de_opt_bool")]
    pub optional: Option<bool>,
    /// A format: `hostname`, `uri`, `uuid` or `email`.
    #[serde(default, deserialize_with = "de_opt_string")]
    pub format: Option<String>,
    /// A default value.
    #[serde(default, deserialize_with = "de_opt_string")]
    pub default_value: Option<String>,
    /// `true` for a secret field.
    #[serde(default, deserialize_with = "de_opt_bool")]
    pub secret: Option<bool>,
    /// `true` when San Mateo fills the field (for example from the token reply).
    #[serde(default, deserialize_with = "de_opt_bool")]
    pub automated: Option<bool>,
    /// `true` when the connect page does not show the field. A hidden field
    /// that nothing else fills is shown, see [`FieldSchema::on_form`].
    #[serde(default, deserialize_with = "de_opt_bool")]
    pub hidden: Option<bool>,
    /// The allowed values.
    #[serde(default, rename = "enum", deserialize_with = "de_string_vec")]
    pub allowed: Vec<String>,
    /// Text to show before the input.
    #[serde(default, deserialize_with = "de_opt_string")]
    pub prefix: Option<String>,
    /// Text to show after the input.
    #[serde(default, deserialize_with = "de_opt_string")]
    pub suffix: Option<String>,
}

impl FieldSchema {
    /// `true` when a person can leave the field empty: the field is
    /// optional, or its default fills it.
    #[must_use]
    pub fn can_be_empty(&self) -> bool {
        self.optional.unwrap_or(false) || self.default_value.is_some()
    }

    /// `true` when the connect page shows the field. A hidden field that
    /// needs a value and has no default is shown: only the person can fill
    /// it.
    #[must_use]
    pub fn on_form(&self) -> bool {
        !self.hidden.unwrap_or(false) || !self.can_be_empty()
    }
}

/// Compiles the pattern of a catalog field. Each check of a pattern uses
/// this function, so all of them agree on the patterns that are valid.
///
/// A pattern with look-around can backtrack. Then a match stops with an
/// error at the step limit of the engine. The caller must refuse the value.
pub(crate) fn compile_pattern(
    pattern: &str,
) -> std::result::Result<fancy_regex::Regex, Box<fancy_regex::Error>> {
    fancy_regex::Regex::new(pattern).map_err(Box::new)
}

/// The compiled patterns of a catalog, by pattern text. A compile and the
/// first match cost much more than the matches after it, and each connect
/// checks the same few patterns.
///
/// Only a pattern of the catalog comes here, so the catalog limits the size.
/// The copies of a catalog share the map.
#[derive(Debug, Clone, Default)]
struct Patterns(Arc<Mutex<HashMap<String, Arc<fancy_regex::Regex>>>>);

impl Patterns {
    fn get(
        &self,
        pattern: &str,
    ) -> std::result::Result<Arc<fancy_regex::Regex>, Box<fancy_regex::Error>> {
        let known = self.lock().get(pattern).cloned();
        if let Some(re) = known {
            return Ok(re);
        }
        // Compile with no lock: another connect must not wait for it.
        let re = Arc::new(compile_pattern(pattern)?);
        Ok(self.lock().entry(pattern.to_owned()).or_insert(re).clone())
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Arc<fancy_regex::Regex>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Logs each connection config pattern of `provider` that does not compile.
/// The catalog still loads: one bad entry must not stop the other
/// providers.
fn warn_bad_patterns(provider: &Provider) {
    for (field, schema) in &provider.connection_config {
        let Some(pattern) = &schema.pattern else {
            continue;
        };
        if let Err(e) = compile_pattern(pattern) {
            tracing::warn!(
                provider = %provider.name,
                field = %field,
                pattern = %pattern,
                error = %e,
                "a catalog pattern is not valid: a connection with a value for this field fails"
            );
        }
    }
}

/// Provider headers that tell when to retry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryHeaders {
    /// Headers with an instant (epoch seconds, epoch ms, or a date).
    #[serde(default, deserialize_with = "de_string_or_vec")]
    pub at: Vec<String>,
    /// Headers with a wait in seconds.
    #[serde(default, deserialize_with = "de_string_or_vec")]
    pub after: Vec<String>,
    /// A header with the number of calls that remain.
    #[serde(default)]
    pub remaining: Option<String>,
    /// Status values to retry: `"429"`, `"5xx"` or `"500-502"`.
    #[serde(default, deserialize_with = "de_string_vec")]
    pub error_code: Vec<String>,
}

/// An endpoint that checks API key or basic credentials.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verification {
    /// HTTP method.
    #[serde(default = "default_get")]
    pub method: String,
    /// Paths to try. One success is enough.
    #[serde(default)]
    pub endpoints: Vec<String>,
    /// A base URL to use in place of `proxy.base_url`.
    #[serde(default)]
    pub base_url_override: Option<String>,
    /// A JSON body to send.
    #[serde(default)]
    pub data: Option<serde_json::Value>,
    /// Extra headers.
    #[serde(default, deserialize_with = "de_string_map")]
    pub headers: BTreeMap<String, String>,
}

fn default_get() -> String {
    "GET".to_owned()
}

/// The proxy block of a provider.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyConfig {
    /// The upstream base URL. It can be a template.
    #[serde(default)]
    pub base_url: Option<String>,
    /// Headers to add. Values can be templates.
    #[serde(default, deserialize_with = "de_string_map")]
    pub headers: BTreeMap<String, String>,
    /// Query parameters to add. Values can be templates.
    #[serde(default, deserialize_with = "de_string_map")]
    pub query: BTreeMap<String, String>,
    /// Provider retry headers.
    #[serde(default, deserialize_with = "de_lenient")]
    pub retry: Option<RetryHeaders>,
    /// The default pagination. A kind that San Mateo does not know gives `None`.
    #[serde(default, deserialize_with = "de_lenient")]
    pub paginate: Option<PaginationConfig>,
    /// A check for API key and basic credentials.
    #[serde(default, deserialize_with = "de_lenient")]
    pub verification: Option<Verification>,
}

/// The encoding of an inbound webhook signature.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SignatureEncoding {
    /// Hex digits. Case does not matter.
    #[default]
    Hex,
    /// Standard base64 with padding.
    Base64,
}

/// The algorithm of an inbound webhook signature.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureAlgorithm {
    /// HMAC-SHA256. The webhook secret is the key.
    #[default]
    HmacSha256,
    /// Ed25519. The webhook secret is the public key of the provider, as
    /// 64 hex digits.
    Ed25519,
}

/// The format of the send time of an inbound webhook.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimestampFormat {
    /// Unix time in seconds.
    #[default]
    Seconds,
    /// Unix time in milliseconds.
    Milliseconds,
    /// RFC 3339 text, for example `2021-03-25T05:09:27Z`.
    Rfc3339,
}

/// How a provider signs its webhooks. The key is the webhook secret of the
/// integration, or of the connection with `connection_secret`.
///
/// The send time comes from one place: `timestamp_key`, else
/// `timestamp_header`, else `timestamp_pointer`. With one of them, a stale
/// webhook is refused. The provider must sign the time. If it does not, a
/// person who replays a webhook can send a new time.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookSignature {
    /// The header with the signature.
    pub header: String,
    /// The algorithm. Default HMAC-SHA256.
    #[serde(default)]
    pub algorithm: SignatureAlgorithm,
    /// Set when the header is a list such as `t=1700000000,v1=ab,v1=cd`:
    /// the key of the signatures. One valid signature is sufficient, because
    /// a provider sends one for each active secret. San Mateo ignores the
    /// other keys.
    #[serde(default)]
    pub signature_key: Option<String>,
    /// Text before the signature in the header, for example `sha256=`.
    #[serde(default)]
    pub prefix: Option<String>,
    /// The signature encoding. Default hex.
    #[serde(default)]
    pub encoding: SignatureEncoding,
    /// The signed bytes. `${body}` is the raw body, `${header.NAME}` is a
    /// header value and `${timestamp}` is the send time as the provider
    /// wrote it. Default `${body}`.
    #[serde(default)]
    pub signed: Option<String>,
    /// The key of the send time in the list of the signature header.
    #[serde(default)]
    pub timestamp_key: Option<String>,
    /// The header with the send time.
    #[serde(default)]
    pub timestamp_header: Option<String>,
    /// A JSON pointer to the send time in the body.
    #[serde(default)]
    pub timestamp_pointer: Option<String>,
    /// The format of the send time. Default Unix seconds.
    #[serde(default)]
    pub timestamp_format: TimestampFormat,
    /// The largest age of a webhook in seconds. Default 300.
    #[serde(default)]
    pub tolerance_secs: Option<u64>,
    /// `true` when each account at the provider makes its own webhook with
    /// its own secret. Then the `webhookSecret` in the metadata of the
    /// connection that the `connectionId` query parameter names is the key.
    /// With no such secret, the webhook secret of the integration is the key.
    #[serde(default)]
    pub connection_secret: bool,
}

/// Where a provider with no signature sends the shared secret of a
/// connection. San Mateo looks here first, then in its own header and query
/// parameter.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookSharedSecret {
    /// A header.
    #[serde(default)]
    pub header: Option<String>,
    /// A JSON pointer in the body. One `*` segment is each item of an
    /// array, for example `/value/*/clientState`: then each item must have
    /// the secret.
    #[serde(default)]
    pub pointer: Option<String>,
}

/// A rule that finds the connections of an inbound webhook: the body value
/// at `pointer` must equal the connection config value `connection_config`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookRoute {
    /// A JSON pointer in the body, for example `/team_id`.
    pub pointer: String,
    /// A connection config key, for example `team.id`.
    pub connection_config: String,
}

/// A URL check from the provider. San Mateo answers it and forwards nothing.
/// A check has the `query` parameter, or the value `equals` at `pointer`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookChallenge {
    /// A query parameter that marks a check. San Mateo sends its value back
    /// as plain text.
    #[serde(default)]
    pub query: Option<String>,
    /// A JSON pointer in the body.
    #[serde(default)]
    pub pointer: Option<String>,
    /// The value at `pointer` that marks a check.
    #[serde(default)]
    pub equals: Option<String>,
    /// A JSON pointer to the value to send back as plain text. With none,
    /// the reply is an empty 204.
    #[serde(default)]
    pub reply: Option<String>,
}

/// Where the event type of an inbound webhook is. San Mateo uses the
/// header first.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookEventType {
    /// A header, for example `x-github-event`.
    #[serde(default)]
    pub header: Option<String>,
    /// A JSON pointer in the body, for example `/event/type`.
    #[serde(default)]
    pub pointer: Option<String>,
}

/// The inbound webhook block of a provider. It is a San Mateo extension of
/// the Nango file format.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundWebhook {
    /// The signature. With no signature, a connection can have a shared
    /// secret in its metadata (`webhookSecret`).
    #[serde(default, deserialize_with = "de_lenient")]
    pub signature: Option<WebhookSignature>,
    /// Where the provider sends the shared secret of a connection. San Mateo
    /// uses it only with no `signature`.
    #[serde(default, deserialize_with = "de_lenient")]
    pub shared_secret: Option<WebhookSharedSecret>,
    /// Rules to find the connections. San Mateo uses the first rule that
    /// gives a value.
    #[serde(default)]
    pub routing: Vec<WebhookRoute>,
    /// A URL check to answer.
    #[serde(default, deserialize_with = "de_lenient")]
    pub challenge: Option<WebhookChallenge>,
    /// Where the event type is. Webhook handlers subscribe to event types.
    #[serde(default, deserialize_with = "de_lenient")]
    pub event_type: Option<WebhookEventType>,
    /// `true` when the provider wants an empty 204 for each webhook that San
    /// Mateo takes. Default: a 200 with a JSON body.
    #[serde(default)]
    pub empty_reply: bool,
}

/// Where a `TWO_STEP` token reply has the token and its expiry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenResponse {
    /// The dotted path of the token. Default `token`, then `access_token`.
    #[serde(default)]
    pub token: Option<String>,
    /// The dotted path of the expiry.
    #[serde(default)]
    pub token_expiration: Option<String>,
    /// `expireAt` (an instant) or `expireIn` (seconds from now, the
    /// default).
    #[serde(default)]
    pub token_expiration_strategy: Option<String>,
}

/// The signature of a `JWT` provider.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtSignature {
    /// `RSA` (RS256), `EC` (ES256) or `HMAC` (HS256). The `alg` of the
    /// token header wins.
    #[serde(default)]
    pub protocol: String,
}

/// The token block of a `JWT` provider.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtToken {
    /// The template of the signing key. Default
    /// `${credentials.privateKey}`.
    #[serde(default)]
    pub signing_key: Option<String>,
    /// The life of a token in ms. Default 5 minutes.
    #[serde(default, deserialize_with = "de_lenient")]
    pub expires_in_ms: Option<u64>,
    /// Header claims. Values can be templates.
    #[serde(default, deserialize_with = "de_string_map")]
    pub header: BTreeMap<String, String>,
    /// Payload claims. Values can be templates. San Mateo adds `iat` and
    /// `exp`.
    #[serde(default, deserialize_with = "de_string_map")]
    pub payload: BTreeMap<String, String>,
}

/// The assertion that San Mateo makes for the token request of a
/// `TWO_STEP` provider: `${credentials.assertion}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assertion {
    /// `jwt`. San Mateo does not make an assertion of another type, such as
    /// `saml`.
    #[serde(default, rename = "type")]
    pub kind: String,
    /// The template of the signing key.
    #[serde(default, deserialize_with = "de_opt_string")]
    pub key: Option<String>,
    /// The life in seconds. Default 5 minutes.
    #[serde(default, rename = "lifetimeInSeconds", deserialize_with = "de_opt_u64")]
    pub lifetime_in_seconds: Option<u64>,
    /// Header values. `alg` names the algorithm. Values can be templates.
    #[serde(default, deserialize_with = "de_string_map")]
    pub header: BTreeMap<String, String>,
    /// Claims. Values can be templates.
    #[serde(default, deserialize_with = "de_string_map")]
    pub payload: BTreeMap<String, String>,
}

/// One token call of a `TWO_STEP` provider. A later call reads the reply of
/// call N as `${stepN.<path>}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenStep {
    /// The method: `POST` (the default) or `GET`.
    #[serde(default)]
    pub token_request_method: Option<String>,
    /// The URL. It can be a template.
    pub token_url: String,
    /// Headers. Values can be templates.
    #[serde(default, deserialize_with = "de_string_map")]
    pub token_headers: BTreeMap<String, String>,
    /// The body, or the query of a `GET`. Values can be templates.
    #[serde(default, deserialize_with = "de_string_map")]
    pub token_params: BTreeMap<String, String>,
    /// The body format. Default JSON.
    #[serde(default, deserialize_with = "de_lenient")]
    pub body_format: Option<BodyFormat>,
}

/// The `OAuth1` signature method.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum OAuth1SignatureMethod {
    /// `HMAC-SHA1`.
    #[default]
    #[serde(rename = "HMAC-SHA1")]
    HmacSha1,
    /// `PLAINTEXT`.
    #[serde(rename = "PLAINTEXT")]
    Plaintext,
}

/// How a provider signs its calls with AWS Signature Version 4. It is a San
/// Mateo extension of the Nango file format. Each value is a template over
/// `connectionConfig` and `credentials`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwsSigning {
    /// The signing name of the service. Default
    /// `${connectionConfig.signing_name} || ${connectionConfig.service}`.
    #[serde(default)]
    pub service: Option<String>,
    /// The region. Default `${connectionConfig.region}`.
    #[serde(default)]
    pub region: Option<String>,
    /// The access key id. Default `${credentials.access_key_id}`.
    #[serde(default)]
    pub access_key_id: Option<String>,
    /// The secret access key. Default `${credentials.secret_access_key}`.
    #[serde(default)]
    pub secret_access_key: Option<String>,
}

/// One provider from the catalog.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provider {
    /// The catalog key, for example `github`. The catalog sets it.
    #[serde(default)]
    pub name: String,
    /// The name to show.
    #[serde(default)]
    pub display_name: String,
    /// The auth mode.
    #[serde(default)]
    pub auth_mode: AuthMode,
    /// Categories, for example `crm`.
    #[serde(default, deserialize_with = "de_string_vec")]
    pub categories: Vec<String>,
    /// A link to the provider API docs.
    #[serde(default)]
    pub docs: Option<String>,
    /// The `OAuth2` authorization URL. It can be a template.
    #[serde(default)]
    pub authorization_url: Option<String>,
    /// Extra authorization query parameters. Values can be templates.
    #[serde(default, deserialize_with = "de_string_map")]
    pub authorization_params: BTreeMap<String, String>,
    /// The callback query parameter with the code. Default `code`.
    #[serde(default)]
    pub authorization_code_param_in_callback: Option<String>,
    /// The token URL.
    #[serde(default, deserialize_with = "de_lenient")]
    pub token_url: Option<TokenUrl>,
    /// Extra token request parameters. Values can be templates.
    #[serde(default, deserialize_with = "de_string_map")]
    pub token_params: BTreeMap<String, String>,
    /// A refresh URL. Default: the token URL.
    #[serde(default)]
    pub refresh_url: Option<String>,
    /// Extra refresh request parameters. Default: `token_params`.
    #[serde(default, deserialize_with = "de_string_map")]
    pub refresh_params: BTreeMap<String, String>,
    /// The scope separator. Default one space.
    #[serde(default)]
    pub scope_separator: Option<String>,
    /// Scopes to ask for when the integration has no scopes.
    #[serde(default, deserialize_with = "de_string_vec")]
    pub default_scopes: Vec<String>,
    /// `true` to turn off PKCE.
    #[serde(default, deserialize_with = "de_opt_bool")]
    pub disable_pkce: Option<bool>,
    /// The token request body format.
    #[serde(default, deserialize_with = "de_lenient")]
    pub body_format: Option<BodyFormat>,
    /// The client auth at the token endpoint.
    #[serde(default, deserialize_with = "de_lenient")]
    pub token_request_auth_method: Option<TokenAuthMethod>,
    /// The Nango client auth field. `header` is the same as
    /// `token_request_auth_method: basic`.
    #[serde(default, deserialize_with = "de_lenient")]
    pub authorization_method: Option<AuthorizationMethod>,
    /// A dotted path to the token object in the token reply.
    #[serde(default)]
    pub alternate_access_token_response_path: Option<String>,
    /// `milliseconds` when `expires_in` is in ms.
    #[serde(default)]
    pub expires_in_unit: Option<String>,
    /// The refresh margin in seconds.
    #[serde(default, deserialize_with = "de_lenient")]
    pub token_expiration_buffer: Option<u64>,
    /// Dotted paths in the token reply to copy into the connection config.
    #[serde(default, deserialize_with = "de_string_vec")]
    pub token_response_metadata: Vec<String>,
    /// Callback query parameters to copy into the connection config.
    #[serde(default, deserialize_with = "de_string_vec")]
    pub redirect_uri_metadata: Vec<String>,
    /// The proxy block.
    #[serde(default, deserialize_with = "de_lenient")]
    pub proxy: Option<ProxyConfig>,
    /// Connection config fields.
    #[serde(default, deserialize_with = "de_schema_map")]
    pub connection_config: BTreeMap<String, FieldSchema>,
    /// Credential fields.
    #[serde(default, deserialize_with = "de_schema_map")]
    pub credentials: BTreeMap<String, FieldSchema>,
    /// The old Nango list of connection config field names.
    #[serde(default, deserialize_with = "de_string_vec")]
    pub connection_configuration: Vec<String>,
    /// How San Mateo checks and routes webhooks from the provider.
    #[serde(default, deserialize_with = "de_lenient")]
    pub inbound_webhook: Option<InboundWebhook>,
    /// `TWO_STEP`: headers of the token request. Values can be templates.
    #[serde(default, deserialize_with = "de_string_map")]
    pub token_headers: BTreeMap<String, String>,
    /// `TWO_STEP`: the method of the token request. Default `POST`.
    #[serde(default)]
    pub token_request_method: Option<String>,
    /// `TWO_STEP`: token calls after the first one. The last reply has the
    /// token.
    #[serde(default)]
    pub additional_steps: Vec<TokenStep>,
    /// `TWO_STEP`: the assertion that San Mateo signs.
    #[serde(default, deserialize_with = "de_lenient")]
    pub assertion: Option<Assertion>,
    /// `TWO_STEP`: inputs of the end user for the assertion.
    #[serde(default, deserialize_with = "de_schema_map")]
    pub assertion_option: BTreeMap<String, FieldSchema>,
    /// Values that the developer sets on the integration.
    #[serde(default, deserialize_with = "de_schema_map")]
    pub integration_config: BTreeMap<String, FieldSchema>,
    /// `TWO_STEP`: where the reply has the token.
    #[serde(default, deserialize_with = "de_lenient")]
    pub token_response: Option<TokenResponse>,
    /// `JWT`: the signature.
    #[serde(default, deserialize_with = "de_lenient")]
    pub signature: Option<JwtSignature>,
    /// `JWT`: the token claims and key. `TWO_STEP`: the same, for the
    /// `${token}` of the token request.
    #[serde(default, deserialize_with = "de_lenient")]
    pub token: Option<JwtToken>,
    /// `OAUTH1`: the temporary credentials (request token) URL.
    #[serde(default)]
    pub request_url: Option<String>,
    /// `OAUTH1`: extra parameters of the request token request.
    #[serde(default, deserialize_with = "de_string_map")]
    pub request_params: BTreeMap<String, String>,
    /// `OAUTH1`: the signature method. Default `HMAC-SHA1`.
    #[serde(default, deserialize_with = "de_lenient")]
    pub signature_method: Option<OAuth1SignatureMethod>,
    /// The AWS signature of each call. `AWS_SIGV4` providers can leave it
    /// out.
    #[serde(default, deserialize_with = "de_lenient")]
    pub aws_sigv4: Option<AwsSigning>,
    /// The calls that change nothing, for a provider that names the call in
    /// the path and runs each call also as a `GET`, such as Telegram. A
    /// grant and a sync rehearsal refuse a `GET` of each other call. `None`
    /// for a provider whose method tells if a call writes. It is a San
    /// Mateo extension of the Nango file format.
    #[serde(default, deserialize_with = "de_present_string_vec")]
    pub read_calls: Option<Vec<String>>,
}

impl Provider {
    /// Returns the token URL template for `mode`.
    #[must_use]
    pub fn token_url_for(&self, mode: &AuthMode) -> Option<&str> {
        match self.token_url.as_ref()? {
            TokenUrl::One(u) => Some(u),
            TokenUrl::ByMode(m) => {
                let key = match mode {
                    AuthMode::OAuth2ClientCredentials => "OAUTH2CC",
                    other => other.as_str(),
                };
                m.get(key).map(String::as_str)
            }
        }
    }

    /// Moves the Nango header template `${awsSigV4(...)}` to
    /// [`Provider::aws_sigv4`]. The signature covers the body and the time
    /// of the send, so no template can make it.
    fn read_aws_header(&mut self) {
        let Some(proxy) = &mut self.proxy else { return };
        let signing = proxy
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .find_map(|(_, v)| crate::aws::from_header_template(v));
        if signing.is_some() {
            proxy.headers.retain(|k, _| {
                !k.eq_ignore_ascii_case("authorization") && !k.eq_ignore_ascii_case("x-amz-date")
            });
            self.aws_sigv4 = signing;
        }
    }

    /// The assertion that San Mateo signs, if any.
    #[must_use]
    pub fn signed_assertion(&self) -> Option<&Assertion> {
        let assertion = self.assertion.as_ref();
        assertion.filter(|a| a.kind.eq_ignore_ascii_case("jwt"))
    }

    /// The credential fields that the end user gives: `credentials` with
    /// no field that San Mateo signs, then `assertion_option`.
    pub fn person_fields(&self) -> impl Iterator<Item = (&String, &FieldSchema)> {
        let signs = self.signed_assertion().is_some();
        let options = self.assertion_option.iter().filter(move |_| signs);
        self.credentials
            .iter()
            .filter(move |(_, s)| !(signs && s.automated.unwrap_or(false)))
            .chain(options)
    }

    /// Renders the templates of a header or parameter map of this provider.
    /// It leaves out an entry when each missing value is an optional field of
    /// the catalog.
    ///
    /// # Errors
    ///
    /// [`Error::Template`] when the syntax is wrong, or when a value is
    /// missing that is not an optional field.
    pub fn render_params(
        &self,
        params: &BTreeMap<String, String>,
        vars: &serde_json::Value,
    ) -> Result<BTreeMap<String, String>> {
        let mut out = BTreeMap::new();
        for (name, value) in params {
            let value = template::render_optional(value, vars, |p| self.is_optional_field(p))?;
            if let Some(value) = value {
                out.insert(name.clone(), value);
            }
        }
        Ok(out)
    }

    /// `true` when the template path reads a field that a person can leave
    /// empty. An automated field is not one: San Mateo fills it, so a missing
    /// value is not a choice of the person.
    fn is_optional_field(&self, path: &str) -> bool {
        let Some((source, field)) = path.split_once('.') else {
            return false;
        };
        let schemas = match source {
            "connectionConfig" => &self.connection_config,
            "credentials" => &self.credentials,
            "assertionOption" => &self.assertion_option,
            _ => return false,
        };
        // A path can read a value inside the field.
        let root = field.split('.').next().unwrap_or(field);
        schemas
            .get(field)
            .or_else(|| schemas.get(root))
            .is_some_and(|s| s.optional.unwrap_or(false) && !s.automated.unwrap_or(false))
    }

    /// Returns the refresh margin in ms.
    #[must_use]
    pub fn refresh_buffer_ms(&self) -> u64 {
        self.token_expiration_buffer.map_or(
            crate::policy::DEFAULT_REFRESH_BUFFER_MS,
            crate::policy::secs_to_ms,
        )
    }

    /// Returns the scope separator.
    #[must_use]
    pub fn scope_separator(&self) -> &str {
        self.scope_separator.as_deref().unwrap_or(" ")
    }

    /// Returns `true` when the authorization request uses PKCE.
    #[must_use]
    pub fn uses_pkce(&self) -> bool {
        !self.disable_pkce.unwrap_or(false)
    }

    /// Returns `true` when the client uses Basic auth at the token endpoint:
    /// `token_request_auth_method: basic` or `authorization_method: header`.
    #[must_use]
    pub const fn uses_basic_client_auth(&self) -> bool {
        matches!(self.token_request_auth_method, Some(TokenAuthMethod::Basic))
            || matches!(self.authorization_method, Some(AuthorizationMethod::Header))
    }

    /// Returns `true` when `expires_in` is in ms.
    #[must_use]
    pub fn expires_in_ms(&self) -> bool {
        self.expires_in_unit.as_deref() == Some("milliseconds")
    }

    /// Returns the proxy base URL template.
    #[must_use]
    pub fn base_url(&self) -> Option<&str> {
        self.proxy.as_ref()?.base_url.as_deref()
    }
}

/// The provider catalog.
#[derive(Debug, Clone, Default)]
pub struct Catalog {
    providers: BTreeMap<String, Arc<Provider>>,
    patterns: Patterns,
}

impl Catalog {
    /// Returns the built-in catalog.
    ///
    /// # Errors
    ///
    /// Fails only when the built-in file is broken. A test checks it.
    pub fn builtin() -> Result<Self> {
        Self::from_yaml_str(BUILTIN_YAML)
    }

    /// Reads a catalog in the Nango `providers.yaml` format.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the YAML does not parse, an alias is unknown or
    /// makes a loop, or an entry does not match the schema.
    pub fn from_yaml_str(yaml: &str) -> Result<Self> {
        let root: serde_norway::Value = serde_norway::from_str(yaml)
            .map_err(|e| Error::Invalid(format!("catalog YAML: {e}")))?;
        let entries = match root {
            serde_norway::Value::Mapping(m) => m,
            serde_norway::Value::Null => serde_norway::Mapping::new(),
            _ => {
                return Err(Error::Invalid(
                    "the catalog must be a map of providers".to_owned(),
                ));
            }
        };
        let mut raw = BTreeMap::new();
        for (k, v) in entries {
            let name = scalar_to_string(k)
                .ok_or_else(|| Error::Invalid("a provider name is not text".to_owned()))?;
            raw.insert(name, v);
        }
        Self::from_raw(&raw)
    }

    /// Reads a catalog in TOML. It has the schema of the Nango
    /// `providers.yaml` format: one table for each provider, with the same
    /// keys. A TOML date or time is read as its text.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the TOML does not parse, a top-level value is
    /// not a table, an alias is unknown or makes a loop, or an entry does not
    /// match the schema.
    pub fn from_toml_str(text: &str) -> Result<Self> {
        let root: toml::Table =
            toml::from_str(text).map_err(|e| Error::Invalid(format!("catalog TOML: {e}")))?;
        let raw = root
            .into_iter()
            .map(|(name, v)| (name, toml_to_yaml(v)))
            .collect();
        Self::from_raw(&raw)
    }

    /// Builds the catalog from the entries of the source, with their
    /// aliases resolved.
    fn from_raw(raw: &BTreeMap<String, serde_norway::Value>) -> Result<Self> {
        let mut providers = BTreeMap::new();
        for name in raw.keys() {
            let merged = resolve_alias(raw, name)?;
            let mut p: Provider = serde_norway::from_value(merged)
                .map_err(|e| Error::Invalid(format!("provider {name}: {e}")))?;
            p.name.clone_from(name);
            p.read_aws_header();
            warn_bad_patterns(&p);
            providers.insert(name.clone(), Arc::new(p));
        }
        Ok(Self {
            providers,
            patterns: Patterns::default(),
        })
    }

    /// Reads a catalog file in YAML.
    ///
    /// # Errors
    ///
    /// Fails when the file does not read or parse.
    pub fn from_yaml_file(path: impl AsRef<std::path::Path>) -> Result<Self> {
        Self::from_yaml_str(&read_catalog_file(path.as_ref())?)
    }

    /// Reads a catalog file in TOML.
    ///
    /// # Errors
    ///
    /// Fails when the file does not read or parse.
    pub fn from_toml_file(path: impl AsRef<std::path::Path>) -> Result<Self> {
        Self::from_toml_str(&read_catalog_file(path.as_ref())?)
    }

    /// Reads a catalog file. A `.toml` extension (in any case) gives TOML.
    /// Each other name gives YAML, as before TOML support.
    ///
    /// # Errors
    ///
    /// Fails when the file does not read or parse.
    pub fn from_file(path: impl AsRef<std::path::Path>) -> Result<Self> {
        let path = path.as_ref();
        let is_toml = path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("toml"));
        if is_toml {
            Self::from_toml_file(path)
        } else {
            Self::from_yaml_file(path)
        }
    }

    /// Adds the providers of `other`. A provider in `other` replaces one with
    /// the same name.
    #[must_use]
    pub fn merge(mut self, other: Self) -> Self {
        self.providers.extend(other.providers);
        self
    }

    /// Returns a provider.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<Arc<Provider>> {
        self.providers.get(name).cloned()
    }

    /// Returns a provider or [`Error::UnknownProvider`].
    ///
    /// # Errors
    ///
    /// [`Error::UnknownProvider`] when the catalog does not have it.
    pub fn require(&self, name: &str) -> Result<Arc<Provider>> {
        self.get(name)
            .ok_or_else(|| Error::UnknownProvider(name.to_owned()))
    }

    /// Returns the compiled form of a pattern of this catalog. Only the first
    /// call for a pattern compiles it.
    pub(crate) fn pattern(
        &self,
        pattern: &str,
    ) -> std::result::Result<Arc<fancy_regex::Regex>, Box<fancy_regex::Error>> {
        self.patterns.get(pattern)
    }

    /// Returns all providers, sorted by name.
    pub fn iter(&self) -> impl Iterator<Item = &Arc<Provider>> {
        self.providers.values()
    }

    /// Returns the number of providers.
    #[must_use]
    pub fn len(&self) -> usize {
        self.providers.len()
    }

    /// Returns `true` when the catalog is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.providers.is_empty()
    }
}

/// Reads the text of a catalog file.
fn read_catalog_file(path: &std::path::Path) -> Result<String> {
    std::fs::read_to_string(path)
        .map_err(|e| Error::Invalid(format!("catalog file {}: {e}", path.display())))
}

/// Gives the YAML value of a TOML value. The two catalog formats then share
/// one alias merge and one schema. A date or time becomes its text.
fn toml_to_yaml(v: toml::Value) -> serde_norway::Value {
    use serde_norway::Value;
    match v {
        toml::Value::String(s) => Value::String(s),
        toml::Value::Integer(i) => Value::Number(i.into()),
        toml::Value::Float(f) => Value::Number(f.into()),
        toml::Value::Boolean(b) => Value::Bool(b),
        toml::Value::Datetime(d) => Value::String(d.to_string()),
        toml::Value::Array(items) => Value::Sequence(items.into_iter().map(toml_to_yaml).collect()),
        toml::Value::Table(t) => Value::Mapping(
            t.into_iter()
                .map(|(k, v)| (Value::String(k), toml_to_yaml(v)))
                .collect(),
        ),
    }
}

/// Reads a string, a number or a bool as a string.
fn scalar_to_string(v: serde_norway::Value) -> Option<String> {
    match v {
        serde_norway::Value::String(s) => Some(s),
        serde_norway::Value::Number(n) => Some(n.to_string()),
        serde_norway::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// The deepest chain of aliases that the catalog accepts.
const MAX_ALIAS_DEPTH: usize = 8;

/// Returns the entry with its alias chain merged in (shallow, own keys win).
fn resolve_alias(
    raw: &BTreeMap<String, serde_norway::Value>,
    name: &str,
) -> Result<serde_norway::Value> {
    let alias_key = serde_norway::Value::String("alias".to_owned());
    let mut chain = vec![name.to_owned()];
    let mut current = raw
        .get(name)
        .cloned()
        .ok_or_else(|| Error::Invalid(format!("unknown provider {name}")))?;
    loop {
        let serde_norway::Value::Mapping(mut own) = current else {
            return Err(Error::Invalid(format!("provider {name} is not a map")));
        };
        let Some(base_name) = own.remove(&alias_key).and_then(scalar_to_string) else {
            return Ok(serde_norway::Value::Mapping(own));
        };
        if chain.contains(&base_name) || chain.len() > MAX_ALIAS_DEPTH {
            return Err(Error::Invalid(format!("provider {name} has an alias loop")));
        }
        let base = raw
            .get(&base_name)
            .ok_or_else(|| Error::Invalid(format!("provider {name}: unknown alias {base_name}")))?;
        let serde_norway::Value::Mapping(mut merged) = base.clone() else {
            return Err(Error::Invalid(format!("provider {base_name} is not a map")));
        };
        for (k, v) in own {
            merged.insert(k, v);
        }
        chain.push(base_name);
        current = serde_norway::Value::Mapping(merged);
    }
}

/// Reads a value with `T`. A value of another shape gives `None`.
fn de_lenient<'de, D, T>(d: D) -> std::result::Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let v = serde_norway::Value::deserialize(d)?;
    Ok(serde_norway::from_value(v).ok())
}

fn de_schema_map<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<BTreeMap<String, FieldSchema>, D::Error> {
    let v = serde_norway::Value::deserialize(d)?;
    let mut out = BTreeMap::new();
    if let serde_norway::Value::Mapping(m) = v {
        for (k, v) in m {
            if let (Some(k), Ok(f)) = (scalar_to_string(k), serde_norway::from_value(v)) {
                out.insert(k, f);
            }
        }
    }
    Ok(out)
}

fn de_opt_u64<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Option<u64>, D::Error> {
    let v = serde_norway::Value::deserialize(d)?;
    Ok(scalar_to_string(v).and_then(|s| s.parse().ok()))
}

fn de_opt_bool<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Option<bool>, D::Error> {
    let v = serde_norway::Value::deserialize(d)?;
    Ok(match v {
        serde_norway::Value::Bool(b) => Some(b),
        serde_norway::Value::String(s) => s.parse().ok(),
        _ => None,
    })
}

fn de_opt_string<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Option<String>, D::Error> {
    let v = serde_norway::Value::deserialize(d)?;
    Ok(scalar_to_string(v))
}

fn de_string_map<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<BTreeMap<String, String>, D::Error> {
    let v = serde_norway::Value::deserialize(d)?;
    let mut out = BTreeMap::new();
    if let serde_norway::Value::Mapping(m) = v {
        for (k, v) in m {
            if let (Some(k), Some(v)) = (scalar_to_string(k), scalar_to_string(v)) {
                out.insert(k, v);
            }
        }
    }
    Ok(out)
}

fn de_string_vec<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Vec<String>, D::Error> {
    let v = serde_norway::Value::deserialize(d)?;
    Ok(match v {
        serde_norway::Value::Sequence(items) => {
            items.into_iter().filter_map(scalar_to_string).collect()
        }
        other => scalar_to_string(other).into_iter().collect(),
    })
}

/// A list that is present, but bad or empty, is an empty list, not `None`.
fn de_present_string_vec<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Vec<String>>, D::Error> {
    de_string_vec(d).map(Some)
}

fn de_string_or_vec<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Vec<String>, D::Error> {
    de_string_vec(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bad_list_of_read_calls_names_no_read() {
        let read = |list: &str| {
            let yaml = format!("x:\n    auth_mode: API_KEY\n{list}");
            let cat = Catalog::from_yaml_str(&yaml).unwrap();
            cat.get("x").unwrap().read_calls.clone()
        };
        assert_eq!(read(""), None);
        assert_eq!(
            read("    read_calls: [getMe]\n"),
            Some(vec!["getMe".into()])
        );
        for bad in ["", " []", " {a: b}"] {
            assert_eq!(read(&format!("    read_calls:{bad}\n")), Some(vec![]));
        }
    }

    #[test]
    fn builtin_inbound_webhooks_parse() {
        let cat = Catalog::builtin().unwrap();
        let gh = cat.get("github").unwrap().inbound_webhook.clone().unwrap();
        let sig = gh.signature.unwrap();
        assert_eq!(sig.header, "x-hub-signature-256");
        assert_eq!(sig.prefix.as_deref(), Some("sha256="));
        assert_eq!(sig.encoding, SignatureEncoding::Hex);
        assert_eq!(sig.signed, None);
        assert_eq!(
            gh.event_type,
            Some(WebhookEventType {
                header: Some("x-github-event".into()),
                pointer: None
            })
        );
        let app = cat.get("github-app").unwrap();
        assert_eq!(app.auth_mode, AuthMode::App);
        assert_eq!(
            app.inbound_webhook.as_ref().unwrap().routing[0].connection_config,
            "installation_id"
        );
        let slack = cat.get("slack").unwrap().inbound_webhook.clone().unwrap();
        let sig = slack.signature.unwrap();
        assert_eq!(
            sig.signed.as_deref(),
            Some("v0:${header.x-slack-request-timestamp}:${body}")
        );
        assert_eq!(sig.tolerance_secs, Some(300));
        assert_eq!(slack.routing.len(), 2);
        assert_eq!(slack.routing[0].connection_config, "team.id");
        assert_eq!(
            slack.challenge.unwrap().equals.as_deref(),
            Some("url_verification")
        );
        assert!(cat.get("gitlab").unwrap().inbound_webhook.is_none());
    }

    #[test]
    fn a_bad_inbound_webhook_block_is_ignored() {
        let cat = Catalog::from_yaml_str(
            "x:\n    auth_mode: API_KEY\n    inbound_webhook:\n        signature: 5\n        routing: nope\n",
        )
        .unwrap();
        assert_eq!(cat.get("x").unwrap().inbound_webhook, None);
    }

    const SAMPLE: &str = r"
base-crm:
    display_name: Base CRM
    auth_mode: OAUTH2
    categories: [crm]
    authorization_url: https://auth.example.com/authorize
    token_url: https://auth.example.com/token
    authorization_params:
        prompt: consent
        max_age: 3600
        offline: true
    scope_separator: ','
    disable_pkce: true
    token_expiration_buffer: 120
    body_format: json
    token_request_auth_method: basic
    token_response_metadata: [instance_url]
    unknown_field_is_ignored: { a: 1 }
    proxy:
        base_url: https://${connectionConfig.subdomain}.example.com
        headers:
            x-version: '2024'
        retry:
            at: x-reset
            after: [retry-after, x-wait]
            error_code: ['429', 5xx]
        paginate:
            type: cursor
            cursor_path_in_response: next
            cursor_name_in_request: cursor
            response_path: data
    connection_config:
        subdomain:
            type: string
            title: Subdomain
            pattern: '^[a-z0-9-]+$'
            enum: [a, b]
    docs: https://example.com/docs
base-crm-eu:
    alias: base-crm
    display_name: Base CRM EU
    proxy:
        base_url: https://eu.example.com
key-api:
    display_name: Key API
    auth_mode: API_KEY
    proxy:
        base_url: https://api.key.example.com
        headers:
            authorization: Bearer ${apiKey}
        verification:
            endpoints: [/v1/me]
cc-api:
    display_name: CC
    auth_mode: OAUTH2_CC
    token_url:
        OAUTH2CC: https://cc.example.com/token
two-step:
    display_name: Two Step
    auth_mode: TWO_STEP
";

    #[test]
    fn reads_fields() {
        let c = Catalog::from_yaml_str(SAMPLE).unwrap();
        assert_eq!(c.len(), 5);
        let p = c.get("base-crm").unwrap();
        assert_eq!(p.name, "base-crm");
        assert_eq!(p.auth_mode, AuthMode::OAuth2);
        assert_eq!(p.authorization_params["max_age"], "3600");
        assert_eq!(p.authorization_params["offline"], "true");
        assert_eq!(p.scope_separator(), ",");
        assert!(!p.uses_pkce());
        assert_eq!(p.refresh_buffer_ms(), 120_000);
        assert_eq!(p.body_format, Some(BodyFormat::Json));
        assert_eq!(p.token_request_auth_method, Some(TokenAuthMethod::Basic));
        assert!(p.uses_basic_client_auth());
        assert_eq!(
            p.token_url_for(&AuthMode::OAuth2),
            Some("https://auth.example.com/token")
        );
        let retry = p.proxy.as_ref().unwrap().retry.as_ref().unwrap();
        assert_eq!(retry.at, vec!["x-reset"]);
        assert_eq!(retry.after, vec!["retry-after", "x-wait"]);
        assert_eq!(retry.error_code, vec!["429", "5xx"]);
        assert!(matches!(
            p.proxy.as_ref().unwrap().paginate,
            Some(PaginationConfig::Cursor { .. })
        ));
        assert_eq!(p.connection_config["subdomain"].allowed, vec!["a", "b"]);
        assert_eq!(
            p.base_url(),
            Some("https://${connectionConfig.subdomain}.example.com")
        );
    }

    #[test]
    fn alias_is_a_shallow_merge() {
        let c = Catalog::from_yaml_str(SAMPLE).unwrap();
        let eu = c.get("base-crm-eu").unwrap();
        assert_eq!(eu.name, "base-crm-eu");
        assert_eq!(eu.display_name, "Base CRM EU");
        assert_eq!(eu.auth_mode, AuthMode::OAuth2);
        assert_eq!(eu.base_url(), Some("https://eu.example.com"));
        // `proxy` is replaced as a whole: the base headers are gone.
        assert!(eu.proxy.as_ref().unwrap().headers.is_empty());
    }

    #[test]
    fn defaults() {
        let c = Catalog::from_yaml_str(SAMPLE).unwrap();
        let k = c.get("key-api").unwrap();
        assert_eq!(k.scope_separator(), " ");
        assert!(k.uses_pkce());
        assert_eq!(
            k.refresh_buffer_ms(),
            crate::policy::DEFAULT_REFRESH_BUFFER_MS
        );
        assert!(!k.expires_in_ms());
        assert_eq!(
            k.proxy
                .as_ref()
                .unwrap()
                .verification
                .as_ref()
                .unwrap()
                .method,
            "GET"
        );
        let cc = c.get("cc-api").unwrap();
        assert_eq!(
            cc.token_url_for(&AuthMode::OAuth2ClientCredentials),
            Some("https://cc.example.com/token")
        );
        assert_eq!(cc.token_url_for(&AuthMode::OAuth2), None);
    }

    #[test]
    fn authorization_method_header_is_basic_client_auth() {
        let c = Catalog::from_yaml_str(
            "h:\n  authorization_method: header\nb:\n  authorization_method: body\nx:\n  authorization_method: other\nn:\n  display_name: N\n",
        )
        .unwrap();
        let h = c.get("h").unwrap();
        assert_eq!(h.authorization_method, Some(AuthorizationMethod::Header));
        assert!(h.uses_basic_client_auth());
        assert_eq!(
            serde_json::to_value(&*h).unwrap()["authorization_method"],
            "header"
        );
        for name in ["b", "x", "n"] {
            assert!(!c.get(name).unwrap().uses_basic_client_auth(), "{name}");
        }
        assert_eq!(
            c.get("x").unwrap().authorization_method,
            Some(AuthorizationMethod::Other("other".into()))
        );
    }

    #[test]
    fn auth_modes() {
        for (s, m, ok) in [
            ("OAUTH2", AuthMode::OAuth2, true),
            ("OAUTH2_CC", AuthMode::OAuth2ClientCredentials, true),
            ("API_KEY", AuthMode::ApiKey, true),
            ("BASIC", AuthMode::Basic, true),
            ("NONE", AuthMode::None, true),
            ("TWO_STEP", AuthMode::TwoStep, true),
            ("JWT", AuthMode::Jwt, true),
            ("APP", AuthMode::App, true),
            ("OAUTH1", AuthMode::OAuth1, true),
            ("AWS_SIGV4", AuthMode::AwsSigV4, true),
            ("MCP_OAUTH2", AuthMode::McpOAuth2, true),
            ("ATPROTO_OAUTH2", AuthMode::AtprotoOAuth2, true),
            ("TBA", AuthMode::Other("TBA".into()), false),
        ] {
            assert_eq!(AuthMode::parse(s), m);
            assert_eq!(m.as_str(), s);
            assert_eq!(m.is_supported(), ok);
        }
        let c = Catalog::from_yaml_str(SAMPLE).unwrap();
        assert!(c.get("two-step").unwrap().auth_mode.is_supported());
    }

    #[test]
    fn bad_catalogs() {
        assert!(Catalog::from_yaml_str("a: [").is_err());
        assert!(Catalog::from_yaml_str("a:\n  alias: nope\n").is_err());
        assert!(Catalog::from_yaml_str("a:\n  alias: b\nb:\n  alias: a\n").is_err());
        assert!(Catalog::from_yaml_str("- not a map").is_err());
        assert!(Catalog::from_yaml_file("/no/such/file.yaml").is_err());
    }

    #[test]
    fn merge_and_require() {
        let a = Catalog::from_yaml_str("x:\n  display_name: A\n  auth_mode: NONE\n").unwrap();
        let b = Catalog::from_yaml_str(
            "x:\n  display_name: B\n  auth_mode: NONE\ny:\n  display_name: Y\n  auth_mode: NONE\n",
        )
        .unwrap();
        let m = a.merge(b);
        assert_eq!(m.len(), 2);
        assert_eq!(m.get("x").unwrap().display_name, "B");
        assert!(matches!(m.require("zzz"), Err(Error::UnknownProvider(_))));
        assert_eq!(m.iter().count(), 2);
        assert!(!m.is_empty());
    }

    #[test]
    fn builtin_catalog_covers_each_supported_mode() {
        let c = Catalog::builtin().unwrap();
        assert!(c.len() >= 25, "{}", c.len());
        for mode in [
            AuthMode::OAuth2,
            AuthMode::OAuth2ClientCredentials,
            AuthMode::ApiKey,
            AuthMode::Basic,
            AuthMode::None,
            AuthMode::McpOAuth2,
            AuthMode::AtprotoOAuth2,
        ] {
            assert!(c.iter().any(|p| p.auth_mode == mode), "{mode:?}");
        }
        for p in c.iter() {
            assert!(p.auth_mode.is_supported(), "{}", p.name);
            assert!(!p.display_name.is_empty(), "{}", p.name);
            assert!(
                p.docs.as_deref().is_some_and(|d| d.starts_with("https://")),
                "{}",
                p.name
            );
            assert!(p.base_url().is_some(), "{}", p.name);
            if p.auth_mode == AuthMode::OAuth2 {
                assert!(p.authorization_url.is_some(), "{}", p.name);
                assert!(p.token_url_for(&AuthMode::OAuth2).is_some(), "{}", p.name);
            }
        }
    }

    #[test]
    fn a_catalog_compiles_a_pattern_one_time() {
        let c = Catalog::default();
        let first = c.pattern("^[a-z]+$").unwrap();
        assert!(first.is_match("acme").unwrap());
        assert!(!first.is_match("ACME").unwrap());
        assert!(Arc::ptr_eq(&first, &c.pattern("^[a-z]+$").unwrap()));
        assert!(!Arc::ptr_eq(&first, &c.pattern("^[0-9]+$").unwrap()));
        // A copy and a merge keep the compiled patterns.
        let merged = c.clone().merge(Catalog::default());
        assert!(Arc::ptr_eq(&first, &merged.pattern("^[a-z]+$").unwrap()));
        // A bad pattern stays an error.
        assert!(c.pattern("(").is_err());
        assert!(c.pattern("(").is_err());
    }

    /// Reads the full Nango catalog when `SAN_MATEO_NANGO_PROVIDERS` names it.
    #[test]
    fn reads_the_full_nango_catalog_when_present() {
        let Ok(path) = std::env::var("SAN_MATEO_NANGO_PROVIDERS") else {
            return;
        };
        let c = Catalog::from_yaml_file(path).unwrap();
        assert!(c.len() > 1_000, "{}", c.len());
        for p in c.iter() {
            for (field, schema) in &p.connection_config {
                if let Some(pattern) = &schema.pattern {
                    let re = compile_pattern(pattern);
                    assert!(re.is_ok(), "{} {field}: {pattern}", p.name);
                }
            }
        }
        let supported = c.iter().filter(|p| p.auth_mode.is_supported()).count();
        assert!(supported * 100 / c.len() >= 80, "{supported}");
    }

    /// The catalog as a list, to compare two catalogs.
    fn providers(c: &Catalog) -> Vec<Arc<Provider>> {
        c.iter().cloned().collect()
    }

    /// Writes a YAML catalog as TOML text.
    fn yaml_to_toml_text(yaml: &str) -> String {
        let v: serde_norway::Value = serde_norway::from_str(yaml).unwrap();
        toml::to_string(&v).unwrap()
    }

    const SAMPLE_TOML: &str = r#"
[base]
display_name = "Base"
auth_mode = "OAUTH2"
authorization_url = "https://auth.example.com/authorize"
token_url = "https://auth.example.com/token"
default_scopes = ["read", "write"]
scope_separator = ","
authorization_params = { max_age = 3600, offline = true }
docs = 1979-05-27T07:32:00Z

[base.proxy]
base_url = "https://api.example.com"
headers = { x-version = "2024" }

[base.inbound_webhook.signature]
header = "x-hub-signature-256"
prefix = "sha256="

[[base.inbound_webhook.routing]]
pointer = "/installation/id"
connection_config = "installation_id"

[base.inbound_webhook.event_type]
header = "x-github-event"

[base-eu]
alias = "base"
display_name = "Base EU"
proxy = { base_url = "https://eu.example.com" }
"#;

    const SAMPLE_TOML_AS_YAML: &str = "
base:
    display_name: Base
    auth_mode: OAUTH2
    authorization_url: https://auth.example.com/authorize
    token_url: https://auth.example.com/token
    default_scopes: [read, write]
    scope_separator: ','
    authorization_params:
        max_age: 3600
        offline: true
    docs: '1979-05-27T07:32:00Z'
    proxy:
        base_url: https://api.example.com
        headers:
            x-version: '2024'
    inbound_webhook:
        signature:
            header: x-hub-signature-256
            prefix: sha256=
        routing:
            - pointer: /installation/id
              connection_config: installation_id
        event_type:
            header: x-github-event
base-eu:
    alias: base
    display_name: Base EU
    proxy:
        base_url: https://eu.example.com
";

    #[test]
    fn toml_reads_like_the_same_yaml() {
        let t = Catalog::from_toml_str(SAMPLE_TOML).unwrap();
        let y = Catalog::from_yaml_str(SAMPLE_TOML_AS_YAML).unwrap();
        assert_eq!(providers(&t), providers(&y));
        let eu = t.require("base-eu").unwrap();
        assert_eq!(eu.auth_mode, AuthMode::OAuth2);
        assert_eq!(eu.base_url(), Some("https://eu.example.com"));
        let base = t.require("base").unwrap();
        assert_eq!(base.authorization_params["max_age"], "3600");
        assert_eq!(base.authorization_params["offline"], "true");
        assert_eq!(base.docs.as_deref(), Some("1979-05-27T07:32:00Z"));
        let hook = base.inbound_webhook.clone().unwrap();
        assert_eq!(hook.routing[0].connection_config, "installation_id");
    }

    #[test]
    fn the_sample_catalog_reads_the_same_in_toml() {
        let t = Catalog::from_toml_str(&yaml_to_toml_text(SAMPLE)).unwrap();
        let y = Catalog::from_yaml_str(SAMPLE).unwrap();
        assert_eq!(providers(&t), providers(&y));
    }

    /// Each field of the built-in catalog has a TOML form.
    #[test]
    fn the_builtin_catalog_reads_the_same_in_toml() {
        let t = Catalog::from_toml_str(&yaml_to_toml_text(BUILTIN_YAML)).unwrap();
        let y = Catalog::builtin().unwrap();
        assert_eq!(t.len(), y.len());
        assert_eq!(providers(&t), providers(&y));
    }

    #[test]
    fn an_empty_toml_catalog_is_empty() {
        assert!(Catalog::from_toml_str("").unwrap().is_empty());
        assert!(
            Catalog::from_toml_str("# no providers\n")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn bad_toml_catalogs() {
        assert!(Catalog::from_toml_str("[a").is_err());
        assert!(Catalog::from_toml_str("a = 1\n").is_err());
        assert!(Catalog::from_toml_str("[a]\nalias = \"nope\"\n").is_err());
        assert!(Catalog::from_toml_str("[a]\nalias = \"b\"\n[b]\nalias = \"a\"\n").is_err());
        assert!(Catalog::from_toml_str("[a]\nauth_mode = 5\n").is_err());
        assert!(Catalog::from_toml_file("/no/such/file.toml").is_err());
        assert!(Catalog::from_file("/no/such/file.toml").is_err());
        let err = Catalog::from_toml_str("[a").unwrap_err().to_string();
        assert!(err.contains("catalog TOML"), "{err}");
    }

    #[test]
    fn from_file_reads_toml_by_its_extension() {
        let dir = std::env::temp_dir().join(format!("sm-catalog-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let toml_path = dir.join("providers.toml");
        let upper_path = dir.join("PROVIDERS.TOML");
        let yaml_path = dir.join("providers.yaml");
        let other_path = dir.join("providers");
        std::fs::write(&toml_path, SAMPLE_TOML).unwrap();
        std::fs::write(&upper_path, SAMPLE_TOML).unwrap();
        std::fs::write(&yaml_path, SAMPLE_TOML_AS_YAML).unwrap();
        std::fs::write(&other_path, SAMPLE_TOML_AS_YAML).unwrap();
        let want = providers(&Catalog::from_yaml_str(SAMPLE_TOML_AS_YAML).unwrap());
        for path in [&toml_path, &upper_path, &yaml_path, &other_path] {
            let got = Catalog::from_file(path).unwrap();
            assert_eq!(providers(&got), want, "{}", path.display());
        }
        assert_eq!(
            providers(&Catalog::from_toml_file(&toml_path).unwrap()),
            want
        );
        // A TOML file with a YAML name fails as YAML: the name decides.
        std::fs::write(&yaml_path, SAMPLE_TOML).unwrap();
        assert!(Catalog::from_file(&yaml_path).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
