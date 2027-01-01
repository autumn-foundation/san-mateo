//! Outbound webhooks to the product backend.
//!
//! The body is JSON with sorted keys. The headers `X-San-Mateo-Hmac-Sha256`
//! and `X-Nango-Hmac-Sha256` hold the hex HMAC-SHA256 of the body bytes.
//! Delivery is at least once. A 3xx or 4xx reply gets no retry, except 429.

use std::sync::Arc;

use chrono::{DateTime, SecondsFormat, Utc};
use hmac::{Hmac, KeyInit, Mac};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::Sha256;
use uuid::Uuid;

use crate::model::{EndUser, Tags};
use crate::secret::Secret;
use crate::store::SyncCounts;
use crate::transport::{HttpRequest, HttpTransport};

/// The San Mateo signature header.
pub const SIGNATURE_HEADER: &str = "x-san-mateo-hmac-sha256";
/// The Nango-compatible signature header.
pub const NANGO_SIGNATURE_HEADER: &str = "x-nango-hmac-sha256";

/// Webhook settings for one environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookSettings {
    /// The primary URL.
    pub primary_url: Option<String>,
    /// A second URL.
    pub secondary_url: Option<String>,
    /// The signing secret. With no secret, there is no signature header.
    pub signing_secret: Option<Secret>,
    /// Retries after the first attempt.
    pub retries: u32,
    /// First backoff.
    pub initial_backoff_ms: u64,
    /// Send `auth` events.
    pub send_auth: bool,
    /// Send `sync` events.
    pub send_sync: bool,
    /// Send `forward` events: inbound provider webhooks.
    pub send_forward: bool,
}

impl Default for WebhookSettings {
    fn default() -> Self {
        Self {
            primary_url: None,
            secondary_url: None,
            signing_secret: None,
            retries: 2,
            initial_backoff_ms: 3_000,
            send_auth: true,
            send_sync: true,
            send_forward: true,
        }
    }
}

/// The operation of an `auth` event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthOperation {
    /// A new connection.
    Creation,
    /// New credentials for a connection that exists.
    Override,
    /// A token refresh.
    Refresh,
    /// A delete.
    Deletion,
}

/// An error in an event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ErrorPayload {
    /// The error code.
    #[serde(rename = "type")]
    pub kind: String,
    /// A short description.
    pub description: String,
}

/// An `auth` event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthEvent {
    /// The connection id.
    pub connection_id: String,
    /// The integration key.
    pub provider_config_key: String,
    /// The provider name.
    pub provider: String,
    /// The auth mode name.
    pub auth_mode: String,
    /// The environment id.
    pub environment: String,
    /// The operation.
    pub operation: AuthOperation,
    /// `true` when the operation succeeded.
    pub success: bool,
    /// The error, when it failed.
    pub error: Option<ErrorPayload>,
    /// Connection tags.
    pub tags: Tags,
    /// The end user.
    pub end_user: Option<EndUser>,
}

/// A `sync` event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncEvent {
    /// The connection id.
    pub connection_id: String,
    /// The integration key.
    pub provider_config_key: String,
    /// The sync name.
    pub sync_name: String,
    /// The models of the sync.
    pub models: Vec<String>,
    /// `true` when the run succeeded.
    pub success: bool,
    /// Read records changed after this time to get the changes of the run.
    pub modified_after: DateTime<Utc>,
    /// Counts of the run.
    pub counts: SyncCounts,
    /// The error, when it failed.
    pub error: Option<ErrorPayload>,
}

/// A `forward` event: a webhook from the provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardEvent {
    /// The provider name.
    pub provider: String,
    /// The integration key.
    pub provider_config_key: String,
    /// The connection id, when San Mateo found the connection.
    pub connection_id: Option<String>,
    /// The provider body: JSON, or a string when the body is not JSON.
    pub payload: Value,
    /// `true` when San Mateo did not check a signature.
    pub unverified: bool,
}

impl ForwardEvent {
    /// Returns the canonical text of [`WebhookEvent::to_json`] for this
    /// event. It writes the payload from its place and does not copy it into
    /// a new JSON value. The keys are in sorted order, and a null member is
    /// not in the text, as in `to_json`.
    fn body(&self) -> String {
        use crate::records::{push_canonical, push_json_str};
        let mut out = String::from("{");
        if let Some(id) = &self.connection_id {
            out.push_str("\"connectionId\":");
            push_json_str(id, &mut out);
            out.push(',');
        }
        out.push_str("\"from\":");
        push_json_str(&self.provider, &mut out);
        if !self.payload.is_null() {
            out.push_str(",\"payload\":");
            push_canonical(&self.payload, &mut out);
        }
        out.push_str(",\"providerConfigKey\":");
        push_json_str(&self.provider_config_key, &mut out);
        out.push_str(",\"type\":\"forward\"");
        if self.unverified {
            out.push_str(",\"unverified\":true");
        }
        out.push('}');
        out
    }
}

/// A `grant_decoy` event: somebody used the token of a decoy grant
/// (ADR 0069).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecoyEvent {
    /// The environment id.
    pub environment: String,
    /// The id of the decoy.
    pub grant_id: Uuid,
    /// The name of the decoy.
    pub display_name: String,
    /// The end user of the decoy.
    pub end_user_id: String,
    /// The method of the request that had the token, or
    /// [`crate::service::TOKEN_USE_METHOD`]. Text of the caller.
    pub method: String,
    /// The path of that request, with no query string. Text of the caller.
    pub path: String,
    /// The time of the use.
    pub used_at: DateTime<Utc>,
}

/// The header on a `forward` event that San Mateo did not check.
pub const UNVERIFIED_HEADER: &str = "x-san-mateo-webhook-unverified";
/// The Nango-compatible header on a `forward` event that San Mateo did not
/// check.
pub const NANGO_UNVERIFIED_HEADER: &str = "x-nango-webhook-unverified";

/// An event for the product backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebhookEvent {
    /// A connection event.
    Auth(AuthEvent),
    /// A sync event.
    Sync(SyncEvent),
    /// A provider webhook.
    Forward(ForwardEvent),
    /// A use of a decoy grant. No setting turns it off.
    Decoy(DecoyEvent),
}

impl WebhookEvent {
    /// Returns the event as JSON, with Nango-compatible camelCase keys.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut v = match self {
            Self::Auth(e) => {
                let mut v = json!({
                    "from": "san-mateo",
                    "type": "auth",
                    "connectionId": e.connection_id,
                    "providerConfigKey": e.provider_config_key,
                    "provider": e.provider,
                    "authMode": e.auth_mode,
                    "environment": e.environment,
                    "operation": e.operation,
                    "success": e.success,
                });
                if !e.tags.is_empty() {
                    v["tags"] = json!(e.tags);
                }
                if let Some(u) = &e.end_user {
                    let mut user = json!({"endUserId": u.id, "tags": u.tags});
                    if let Some(email) = &u.email {
                        user["endUserEmail"] = json!(email);
                    }
                    if let Some(org) = &u.organization {
                        user["organizationId"] = json!(org.id);
                    }
                    v["endUser"] = user;
                }
                if let Some(err) = &e.error {
                    v["error"] = json!(err);
                }
                v
            }
            Self::Sync(e) => {
                let mut v = json!({
                    "from": "san-mateo",
                    "type": "sync",
                    "connectionId": e.connection_id,
                    "providerConfigKey": e.provider_config_key,
                    "syncName": e.sync_name,
                    "model": e.models.first().cloned().unwrap_or_default(),
                    "models": e.models,
                    "syncType": "INCREMENTAL",
                    "success": e.success,
                    "modifiedAfter": e.modified_after.to_rfc3339_opts(SecondsFormat::AutoSi, true),
                    "responseResults": e.counts,
                });
                if let Some(err) = &e.error {
                    v["error"] = json!(err);
                }
                v
            }
            Self::Forward(e) => {
                let mut v = json!({
                    "from": e.provider,
                    "type": "forward",
                    "providerConfigKey": e.provider_config_key,
                    "connectionId": e.connection_id,
                    "payload": e.payload,
                });
                if e.unverified {
                    v["unverified"] = json!(true);
                }
                v
            }
            Self::Decoy(e) => json!({
                "from": "san-mateo",
                "type": "grant_decoy",
                "environment": e.environment,
                "grantId": e.grant_id,
                "displayName": e.display_name,
                "endUserId": e.end_user_id,
                "method": e.method,
                "path": e.path,
                "usedAt": e.used_at.to_rfc3339_opts(SecondsFormat::AutoSi, true),
            }),
        };
        if let Value::Object(m) = &mut v {
            m.retain(|_, x| !x.is_null());
        }
        v
    }

    const fn unverified(&self) -> bool {
        matches!(
            self,
            Self::Forward(ForwardEvent {
                unverified: true,
                ..
            })
        )
    }

    /// Returns the body bytes: JSON with sorted keys.
    #[must_use]
    pub fn body(&self) -> Vec<u8> {
        match self {
            Self::Forward(e) => e.body().into_bytes(),
            Self::Auth(_) | Self::Sync(_) | Self::Decoy(_) => {
                crate::records::canonical_json(&self.to_json()).into_bytes()
            }
        }
    }

    /// Returns `true` when [`WebhookSender::deliver`] sends this event to
    /// one or more URLs: the settings want its type, and there is a URL.
    pub(crate) fn sends(&self, settings: &WebhookSettings, url_override: Option<&str>) -> bool {
        self.wanted(settings) && !targets(settings, url_override).is_empty()
    }

    const fn wanted(&self, settings: &WebhookSettings) -> bool {
        match self {
            Self::Auth(_) => settings.send_auth,
            Self::Sync(_) => settings.send_sync,
            Self::Forward(_) => settings.send_forward,
            Self::Decoy(_) => true,
        }
    }
}

/// Returns the URLs that get an event. `url_override` replaces both
/// environment URLs. An empty environment URL gets no event.
fn targets<'a>(settings: &'a WebhookSettings, url_override: Option<&'a str>) -> Vec<&'a str> {
    url_override.map_or_else(
        || {
            [&settings.primary_url, &settings.secondary_url]
                .into_iter()
                .filter_map(|u| u.as_deref())
                .filter(|u| !u.is_empty())
                .collect()
        },
        |u| vec![u],
    )
}

/// Returns the hex HMAC-SHA256 of `body` with `secret`.
#[must_use]
pub fn sign(secret: &str, body: &[u8]) -> String {
    hex::encode(hmac_sha256(secret.as_bytes(), body))
}

pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    // HMAC accepts a key of any length.
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap_or_else(|_| unreachable!());
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// Checks a signature. The compare takes constant time. An empty secret
/// never verifies.
#[must_use]
pub fn verify(secret: &str, body: &[u8], signature_hex: &str) -> bool {
    if secret.is_empty() {
        return false;
    }
    let Ok(given) = hex::decode(signature_hex.trim()) else {
        return false;
    };
    crate::crypto::constant_time_eq(&hmac_sha256(secret.as_bytes(), body), &given)
}

/// The result of one delivery to one URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivery {
    /// The URL.
    pub url: String,
    /// The last status, if any.
    pub status: Option<u16>,
    /// The number of attempts.
    pub attempts: u32,
    /// `true` for a 2xx reply.
    pub ok: bool,
}

/// Sends events.
#[derive(Clone)]
pub struct WebhookSender {
    transport: Arc<dyn HttpTransport>,
    runtime: Arc<dyn crate::runtime::Runtime>,
}

impl std::fmt::Debug for WebhookSender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WebhookSender")
    }
}

impl WebhookSender {
    /// Makes a sender. The runtime makes the wait between retries.
    #[must_use]
    pub fn new(
        transport: Arc<dyn HttpTransport>,
        runtime: Arc<dyn crate::runtime::Runtime>,
    ) -> Self {
        Self { transport, runtime }
    }

    /// Sends `event` to each URL. `url_override` replaces both environment
    /// URLs. Returns one result for each URL.
    pub async fn deliver(
        &self,
        settings: &WebhookSettings,
        url_override: Option<&str>,
        event: &WebhookEvent,
    ) -> Vec<Delivery> {
        if !event.wanted(settings) {
            return Vec::new();
        }
        let urls = targets(settings, url_override);
        let body = event.body();
        let mut request = HttpRequest::new("POST", "")
            .header("content-type", "application/json")
            .header("user-agent", crate::oauth2::USER_AGENT)
            .body(body.clone());
        if event.unverified() {
            request = request
                .header(UNVERIFIED_HEADER, "true")
                .header(NANGO_UNVERIFIED_HEADER, "true");
        }
        if let Some(secret) = settings.signing_secret.as_ref().filter(|s| !s.is_empty()) {
            let sig = sign(secret.expose(), &body);
            request = request
                .header(SIGNATURE_HEADER, sig.clone())
                .header(NANGO_SIGNATURE_HEADER, sig);
        }
        let sends = urls.into_iter().map(|url| {
            let mut req = request.clone();
            url.clone_into(&mut req.url);
            self.deliver_one(settings, req)
        });
        futures::future::join_all(sends).await
    }

    async fn deliver_one(&self, settings: &WebhookSettings, request: HttpRequest) -> Delivery {
        let mut attempts = 0_u32;
        loop {
            attempts += 1;
            let (status, retryable) = match self.transport.send(request.clone()).await {
                Ok(r) => (Some(r.status), r.status == 429 || r.status >= 500),
                Err(_) => (None, true),
            };
            let ok = status.is_some_and(|s| (200..300).contains(&s));
            if ok || !retryable || attempts > settings.retries {
                if !ok {
                    tracing::warn!(url = %crate::transport::redact_query(&request.url), ?status, attempts, "webhook delivery failed");
                }
                return Delivery {
                    url: request.url,
                    status,
                    attempts,
                    ok,
                };
            }
            let wait = crate::policy::backoff_ms(settings.initial_backoff_ms, attempts, 60_000);
            self.runtime
                .sleep(std::time::Duration::from_millis(wait))
                .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::{HttpResponse, MemoryTransport, TransportError};
    use serde_json::json;
    use std::sync::LazyLock;

    /// Returns a new random secret. `CodeQL`
    /// (`rust/hard-coded-cryptographic-value`) reports a key in the source,
    /// also in a test.
    fn random_secret() -> String {
        rand::random::<u128>().to_string()
    }

    /// The signing secret of the tests.
    static WHSEC: LazyLock<String> = LazyLock::new(random_secret);

    fn auth() -> WebhookEvent {
        WebhookEvent::Auth(AuthEvent {
            connection_id: "c1".into(),
            provider_config_key: "gh".into(),
            provider: "github".into(),
            auth_mode: "OAUTH2".into(),
            environment: "dev".into(),
            operation: AuthOperation::Creation,
            success: true,
            error: None,
            tags: Tags::from([("team".to_owned(), "a".to_owned())]),
            end_user: Some(EndUser {
                id: "u1".into(),
                email: Some("u@example.com".into()),
                organization: Some(crate::model::Organization {
                    id: "o1".into(),
                    display_name: None,
                }),
                ..EndUser::default()
            }),
        })
    }

    #[test]
    fn auth_json_shape() {
        assert_eq!(
            auth().to_json(),
            json!({
                "from": "san-mateo",
                "type": "auth",
                "connectionId": "c1",
                "providerConfigKey": "gh",
                "provider": "github",
                "authMode": "OAUTH2",
                "environment": "dev",
                "operation": "creation",
                "success": true,
                "tags": {"team": "a"},
                "endUser": {"endUserId": "u1", "endUserEmail": "u@example.com", "organizationId": "o1", "tags": {}}
            })
        );
        let body = String::from_utf8(auth().body()).unwrap();
        assert!(
            body.starts_with(r#"{"authMode":"OAUTH2","connectionId":"c1","#),
            "{body}"
        );
    }

    #[test]
    fn sync_and_error_json_shape() {
        let e = WebhookEvent::Sync(SyncEvent {
            connection_id: "c1".into(),
            provider_config_key: "gh".into(),
            sync_name: "issues".into(),
            models: vec!["Issue".into()],
            success: false,
            modified_after: chrono::TimeZone::timestamp_opt(&Utc, 1_700_000_000, 0).unwrap(),
            counts: SyncCounts {
                added: 1,
                updated: 2,
                deleted: 3,
            },
            error: Some(ErrorPayload {
                kind: "function_failed".into(),
                description: "boom".into(),
            }),
        });
        assert_eq!(
            e.to_json(),
            json!({
                "from": "san-mateo",
                "type": "sync",
                "connectionId": "c1",
                "providerConfigKey": "gh",
                "syncName": "issues",
                "model": "Issue",
                "models": ["Issue"],
                "syncType": "INCREMENTAL",
                "success": false,
                "modifiedAfter": "2023-11-14T22:13:20Z",
                "responseResults": {"added": 1, "updated": 2, "deleted": 3},
                "error": {"type": "function_failed", "description": "boom"}
            })
        );
    }

    #[test]
    fn signatures() {
        // HMAC-SHA256 vector from RFC 4231 test case 2. The key is in a
        // data file: CodeQL reports a key in the source.
        assert_eq!(
            sign(
                &crate::test_data::text("test-only-rfc4231-case2-key.txt"),
                b"what do ya want for nothing?"
            ),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        let secret = WHSEC.as_str();
        let sig = sign(secret, b"body");
        assert!(verify(secret, b"body", &sig));
        assert!(!verify(secret, b"body2", &sig));
        assert!(!verify(&random_secret(), b"body", &sig));
        let empty = String::new();
        assert!(!verify(&empty, b"body", &sign(&empty, b"body")));
        assert!(!verify(secret, b"body", "zz"));
    }

    fn settings() -> WebhookSettings {
        WebhookSettings {
            primary_url: Some("https://hooks.example.com/a".into()),
            secondary_url: Some("https://hooks.example.com/b".into()),
            signing_secret: Some(WHSEC.as_str().into()),
            retries: 2,
            initial_backoff_ms: 0,
            ..WebhookSettings::default()
        }
    }

    /// `sends` is `true` exactly when `deliver` sends a request. The
    /// service reads the rotated signing key only then.
    #[tokio::test]
    async fn sends_says_whether_deliver_sends() {
        let none = WebhookSettings::default();
        let blank = WebhookSettings {
            primary_url: Some(String::new()),
            ..WebhookSettings::default()
        };
        let auth_off = WebhookSettings {
            send_auth: false,
            ..settings()
        };
        let secondary = WebhookSettings {
            primary_url: None,
            ..settings()
        };
        let cases = [
            (&none, None, false),
            (&blank, None, false),
            (&none, Some("https://override.example.com/x"), true),
            (&auth_off, None, false),
            (&auth_off, Some("https://override.example.com/x"), false),
            (&secondary, None, true),
            (&settings(), None, true),
        ];
        for (s, url, want) in cases {
            assert_eq!(WebhookEvent::sends(&auth(), s, url), want, "{url:?}");
            let t = MemoryTransport::new();
            t.reply(
                "POST",
                "https://override.example.com/x",
                HttpResponse::new(200, ""),
            );
            t.reply(
                "POST",
                "https://hooks.example.com/a",
                HttpResponse::new(200, ""),
            );
            t.reply(
                "POST",
                "https://hooks.example.com/b",
                HttpResponse::new(200, ""),
            );
            let sender =
                WebhookSender::new(Arc::new(t.clone()), Arc::new(crate::runtime::TokioRuntime));
            let sent = !sender.deliver(s, url, &auth()).await.is_empty();
            assert_eq!(sent, want, "{url:?}");
            assert_eq!(!t.requests().is_empty(), want, "{url:?}");
        }
    }

    #[tokio::test]
    async fn delivers_signed_to_both_urls() {
        let t = MemoryTransport::new();
        t.reply(
            "POST",
            "https://hooks.example.com/a",
            HttpResponse::new(200, ""),
        );
        t.reply(
            "POST",
            "https://hooks.example.com/b",
            HttpResponse::new(204, ""),
        );
        let s = WebhookSender::new(Arc::new(t.clone()), Arc::new(crate::runtime::TokioRuntime));
        let d = s.deliver(&settings(), None, &auth()).await;
        assert_eq!(d.len(), 2);
        assert!(d.iter().all(|x| x.ok && x.attempts == 1));
        let reqs = t.requests();
        let body = auth().body();
        for r in &reqs {
            assert_eq!(r.body, body);
            assert_eq!(r.header_value("content-type"), Some("application/json"));
            assert_eq!(
                r.header_value(SIGNATURE_HEADER),
                Some(sign(&WHSEC, &body).as_str())
            );
            assert_eq!(
                r.header_value(NANGO_SIGNATURE_HEADER),
                Some(sign(&WHSEC, &body).as_str())
            );
        }
    }

    #[tokio::test]
    async fn override_replaces_both_urls() {
        let t = MemoryTransport::new();
        t.reply(
            "POST",
            "https://override.example.com/x",
            HttpResponse::new(200, ""),
        );
        let s = WebhookSender::new(Arc::new(t.clone()), Arc::new(crate::runtime::TokioRuntime));
        let d = s
            .deliver(&settings(), Some("https://override.example.com/x"), &auth())
            .await;
        assert_eq!(d.len(), 1);
        assert_eq!(t.requests().len(), 1);
    }

    #[tokio::test]
    async fn retries_5xx_and_network_errors_but_not_4xx() {
        let t = MemoryTransport::new();
        t.reply(
            "POST",
            "https://hooks.example.com/a",
            HttpResponse::new(503, ""),
        );
        t.reply(
            "POST",
            "https://hooks.example.com/a",
            HttpResponse::new(200, ""),
        );
        t.fail(
            "POST",
            "https://hooks.example.com/b",
            TransportError::Timeout,
        );
        let s = WebhookSender::new(Arc::new(t.clone()), Arc::new(crate::runtime::TokioRuntime));
        let d = s.deliver(&settings(), None, &auth()).await;
        assert_eq!(
            d[0],
            Delivery {
                url: "https://hooks.example.com/a".into(),
                status: Some(200),
                attempts: 2,
                ok: true
            }
        );
        assert_eq!(
            d[1],
            Delivery {
                url: "https://hooks.example.com/b".into(),
                status: None,
                attempts: 3,
                ok: false
            }
        );

        let t = MemoryTransport::new();
        t.reply(
            "POST",
            "https://hooks.example.com/a",
            HttpResponse::new(410, ""),
        );
        let s = WebhookSender::new(Arc::new(t.clone()), Arc::new(crate::runtime::TokioRuntime));
        let one = WebhookSettings {
            secondary_url: None,
            ..settings()
        };
        let d = s.deliver(&one, None, &auth()).await;
        assert_eq!(d[0].attempts, 1);
        assert!(!d[0].ok);
    }

    #[tokio::test]
    async fn a_429_is_retried_but_a_3xx_is_not() {
        let url = "https://hooks.example.com/a";
        let one = WebhookSettings {
            secondary_url: None,
            ..settings()
        };
        let send = |replies: &[u16]| {
            let t = MemoryTransport::new();
            for s in replies {
                t.reply("POST", url, HttpResponse::new(*s, ""));
            }
            let one = one.clone();
            async move {
                let d =
                    WebhookSender::new(Arc::new(t.clone()), Arc::new(crate::runtime::TokioRuntime))
                        .deliver(&one, None, &auth())
                        .await;
                (d[0].clone(), t.requests_to(url).len())
            }
        };
        // A 429 that repeats: one attempt and `retries` (2) retries.
        let (d, sends) = send(&[429]).await;
        assert_eq!(
            (d.status, d.attempts, d.ok, sends),
            (Some(429), 3, false, 3)
        );
        // A 429, then a 200.
        let (d, sends) = send(&[429, 200]).await;
        assert_eq!((d.status, d.attempts, d.ok, sends), (Some(200), 2, true, 2));
        // A 500 is retried. A 3xx or other 4xx is not.
        let (d, sends) = send(&[500, 200]).await;
        assert_eq!((d.attempts, d.ok, sends), (2, true, 2));
        for status in [301, 302, 307, 308, 400, 428, 430, 499] {
            let (d, sends) = send(&[status, 200]).await;
            assert_eq!(
                (d.status, d.attempts, d.ok, sends),
                (Some(status), 1, false, 1),
                "{status}"
            );
        }
        // No retries: one send only.
        let t = MemoryTransport::new();
        t.reply("POST", url, HttpResponse::new(429, ""));
        let none = WebhookSettings { retries: 0, ..one };
        let d = WebhookSender::new(Arc::new(t.clone()), Arc::new(crate::runtime::TokioRuntime))
            .deliver(&none, None, &auth())
            .await;
        assert_eq!((d[0].attempts, t.requests_to(url).len()), (1, 1));
    }

    #[tokio::test]
    async fn no_urls_or_turned_off_sends_nothing() {
        let t = MemoryTransport::new();
        let s = WebhookSender::new(Arc::new(t.clone()), Arc::new(crate::runtime::TokioRuntime));
        assert!(
            s.deliver(&WebhookSettings::default(), None, &auth())
                .await
                .is_empty()
        );
        let off = WebhookSettings {
            send_auth: false,
            ..settings()
        };
        assert!(s.deliver(&off, None, &auth()).await.is_empty());
        let unsigned = WebhookSettings {
            signing_secret: None,
            secondary_url: None,
            ..settings()
        };
        t.reply(
            "POST",
            "https://hooks.example.com/a",
            HttpResponse::new(200, ""),
        );
        s.deliver(&unsigned, None, &auth()).await;
        assert_eq!(t.requests()[0].header_value(SIGNATURE_HEADER), None);
    }

    fn forward(unverified: bool, connection: Option<&str>) -> WebhookEvent {
        WebhookEvent::Forward(ForwardEvent {
            provider: "github".into(),
            provider_config_key: "gh".into(),
            connection_id: connection.map(str::to_owned),
            payload: json!({"action": "opened"}),
            unverified,
        })
    }

    #[test]
    fn forward_json_shape() {
        assert_eq!(
            forward(false, Some("c1")).to_json(),
            json!({
                "from": "github",
                "type": "forward",
                "providerConfigKey": "gh",
                "connectionId": "c1",
                "payload": {"action": "opened"}
            })
        );
        assert_eq!(
            forward(true, None).to_json(),
            json!({
                "from": "github",
                "type": "forward",
                "providerConfigKey": "gh",
                "payload": {"action": "opened"},
                "unverified": true
            })
        );
    }

    #[tokio::test]
    async fn forward_events_mark_unverified_and_can_be_turned_off() {
        let t = MemoryTransport::new();
        let url = "https://hooks.example.com/a";
        t.reply("POST", url, HttpResponse::new(200, ""));
        t.reply("POST", url, HttpResponse::new(200, ""));
        let s = WebhookSender::new(Arc::new(t.clone()), Arc::new(crate::runtime::TokioRuntime));
        let one = WebhookSettings {
            secondary_url: None,
            ..settings()
        };
        s.deliver(&one, None, &forward(true, Some("c1"))).await;
        s.deliver(&one, None, &forward(false, Some("c1"))).await;
        let sent = t.requests_to(url);
        assert_eq!(sent[0].header_value(UNVERIFIED_HEADER), Some("true"));
        assert_eq!(sent[0].header_value(NANGO_UNVERIFIED_HEADER), Some("true"));
        assert!(sent[0].header_value(SIGNATURE_HEADER).is_some());
        assert_eq!(sent[1].header_value(UNVERIFIED_HEADER), None);
        let off = WebhookSettings {
            send_forward: false,
            ..one
        };
        assert!(
            s.deliver(&off, None, &forward(false, None))
                .await
                .is_empty()
        );
    }

    proptest::proptest! {
        /// The forward body is the canonical text of `to_json`: the same
        /// bytes, so the signature of the event does not change.
        #[test]
        fn forward_body_is_the_canonical_text_of_to_json(
            payload in crate::records::tests::any_json(),
            provider in "[a-z\"\\\\\x00-\x1f\u{e9}]{0,8}",
            key in "[a-z\"\\\\\x00-\x1f\u{e9}]{0,8}",
            connection_id in proptest::option::of("[a-z\"\\\\\x00-\x1f\u{e9}]{0,8}"),
            unverified in proptest::prelude::any::<bool>(),
        ) {
            let event = WebhookEvent::Forward(ForwardEvent {
                provider,
                provider_config_key: key,
                connection_id,
                payload,
                unverified,
            });
            proptest::prop_assert_eq!(
                event.body(),
                crate::records::canonical_json(&event.to_json()).into_bytes()
            );
        }
    }
}
