//! Revocation signals out: an SSF transmitter (ADR 0044).
//!
//! An environment with a transmitter signs a Security Event Token (RFC
//! 8417) with its RS256 key when a grant ends early or a connection goes
//! away, and pushes it to each of its streams (RFC 8935). A downstream
//! service that took a grant id or a connection from San Mateo can then
//! drop what it cached.
//!
//! - A grant that the owner revokes, that its holder releases, that a
//!   security event revokes, or that uses its last call gives a CAEP
//!   `session-revoked`. Each live grant narrowed from it gives one too.
//!   The subject is `complex`: `user` is the end user, `session` the
//!   grant.
//! - A deleted connection gives a CAEP `credential-change` with
//!   `change_type` `delete`. `user` is the end user, if the connection has
//!   one, and `application` the integration.
//!
//! An expiry gives no SET: the downstream knows `expires_at`. Delivery is
//! at least once, with retries, in the background.

use chrono::{DateTime, Utc};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use super::SanMateo;
use super::signals::{CAEP_CREDENTIAL_CHANGE, CAEP_SESSION_REVOKED, SET_MEDIA_TYPE, SET_TYP};
use crate::error::{Error, Result};
use crate::policy::GRANT_ALLOW;
use crate::secret::Secret;
use crate::transport::HttpRequest;

/// The push delivery method of SSF (RFC 8935).
pub const PUSH_DELIVERY: &str = "urn:ietf:rfc:8935";
/// The SSF version of the transmitter metadata.
pub const SSF_SPEC_VERSION: &str = "1_0";
/// The event types that the transmitter sends.
pub const TRANSMITTED_EVENTS: &[&str] = &[CAEP_SESSION_REVOKED, CAEP_CREDENTIAL_CHANGE];
/// The retries of one push after a 429, a 5xx or a network error.
pub const SIGNAL_PUSH_RETRIES: u32 = 3;
/// The wait before the first retry, in milliseconds. It doubles.
const SIGNAL_PUSH_BACKOFF_MS: u64 = 500;

/// One receiver of the SETs of an environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignalStream {
    /// The `https` push URL of the receiver.
    pub endpoint_url: String,
    /// The `aud` of each SET. Default: `endpoint_url`.
    pub audience: Option<String>,
    /// The `Authorization` header of each push, as the receiver gives it.
    pub authorization: Option<Secret>,
    /// The event types to send. Empty: each one in
    /// [`TRANSMITTED_EVENTS`].
    pub events: Vec<String>,
}

impl SignalStream {
    /// A stream for each event type, with the endpoint as the audience.
    #[must_use]
    pub fn new(endpoint_url: impl Into<String>) -> Self {
        Self {
            endpoint_url: endpoint_url.into(),
            audience: None,
            authorization: None,
            events: Vec::new(),
        }
    }

    fn wants(&self, event: &str) -> bool {
        self.events.is_empty() || self.events.iter().any(|e| e == event)
    }

    fn audience(&self) -> &str {
        self.audience.as_deref().unwrap_or(&self.endpoint_url)
    }

    fn validate(&self) -> Result<()> {
        let bad = |why: &str| Error::Invalid(format!("signal stream {}: {why}", self.endpoint_url));
        let ok = url::Url::parse(&self.endpoint_url).is_ok_and(|u| {
            u.scheme() == "https"
                && u.host_str().is_some()
                && u.username().is_empty()
                && u.password().is_none()
                && u.fragment().is_none()
        });
        if !ok {
            return Err(bad(
                "endpoint_url must be an https URL with no user and no fragment",
            ));
        }
        if self
            .audience
            .as_deref()
            .is_some_and(|a| a.trim().is_empty())
        {
            return Err(bad("audience must not be empty"));
        }
        if self
            .authorization
            .as_ref()
            .is_some_and(|a| a.expose().trim().is_empty())
        {
            return Err(bad("authorization must not be empty"));
        }
        if let Some(e) = self
            .events
            .iter()
            .find(|e| !TRANSMITTED_EVENTS.contains(&e.as_str()))
        {
            return Err(bad(&format!("San Mateo does not send the event {e}")));
        }
        Ok(())
    }
}

/// The transmitter of an environment: its signing key and its streams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignalTransmitter {
    /// The RS256 private key, as PEM (PKCS#1 or PKCS#8), 2048 to 8192
    /// bits.
    pub signing_key: Secret,
    /// The `kid` of the key in the key set.
    pub key_id: String,
    /// The receivers.
    pub streams: Vec<SignalStream>,
}

impl SignalTransmitter {
    /// A transmitter with no stream yet.
    #[must_use]
    pub fn new(signing_key: impl Into<Secret>, key_id: impl Into<String>) -> Self {
        Self {
            signing_key: signing_key.into(),
            key_id: key_id.into(),
            streams: Vec::new(),
        }
    }

    /// Checks the key, the key id and each stream.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a key that is not an RSA PEM key of 2048 to
    /// 8192 bits, an empty or long key id, a bad stream, or one endpoint
    /// twice.
    pub fn validate(&self) -> Result<()> {
        let bad = |why: &str| Error::Invalid(format!("signal transmitter: {why}"));
        let (n, _) = crate::sig::rs256_public(self.signing_key.expose())
            .map_err(|_| bad("signing_key is not an RSA PEM private key"))?;
        if !(crate::sig::RSA_MIN_BITS / 8..=crate::sig::RSA_MAX_BITS / 8).contains(&n.len()) {
            return Err(bad("signing_key must have 2048 to 8192 bits"));
        }
        if self.key_id.trim().is_empty() || self.key_id.chars().count() > 100 {
            return Err(bad("key_id must be 1 to 100 characters"));
        }
        let mut seen = std::collections::BTreeSet::new();
        for s in &self.streams {
            s.validate()?;
            if !seen.insert(s.endpoint_url.as_str()) {
                return Err(bad("a stream endpoint is listed twice"));
            }
        }
        Ok(())
    }

    /// The public key set: one RS256 key.
    fn jwks(&self) -> Option<Value> {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let (n, e) = crate::sig::rs256_public(self.signing_key.expose()).ok()?;
        Some(json!({"keys": [{
            "kty": "RSA", "use": "sig", "alg": "RS256", "kid": self.key_id,
            "n": b64.encode(n), "e": b64.encode(e),
        }]}))
    }
}

/// Why a grant ended, for its `session-revoked` event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GrantEnd {
    /// The owner revoked it with a key.
    Owner,
    /// Its holder released it (ADR 0040).
    Holder,
    /// A security event of the identity provider revoked it.
    Signal,
    /// It used its last call.
    Exhausted,
}

impl GrantEnd {
    /// The CAEP `initiating_entity` and the `reason_admin` text.
    const fn caep(self) -> (&'static str, &'static str) {
        match self {
            Self::Owner => ("admin", "The owner revoked the grant."),
            Self::Holder => ("user", "The holder released the grant."),
            Self::Signal => (
                "policy",
                "A security event of the identity provider revoked the grant.",
            ),
            Self::Exhausted => ("policy", "The grant used its last call."),
        }
    }

    /// `true` when the SET names the end user as well as the grant. Only
    /// the owner can end a grant for the person. The holder of a grant can
    /// release it or use its last call, and a receiver that reads `user`
    /// revokes each grant of that person. So these ends name only the
    /// grant. A grant that a received SET ended names only the grant too,
    /// so that two environments that send SETs to each other do not loop
    /// (ADR 0044).
    const fn names_end_user(self) -> bool {
        matches!(self, Self::Owner)
    }
}

/// One event to send: its type, its body and its subject.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct OutEvent {
    event: &'static str,
    body: Value,
    sub_id: Value,
}

fn opaque(id: &str) -> Value {
    json!({"format": "opaque", "id": id})
}

impl OutEvent {
    /// A `session-revoked` event for a grant.
    pub(crate) fn grant_ended(
        grant_id: Uuid,
        end_user_id: &str,
        why: GrantEnd,
        at: DateTime<Utc>,
    ) -> Self {
        let (entity, reason) = why.caep();
        let mut sub = Map::new();
        sub.insert("format".to_owned(), json!("complex"));
        if why.names_end_user() {
            sub.insert("user".to_owned(), opaque(end_user_id));
        }
        sub.insert("session".to_owned(), opaque(&grant_id.to_string()));
        Self {
            event: CAEP_SESSION_REVOKED,
            body: json!({
                "event_timestamp": at.timestamp(),
                "initiating_entity": entity,
                "reason_admin": {"en": reason},
            }),
            sub_id: Value::Object(sub),
        }
    }

    /// A `credential-change` event for a deleted connection.
    pub(crate) fn connection_deleted(
        integration: &str,
        connection_id: &str,
        end_user_id: Option<&str>,
        at: DateTime<Utc>,
    ) -> Self {
        let mut sub = Map::new();
        sub.insert("format".to_owned(), json!("complex"));
        if let Some(u) = end_user_id {
            sub.insert("user".to_owned(), opaque(u));
        }
        sub.insert("application".to_owned(), opaque(integration));
        Self {
            event: CAEP_CREDENTIAL_CHANGE,
            body: json!({
                "event_timestamp": at.timestamp(),
                "initiating_entity": "admin",
                "credential_type": "connection",
                "change_type": "delete",
                "friendly_name": connection_id,
                "reason_admin": {"en": "The connection was deleted."},
            }),
            sub_id: Value::Object(sub),
        }
    }
}

impl SanMateo {
    fn transmitter(&self, env: &str) -> Option<&SignalTransmitter> {
        self.environment(env)
            .ok()
            .and_then(|e| e.signal_transmitter.as_ref())
    }

    /// `true` when the environment sends SETs to at least one stream. The
    /// grant paths skip the extra reads of the events without one.
    pub(crate) fn transmits(&self, env: &str) -> bool {
        self.transmitter(env).is_some_and(|t| !t.streams.is_empty())
    }

    /// The `iss` of the SETs of an environment: `<server_url>/ssf/<env>`.
    #[must_use]
    pub fn signal_issuer_url(&self, env: &str) -> String {
        format!(
            "{}/ssf/{env}",
            self.inner.config.server_url.trim_end_matches('/')
        )
    }

    /// The public key set of the transmitter of an environment
    /// (`GET /ssf/{env}/jwks.json`). `None`: the environment has no
    /// transmitter.
    #[must_use]
    pub fn signal_jwks(&self, env: &str) -> Option<Value> {
        self.transmitter(env).and_then(SignalTransmitter::jwks)
    }

    /// The SSF transmitter metadata of an environment
    /// (`GET /.well-known/ssf-configuration/ssf/{env}`, SSF 1.0 section
    /// 7). `None`: the environment has no transmitter.
    #[must_use]
    pub fn ssf_configuration(&self, env: &str) -> Option<Value> {
        self.transmitter(env)?;
        let issuer = self.signal_issuer_url(env);
        Some(json!({
            "spec_version": SSF_SPEC_VERSION,
            "issuer": issuer,
            "jwks_uri": format!("{issuer}/jwks.json"),
            "delivery_methods_supported": [PUSH_DELIVERY],
            "default_subjects": "ALL",
        }))
    }

    /// Signs one SET for one stream.
    fn sign_set(
        &self,
        env: &str,
        t: &SignalTransmitter,
        stream: &SignalStream,
        e: &OutEvent,
        txn: &str,
        now: DateTime<Utc>,
    ) -> Result<String> {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header = json!({"alg": "RS256", "typ": SET_TYP, "kid": t.key_id});
        let claims = json!({
            "iss": self.signal_issuer_url(env),
            "aud": stream.audience(),
            "iat": now.timestamp(),
            "jti": self.inner.entropy.uuid().simple().to_string(),
            "txn": txn,
            "sub_id": e.sub_id,
            "events": {e.event: e.body},
        });
        let input = format!(
            "{}.{}",
            b64.encode(header.to_string()),
            b64.encode(claims.to_string())
        );
        let sig = crate::sig::rs256_sign(t.signing_key.expose(), input.as_bytes())
            .map_err(|_| Error::Internal("the signal signing key does not sign".to_owned()))?;
        Ok(format!("{input}.{}", b64.encode(sig)))
    }

    /// Signs `events` for each stream that wants them, and pushes them in
    /// the background. The events of one call share one `txn`.
    pub(crate) fn emit_signals(&self, env: &str, events: &[OutEvent]) {
        let Some(t) = self.transmitter(env).filter(|t| !t.streams.is_empty()) else {
            return;
        };
        if events.is_empty() {
            return;
        }
        let now = self.now();
        let txn = self.inner.entropy.uuid().simple().to_string();
        let mut pushes = Vec::new();
        for stream in &t.streams {
            for e in events.iter().filter(|e| stream.wants(e.event)) {
                match self.sign_set(env, t, stream, e, &txn, now) {
                    Ok(set) => pushes.push((stream.clone(), set)),
                    Err(err) => {
                        tracing::error!(env, code = err.code(), "a SET was not signed");
                    }
                }
            }
        }
        let san = self.clone();
        self.spawn_tracked(async move {
            for (stream, set) in pushes {
                san.push_set(&stream, set).await;
            }
        });
    }

    /// Pushes one SET, with retries after a 429, a 5xx or a network error.
    async fn push_set(&self, stream: &SignalStream, set: String) {
        let url = &stream.endpoint_url;
        if crate::proxy::check_upstream(url, None, false, &self.inner.config.proxy).is_err() {
            tracing::warn!(url = %crate::transport::redact_query(url), "a signal stream endpoint is not allowed");
            return;
        }
        let mut request = HttpRequest::new("POST", url)
            .header("content-type", SET_MEDIA_TYPE)
            .header("accept", "application/json")
            .header("user-agent", crate::oauth2::USER_AGENT)
            .body(set.into_bytes());
        if let Some(a) = &stream.authorization {
            request = request.header("authorization", a.expose());
        }
        let mut attempts = 0_u32;
        loop {
            attempts += 1;
            let (status, retryable) = match self.inner.transport.send(request.clone()).await {
                Ok(r) => (Some(r.status), r.status == 429 || r.status >= 500),
                Err(_) => (None, true),
            };
            let ok = status.is_some_and(|s| (200..300).contains(&s));
            if ok || !retryable || attempts > SIGNAL_PUSH_RETRIES {
                if !ok {
                    tracing::warn!(url = %crate::transport::redact_query(url), ?status, attempts, "a SET push failed");
                }
                return;
            }
            let wait = crate::policy::backoff_ms(SIGNAL_PUSH_BACKOFF_MS, attempts, 30_000);
            self.inner
                .runtime
                .sleep(std::time::Duration::from_millis(wait))
                .await;
        }
    }

    /// The `session-revoked` events for a grant that ends now, and for
    /// each grant below it that is live in itself. Call it before the
    /// revocation. Empty when the environment sends no SET.
    ///
    /// # Errors
    ///
    /// Store errors.
    pub(crate) async fn grant_end_events(
        &self,
        env: &str,
        id: Uuid,
        why: GrantEnd,
    ) -> Result<Vec<OutEvent>> {
        if !self.transmits(env) {
            return Ok(Vec::new());
        }
        let now = self.now();
        let tree = self.grant_tree(env, id).await?;
        Ok(tree
            .nodes
            .iter()
            .filter(|n| n.grant.id == id || n.standing == GRANT_ALLOW)
            .map(|n| OutEvent::grant_ended(n.grant.id, &n.grant.end_user_id, why, now))
            .collect())
    }

    /// Sends the events of each grant of a chain that the last charge
    /// exhausted. A charge is atomic, so only one charge exhausts a grant.
    ///
    /// # Errors
    ///
    /// Store errors.
    pub(crate) async fn signal_exhausted(&self, env: &str, chain: &[Uuid]) -> Result<()> {
        if !self.transmits(env) {
            return Ok(());
        }
        let mut events = Vec::new();
        for id in chain {
            let Some(g) = self.inner.store.get_grant(env, *id).await? else {
                continue;
            };
            if g.max_uses.is_some_and(|max| g.uses >= max) && g.revoked_at.is_none() {
                events.extend(self.grant_end_events(env, *id, GrantEnd::Exhausted).await?);
            }
        }
        // A grant below another exhausted grant comes twice. Send it once.
        let mut seen = std::collections::HashSet::new();
        events.retain(|e| seen.insert(e.sub_id.to_string()));
        self.emit_signals(env, &events);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEM: &str = include_str!("../../tests/data/test-only-rsa-pkcs8.pem");

    #[test]
    fn only_an_owner_end_names_the_end_user() {
        let id = Uuid::nil();
        for why in [
            GrantEnd::Owner,
            GrantEnd::Holder,
            GrantEnd::Signal,
            GrantEnd::Exhausted,
        ] {
            let e = OutEvent::grant_ended(id, "u1", why, Utc::now());
            assert_eq!(e.sub_id["session"]["id"], id.to_string(), "{why:?}");
            assert_eq!(
                e.sub_id.get("user").is_some(),
                why == GrantEnd::Owner,
                "{why:?}"
            );
        }
    }

    #[test]
    fn a_transmitter_needs_a_good_key_and_good_streams() {
        let mut t = SignalTransmitter::new(PEM, "k1");
        t.streams
            .push(SignalStream::new("https://rp.example.com/ssf"));
        assert!(t.validate().is_ok());
        let mut bad = t.clone();
        bad.signing_key = Secret::new("not a key");
        assert!(bad.validate().is_err());
        let mut bad = t.clone();
        bad.key_id = " ".to_owned();
        assert!(bad.validate().is_err());
        let mut bad = t.clone();
        bad.streams
            .push(SignalStream::new("https://rp.example.com/ssf"));
        assert!(bad.validate().is_err(), "twice");
        for url in [
            "http://rp.example.com/ssf",
            "https://u:p@rp.example.com/ssf",
            "https://rp.example.com/ssf#x",
            "not a url",
        ] {
            let mut bad = t.clone();
            bad.streams[0].endpoint_url = url.to_owned();
            assert!(bad.validate().is_err(), "{url}");
        }
        let mut bad = t.clone();
        bad.streams[0].events = vec!["https://example.com/other".to_owned()];
        assert!(bad.validate().is_err());
        let mut bad = t.clone();
        bad.streams[0].audience = Some(String::new());
        assert!(bad.validate().is_err());
        let mut bad = t;
        bad.streams[0].authorization = Some(Secret::new(" "));
        assert!(bad.validate().is_err());
    }

    #[test]
    fn the_key_set_has_the_public_key_only() {
        let t = SignalTransmitter::new(PEM, "k1");
        let set = t.jwks().unwrap();
        let key = &set["keys"][0];
        assert_eq!(key["kid"], "k1");
        assert_eq!(key["alg"], "RS256");
        assert!(key.get("d").is_none() && key.get("p").is_none());
        let parsed = crate::jwt::Jwks::from_value(&set).unwrap();
        assert!(!parsed.is_empty());
    }

    #[test]
    fn a_stream_with_no_event_list_wants_each_event() {
        let mut s = SignalStream::new("https://rp.example.com/ssf");
        assert!(s.wants(CAEP_SESSION_REVOKED) && s.wants(CAEP_CREDENTIAL_CHANGE));
        assert_eq!(s.audience(), "https://rp.example.com/ssf");
        s.events = vec![CAEP_SESSION_REVOKED.to_owned()];
        s.audience = Some("urn:rp".to_owned());
        assert!(!s.wants(CAEP_CREDENTIAL_CHANGE));
        assert_eq!(s.audience(), "urn:rp");
    }

    #[test]
    fn each_end_has_an_entity_and_a_reason() {
        for why in [
            GrantEnd::Owner,
            GrantEnd::Holder,
            GrantEnd::Signal,
            GrantEnd::Exhausted,
        ] {
            let (entity, reason) = why.caep();
            assert!(["admin", "user", "policy", "system"].contains(&entity));
            assert!(!reason.is_empty());
        }
        let e = OutEvent::connection_deleted("crm", "c1", None, DateTime::<Utc>::MIN_UTC);
        assert!(e.sub_id.get("user").is_none());
        assert_eq!(e.sub_id["application"]["id"], "crm");
    }
}
