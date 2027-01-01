//! Revocation signals: a receiver of the Shared Signals Framework, SSF
//! 1.0 (ADR 0044).
//!
//! An identity provider pushes Security Event Tokens (RFC 8417) to
//! `POST /ssf/{env}/push` (RFC 8935). The environment lists the
//! transmitters that it trusts. When any CAEP or RISC event of a SET says
//! that the session or the account of a person ended, San Mateo revokes
//! each live grant of that end user. The grants narrowed from them end too, and an
//! MCP grant sign-in of that end user cannot refresh, also when its
//! current grant was expired before the event.
//!
//! [`crate::policy::set_check`] decides the checks of each SET. A SET has
//! no `exp`, so San Mateo refuses one older than [`MAX_SET_AGE_MS`] and
//! keeps each used `jti` for that time. A replay is accepted and does
//! nothing.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::SanMateo;
use super::id_jag::key_source_fault;
use super::transmitter::GrantEnd;
use crate::error::{Error, Result};
use crate::jwt::Jwt;
use crate::policy::{
    SET_ACCEPT, SET_MALFORMED, SET_NOT_YET_VALID, SET_TOO_OLD, SET_UNTRUSTED, SET_WRONG_AUDIENCE,
    set_check,
};
use crate::secret::Secret;

/// The `typ` header of a SET (SSF 1.0, section 4.1.1).
pub const SET_TYP: &str = "secevent+jwt";
/// The media type of a pushed SET (RFC 8935).
pub const SET_MEDIA_TYPE: &str = "application/secevent+jwt";
/// The oldest SET that San Mateo accepts, from its `iat`: 1 day.
pub const MAX_SET_AGE_MS: u64 = 24 * 60 * 60 * 1000;
/// The clock skew for `iat`: 60 seconds.
pub const SET_SKEW_MS: u64 = 60 * 1000;
/// The longest end user id that a subject can give.
const MAX_END_USER_CHARS: usize = 255;

/// CAEP: the session of the person ended.
pub const CAEP_SESSION_REVOKED: &str =
    "https://schemas.openid.net/secevent/caep/event-type/session-revoked";
/// CAEP: a credential of the person changed. Only `revoke` and `delete`
/// revoke grants.
pub const CAEP_CREDENTIAL_CHANGE: &str =
    "https://schemas.openid.net/secevent/caep/event-type/credential-change";
/// RISC: the account is disabled.
pub const RISC_ACCOUNT_DISABLED: &str =
    "https://schemas.openid.net/secevent/risc/event-type/account-disabled";
/// RISC: the account is deleted.
pub const RISC_ACCOUNT_PURGED: &str =
    "https://schemas.openid.net/secevent/risc/event-type/account-purged";
/// RISC: a credential of the account is known to an attacker.
pub const RISC_CREDENTIAL_COMPROMISE: &str =
    "https://schemas.openid.net/secevent/risc/event-type/credential-compromise";
/// RISC: each session of the account ended. CAEP `session-revoked`
/// replaces it, and older transmitters still send it.
pub const RISC_SESSIONS_REVOKED: &str =
    "https://schemas.openid.net/secevent/risc/event-type/sessions-revoked";
/// SSF: a verification event. It changes nothing.
pub const SSF_VERIFICATION: &str =
    "https://schemas.openid.net/secevent/ssf/event-type/verification";

/// The event types that revoke the grants of their subject.
pub const REVOKING_EVENTS: &[&str] = &[
    CAEP_SESSION_REVOKED,
    CAEP_CREDENTIAL_CHANGE,
    RISC_ACCOUNT_DISABLED,
    RISC_ACCOUNT_PURGED,
    RISC_CREDENTIAL_COMPROMISE,
    RISC_SESSIONS_REVOKED,
];

/// The subject identifier format (RFC 9493) that names an end user.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SignalSubject {
    /// `iss_sub`: the `sub` of the person at an issuer. The `iss` must be
    /// the subject issuer of the transmitter.
    #[default]
    IssSub,
    /// `email`.
    Email,
    /// `opaque`: an id that the transmitter and the app agree on.
    Opaque,
}

impl SignalSubject {
    const fn format(self) -> &'static str {
        match self {
            Self::IssSub => "iss_sub",
            Self::Email => "email",
            Self::Opaque => "opaque",
        }
    }
}

/// A transmitter whose SETs an environment accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignalIssuer {
    /// The exact `iss` of its SETs.
    pub issuer: String,
    /// The `https` URL of its key set. San Mateo fetches it with the SSRF
    /// checks of the proxy.
    pub jwks_uri: Option<String>,
    /// Its key set, inline. Use this or `jwks_uri`.
    pub jwks: Option<Value>,
    /// The `aud` of its SETs. Default: the push URL,
    /// `<server_url>/ssf/<env>/push`.
    pub audience: Option<String>,
    /// The subject format that names an end user.
    pub subject: SignalSubject,
    /// The `iss` of an `iss_sub` subject. Default: `issuer`.
    pub subject_issuer: Option<String>,
    /// The text before the end user id, to keep the end users of two
    /// issuers apart. Use the prefix of the ID-JAG issuer of the same
    /// identity provider. Default empty.
    pub end_user_prefix: String,
    /// The `Authorization` header that each push must have, as the stream
    /// gives it to the transmitter. `None`: the signature alone.
    pub authorization: Option<Secret>,
}

impl SignalIssuer {
    /// A transmitter with no key source. Set `jwks` or `jwks_uri`.
    #[must_use]
    pub fn new(issuer: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into(),
            jwks_uri: None,
            jwks: None,
            audience: None,
            subject: SignalSubject::IssSub,
            subject_issuer: None,
            end_user_prefix: String::new(),
            authorization: None,
        }
    }

    /// Checks the settings.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for an empty issuer or audience, a bad key
    /// source, or an empty `Authorization` value.
    pub fn validate(&self) -> Result<()> {
        let bad = |why: &str| Error::Invalid(format!("signal issuer {}: {why}", self.issuer));
        if self.issuer.trim().is_empty() {
            return Err(Error::Invalid("a signal issuer needs an issuer".to_owned()));
        }
        if let Some(why) = key_source_fault(self.jwks_uri.as_deref(), self.jwks.as_ref()) {
            return Err(bad(why));
        }
        if self
            .audience
            .as_deref()
            .is_some_and(|a| a.trim().is_empty())
        {
            return Err(bad("audience must not be empty"));
        }
        if self
            .subject_issuer
            .as_deref()
            .is_some_and(|a| a.trim().is_empty())
        {
            return Err(bad("subject_issuer must not be empty"));
        }
        if self
            .authorization
            .as_ref()
            .is_some_and(|a| a.expose().trim().is_empty())
        {
            return Err(bad("authorization must not be empty"));
        }
        Ok(())
    }

    /// The end user that a subject identifier names, with the prefix.
    /// `None` when the subject has another format or no usable id.
    fn end_user_of(&self, subject: &Value) -> Option<String> {
        let id = self.subject_id(subject, 0)?;
        if id.is_empty() || id.chars().count() > MAX_END_USER_CHARS {
            return None;
        }
        Some(format!("{}{id}", self.end_user_prefix))
    }

    fn subject_id(&self, subject: &Value, depth: u8) -> Option<String> {
        let text = |name: &str| subject.get(name).and_then(Value::as_str);
        match text("format")? {
            // A complex subject names the person in its `user` member.
            "complex" if depth == 0 => self.subject_id(subject.get("user")?, depth + 1),
            "aliases" if depth == 0 => subject
                .get("identifiers")?
                .as_array()?
                .iter()
                .find_map(|s| self.subject_id(s, depth + 1)),
            f if f == self.subject.format() => match self.subject {
                SignalSubject::IssSub => {
                    let iss = self.subject_issuer.as_deref().unwrap_or(&self.issuer);
                    (text("iss")? == iss).then(|| text("sub").map(str::to_owned))?
                }
                SignalSubject::Email => text("email").map(str::to_owned),
                SignalSubject::Opaque => text("id").map(str::to_owned),
            },
            _ => None,
        }
    }
}

/// A refusal of a push, as RFC 8935 section 2.3 gives it:
/// `{"err": ..., "description": ...}` with the HTTP status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignalError {
    /// The HTTP status: 400, 401 or 404.
    pub status: u16,
    /// The error code: `invalid_request`, `invalid_key`, `invalid_issuer`,
    /// `invalid_audience` or `authentication_failed`.
    pub err: &'static str,
    /// The reason, for the operator of the transmitter.
    pub description: String,
}

impl SignalError {
    fn new(status: u16, err: &'static str, description: impl Into<String>) -> Self {
        Self {
            status,
            err,
            description: description.into(),
        }
    }

    fn request(description: impl Into<String>) -> Self {
        Self::new(400, "invalid_request", description)
    }
}

/// What a pushed SET did. Each one gives `202 Accepted`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignalOutcome {
    /// A revoking event: the grants of the end user that were live are
    /// revoked now.
    Revoked {
        /// The event type. With more than one revoking event in the SET,
        /// the first in byte order.
        event: String,
        /// The end user of the subject, with the prefix.
        end_user_id: String,
        /// The grants that this SET revoked.
        grants: u64,
    },
    /// A verification event, and no revoking event. It changes nothing.
    Verified,
    /// Only event types that San Mateo does not act on, a credential change
    /// that is not a `revoke` or a `delete`, or a `session-revoked` for one
    /// session that names no person.
    Ignored {
        /// The event type. With more than one event in the SET, the first
        /// in byte order.
        event: String,
    },
    /// The `jti` came before. The SET changes nothing.
    Replayed,
}

/// The reason of a verdict, for `description`.
const fn verdict_error(verdict: u8) -> (&'static str, &'static str) {
    match verdict {
        SET_UNTRUSTED => (
            "invalid_key",
            "the type, the key or the signature is not valid",
        ),
        SET_WRONG_AUDIENCE => ("invalid_audience", "the audience is not this receiver"),
        SET_MALFORMED => (
            "invalid_request",
            "a SET needs jti, iat and events, and has no sub and no exp",
        ),
        SET_NOT_YET_VALID => ("invalid_request", "the SET is issued in the future"),
        SET_TOO_OLD => ("invalid_request", "the SET is older than one day"),
        _ => ("invalid_request", "the SET is not valid"),
    }
}

/// The SSF rules that a SET keeps, apart from the signature and the times:
/// a `jti`, an `iat`, one event or more, no `sub` and no `exp`.
fn well_formed(jwt: &Jwt) -> bool {
    let events = jwt
        .claim("events")
        .and_then(Value::as_object)
        .is_some_and(|e| !e.is_empty() && e.values().all(Value::is_object));
    events
        && jwt.claim_str("jti").is_some_and(|j| !j.is_empty())
        && jwt.time_ms("iat").is_some()
        && !jwt.has_claim("sub")
        && !jwt.has_claim("exp")
}

/// `true` when the event revokes the grants of its subject.
fn revokes(event: &str, body: &Value) -> bool {
    if event == CAEP_CREDENTIAL_CHANGE {
        return matches!(
            body.get("change_type").and_then(Value::as_str),
            Some("revoke" | "delete")
        );
    }
    REVOKING_EVENTS.contains(&event)
}

/// The events of a SET that revoke grants, in byte order, each with its
/// subject.
///
/// SSF puts the subject in `sub_id`. CAEP and RISC events of older
/// transmitters put it in the event as `subject`.
fn revoking_events<'a>(
    sub_id: Option<&'a Value>,
    events: &'a Map<String, Value>,
) -> Vec<(&'a str, Option<&'a Value>)> {
    events
        .iter()
        .filter(|(event, body)| revokes(event, body))
        .map(|(event, body)| (event.as_str(), sub_id.or_else(|| body.get("subject"))))
        .filter(|(event, subject)| !subject.is_some_and(|s| ends_one_foreign_session(event, s)))
        .collect()
}

/// The one end user whose grants the revoking events of a SET revoke.
///
/// An event that names no end user takes the name from the others: the
/// events of a SET are about one subject (RFC 8417, section 2).
fn end_user_of_events(
    issuer: &SignalIssuer,
    revoking: &[(&str, Option<&Value>)],
) -> std::result::Result<String, SignalError> {
    let named: BTreeSet<String> = revoking
        .iter()
        .filter_map(|(_, subject)| issuer.end_user_of((*subject)?))
        .collect();
    let mut named = named.into_iter();
    match (named.next(), named.next()) {
        (Some(id), None) => Ok(id),
        (Some(_), Some(_)) => Err(SignalError::request(
            "the revoking events name more than one end user: send one SET for each",
        )),
        (None, _) => Err(SignalError::request(format!(
            "the subject names no end user: this receiver reads the {} format",
            issuer.subject.format()
        ))),
    }
}

/// `true` for a CAEP `session-revoked` whose `complex` subject has a
/// `session` and no `user`. It ends one session of the transmitter, and no
/// grant here is that session. A San Mateo transmitter sends it when a
/// grant holder ends its own grant.
fn ends_one_foreign_session(event: &str, subject: &Value) -> bool {
    event == CAEP_SESSION_REVOKED
        && subject.get("format").and_then(Value::as_str) == Some("complex")
        && subject.get("session").is_some_and(Value::is_object)
        && subject.get("user").is_none()
}

impl SanMateo {
    /// The transmitters whose SETs the environment accepts.
    fn signal_issuers(&self, env: &str) -> &[SignalIssuer] {
        self.environment(env)
            .map(|e| e.signal_issuers.as_slice())
            .unwrap_or_default()
    }

    /// `true` when the environment receives security events.
    #[must_use]
    pub fn receives_signals(&self, env: &str) -> bool {
        !self.signal_issuers(env).is_empty()
    }

    /// The push URL of an environment: `<server_url>/ssf/<env>/push`. It
    /// is the default audience of each transmitter.
    #[must_use]
    pub fn signal_push_url(&self, env: &str) -> String {
        format!(
            "{}/ssf/{env}/push",
            self.inner.config.server_url.trim_end_matches('/')
        )
    }

    /// Finds the transmitter of a SET, checks the push `Authorization`
    /// header and runs [`set_check`]. Returns the transmitter, the SET and
    /// the time of the check.
    async fn check_set<'a>(
        &'a self,
        env: &str,
        authorization: Option<&str>,
        set: &str,
    ) -> Result<
        std::result::Result<(&'a SignalIssuer, Jwt, chrono::DateTime<chrono::Utc>), SignalError>,
    > {
        if !self.receives_signals(env) {
            return Ok(Err(SignalError::new(
                404,
                "invalid_request",
                "this environment receives no security events",
            )));
        }
        let Ok(jwt) = Jwt::parse(set.trim()) else {
            return Ok(Err(SignalError::request("the body is not a compact JWS")));
        };
        let Some(issuer) = jwt
            .claim_str("iss")
            .and_then(|iss| self.signal_issuers(env).iter().find(|t| t.issuer == iss))
        else {
            return Ok(Err(SignalError::new(
                400,
                "invalid_issuer",
                "the issuer is not a transmitter of this environment",
            )));
        };
        if let Some(expected) = &issuer.authorization {
            let ok = authorization.is_some_and(|a| {
                crate::crypto::constant_time_eq(a.as_bytes(), expected.expose().as_bytes())
            });
            if !ok {
                return Ok(Err(SignalError::new(
                    401,
                    "authentication_failed",
                    "the Authorization header is missing or wrong",
                )));
            }
        }
        let keys = self
            .issuer_keys(
                issuer.jwks.as_ref(),
                issuer.jwks_uri.as_deref(),
                jwt.header_str("kid"),
            )
            .await;
        let trusted = jwt.header_str("typ") == Some(SET_TYP) && keys.is_ok_and(|k| k.verify(&jwt));
        let audience = issuer
            .audience
            .clone()
            .unwrap_or_else(|| self.signal_push_url(env));
        let now = self.now();
        let iat = jwt.time_ms("iat").unwrap_or(0);
        let verdict = set_check(
            trusted,
            jwt.audience_in(&[audience.as_str()]),
            well_formed(&jwt),
            crate::clock::to_ms(now),
            iat,
            MAX_SET_AGE_MS,
            SET_SKEW_MS,
        );
        if verdict != SET_ACCEPT {
            let (err, why) = verdict_error(verdict);
            return Ok(Err(SignalError::new(400, err, why)));
        }
        Ok(Ok((issuer, jwt, now)))
    }

    /// Takes one pushed SET (`POST /ssf/{env}/push`, RFC 8935).
    /// `authorization` is the `Authorization` header of the push.
    ///
    /// # Errors
    ///
    /// Store errors. A refusal of the SET is the inner error.
    pub async fn receive_signal(
        &self,
        env: &str,
        authorization: Option<&str>,
        set: &str,
    ) -> Result<std::result::Result<SignalOutcome, SignalError>> {
        let (issuer, jwt, now) = match self.check_set(env, authorization, set).await? {
            Ok(checked) => checked,
            Err(e) => return Ok(Err(e)),
        };
        let iat = jwt.time_ms("iat").unwrap_or(0);
        let Some(events) = jwt.claim("events").and_then(Value::as_object) else {
            return Ok(Err(SignalError::request("the SET has no event")));
        };
        // A SET can hold more than one event. The map has them in byte
        // order, so no decision depends on the place of an event.
        let revoking = revoking_events(jwt.claim("sub_id"), events);
        let Some((event, _)) = revoking.first() else {
            if events.contains_key(SSF_VERIFICATION) {
                tracing::info!(env, issuer = %issuer.issuer, "SSF verification event received");
                return Ok(Ok(SignalOutcome::Verified));
            }
            let event = events.keys().next().cloned().unwrap_or_default();
            return Ok(Ok(SignalOutcome::Ignored { event }));
        };
        let end_user_id = match end_user_of_events(issuer, &revoking) {
            Ok(id) => id,
            Err(e) => return Ok(Err(e)),
        };
        let jti = jwt.claim_str("jti").unwrap_or_default();
        let keep_until = iat.saturating_add(MAX_SET_AGE_MS);
        if !self
            .first_use(&["ssf", env, &issuer.issuer, jti], keep_until, now)
            .await?
        {
            return Ok(Ok(SignalOutcome::Replayed));
        }
        let grants = self
            .revoke_end_user_grants(env, &end_user_id, GrantEnd::Signal, now)
            .await?;
        tracing::info!(
            env,
            issuer = %issuer.issuer,
            event = %event,
            grants,
            "a security event revoked the grants of an end user"
        );
        Ok(Ok(SignalOutcome::Revoked {
            event: (*event).to_owned(),
            end_user_id,
            grants,
        }))
    }

    /// Revokes each grant of an end user that is not revoked. Returns the
    /// number of them that were live: not expired. Only those give an
    /// outgoing event, with the reason `why`.
    ///
    /// An expired root grant is revoked too. It can be the current grant of
    /// an MCP sign-in, whose refresh token lives longer. The refresh gives
    /// no new grant only when the current one is revoked (ADR 0044). A
    /// narrowed grant has no refresh token, so an expired one stays as it
    /// is. The live grants are first.
    ///
    /// A decoy stays (ADR 0069): it gives no access, and a sign-out of the
    /// person must not switch the alarm off.
    pub(super) async fn revoke_end_user_grants(
        &self,
        env: &str,
        end_user_id: &str,
        why: GrantEnd,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<u64> {
        let mut revoked = 0;
        let mut events = Vec::new();
        let (live, expired): (Vec<_>, Vec<_>) = self
            .inner
            .store
            .list_end_user_grants(env, end_user_id)
            .await?
            .into_iter()
            .filter(|g| g.revoked_at.is_none() && !g.is_decoy())
            .partition(|g| g.expires_at > now);
        for g in live {
            if self.inner.store.revoke_grant(env, g.id, now).await? {
                revoked += 1;
                events.push(super::transmitter::OutEvent::grant_ended(
                    g.id,
                    &g.end_user_id,
                    why,
                    now,
                ));
            }
        }
        self.emit_signals(env, &events);
        for g in expired.iter().filter(|g| g.parent_id.is_none()) {
            self.inner.store.revoke_grant(env, g.id, now).await?;
        }
        Ok(revoked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn issuer(subject: SignalSubject) -> SignalIssuer {
        let mut t = SignalIssuer::new("https://idp.example.com");
        t.jwks = Some(crate::jwt::testing::SigningKey::p256("k").jwks());
        t.subject = subject;
        t.end_user_prefix = "acme:".to_owned();
        t
    }

    #[test]
    fn each_subject_format_names_an_end_user() {
        let t = issuer(SignalSubject::IssSub);
        let s = json!({"format": "iss_sub", "iss": "https://idp.example.com", "sub": "u1"});
        assert_eq!(t.end_user_of(&s).as_deref(), Some("acme:u1"));
        let other = json!({"format": "iss_sub", "iss": "https://other.example.com", "sub": "u1"});
        assert_eq!(t.end_user_of(&other), None, "another issuer");
        let mut t2 = t.clone();
        t2.subject_issuer = Some("https://other.example.com".to_owned());
        assert_eq!(t2.end_user_of(&other).as_deref(), Some("acme:u1"));
        assert_eq!(t2.end_user_of(&s), None);

        let email = json!({"format": "email", "email": "a@example.com"});
        assert_eq!(t.end_user_of(&email), None, "the wrong format");
        let t = issuer(SignalSubject::Email);
        assert_eq!(t.end_user_of(&email).as_deref(), Some("acme:a@example.com"));

        let t = issuer(SignalSubject::Opaque);
        let opaque = json!({"format": "opaque", "id": "x-1"});
        assert_eq!(t.end_user_of(&opaque).as_deref(), Some("acme:x-1"));
    }

    #[test]
    fn complex_and_alias_subjects_are_read_one_level_deep() {
        let t = issuer(SignalSubject::Email);
        let complex = json!({
            "format": "complex",
            "user": {"format": "email", "email": "a@example.com"},
            "session": {"format": "opaque", "id": "s-1"},
        });
        assert_eq!(
            t.end_user_of(&complex).as_deref(),
            Some("acme:a@example.com")
        );
        let aliases = json!({"format": "aliases", "identifiers": [
            {"format": "opaque", "id": "x"},
            {"format": "email", "email": "b@example.com"},
        ]});
        assert_eq!(
            t.end_user_of(&aliases).as_deref(),
            Some("acme:b@example.com")
        );
        let nested = json!({"format": "complex", "user": complex});
        assert_eq!(t.end_user_of(&nested), None);
        assert_eq!(t.end_user_of(&json!({"format": "complex"})), None);
    }

    #[test]
    fn an_empty_or_long_id_names_no_end_user() {
        let t = issuer(SignalSubject::Opaque);
        assert_eq!(t.end_user_of(&json!({"format": "opaque", "id": ""})), None);
        let long = "x".repeat(256);
        assert_eq!(
            t.end_user_of(&json!({"format": "opaque", "id": long})),
            None
        );
        assert_eq!(t.end_user_of(&json!({"id": "x"})), None, "no format");
        assert_eq!(t.end_user_of(&json!("x")), None);
    }

    #[test]
    fn only_a_revoking_event_revokes() {
        for e in REVOKING_EVENTS {
            if *e != CAEP_CREDENTIAL_CHANGE {
                assert!(revokes(e, &json!({})), "{e}");
            }
        }
        for change in ["revoke", "delete"] {
            assert!(revokes(
                CAEP_CREDENTIAL_CHANGE,
                &json!({"change_type": change})
            ));
        }
        for change in ["create", "update"] {
            assert!(!revokes(
                CAEP_CREDENTIAL_CHANGE,
                &json!({"change_type": change})
            ));
        }
        assert!(!revokes(CAEP_CREDENTIAL_CHANGE, &json!({})));
        assert!(!revokes(SSF_VERIFICATION, &json!({})));
        assert!(!revokes(
            "https://schemas.openid.net/secevent/caep/event-type/session-established",
            &json!({})
        ));
    }

    #[test]
    fn issuer_settings_are_checked() {
        let t = issuer(SignalSubject::IssSub);
        assert!(t.validate().is_ok());
        let mut bad = t.clone();
        bad.issuer = " ".to_owned();
        assert!(bad.validate().is_err());
        let mut bad = t.clone();
        bad.jwks_uri = Some("https://idp.example.com/keys".to_owned());
        assert!(bad.validate().is_err(), "both key sources");
        bad.jwks = None;
        assert!(bad.validate().is_ok());
        bad.jwks_uri = Some("http://idp.example.com/keys".to_owned());
        assert!(bad.validate().is_err(), "http");
        let mut bad = t.clone();
        bad.jwks = Some(json!({"keys": []}));
        assert!(bad.validate().is_err());
        let mut bad = t.clone();
        bad.audience = Some(String::new());
        assert!(bad.validate().is_err());
        let mut bad = t.clone();
        bad.subject_issuer = Some(" ".to_owned());
        assert!(bad.validate().is_err());
        let mut bad = t;
        bad.authorization = Some(Secret::new(""));
        assert!(bad.validate().is_err());
    }

    /// Characterization of the key source rule (clone class "issuer key
    /// source"): the exact message for each bad pair of `jwks_uri` and
    /// `jwks`.
    #[test]
    fn key_source_messages_are_fixed() {
        let set = || Some(crate::jwt::testing::SigningKey::p256("k").jwks());
        let uri = |u: &str| Some(u.to_owned());
        let cases = [
            (uri("https://idp.example.com/keys"), None, None),
            (None, set(), None),
            (
                uri("http://idp.example.com/keys"),
                None,
                Some("jwks_uri must be an https URL"),
            ),
            (
                uri("not a url"),
                None,
                Some("jwks_uri must be an https URL"),
            ),
            (
                None,
                Some(json!({"keys": []})),
                Some("jwks has no RS256 or ES256 signing key"),
            ),
            (
                None,
                Some(json!("text")),
                Some("jwks has no RS256 or ES256 signing key"),
            ),
            (
                uri("https://idp.example.com/keys"),
                set(),
                Some("set jwks_uri or jwks, not both"),
            ),
            (None, None, Some("set jwks_uri or jwks, not both")),
        ];
        for (jwks_uri, jwks, want) in cases {
            let mut t = issuer(SignalSubject::IssSub);
            t.jwks_uri = jwks_uri;
            t.jwks = jwks;
            let got = match t.validate() {
                Ok(()) => None,
                Err(Error::Invalid(m)) => Some(m),
                Err(e) => panic!("not Invalid: {e}"),
            };
            assert_eq!(
                got,
                want.map(|w| format!("signal issuer {}: {w}", t.issuer))
            );
        }
    }

    #[test]
    fn each_verdict_has_an_error() {
        for v in 1..=5 {
            let (err, why) = verdict_error(v);
            assert!(!err.is_empty() && !why.is_empty());
        }
        assert_eq!(verdict_error(SET_UNTRUSTED).0, "invalid_key");
        assert_eq!(verdict_error(SET_WRONG_AUDIENCE).0, "invalid_audience");
    }
}
