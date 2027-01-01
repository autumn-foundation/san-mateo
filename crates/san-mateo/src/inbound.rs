//! Checks of inbound provider webhooks. Pure functions: no I/O.
//!
//! [`crate::policy::webhook_check`] makes the accept decision. This module
//! gives it its inputs: is a signature present, is it valid, is it fresh.

use std::collections::BTreeMap;

use base64::Engine as _;
use serde_json::Value;

use crate::provider::{
    SignatureAlgorithm, SignatureEncoding, TimestampFormat, WebhookAccessEnded, WebhookChallenge,
    WebhookEventType, WebhookRoute, WebhookSharedSecret, WebhookSignature,
};

/// The default largest age of a signed webhook, in seconds.
pub const DEFAULT_TOLERANCE_SECS: u64 = 300;

/// The header with the shared secret of a connection.
pub const SHARED_SECRET_HEADER: &str = "x-san-mateo-webhook-secret";
/// The Nango-compatible header with the shared secret of a connection.
pub const NANGO_SHARED_SECRET_HEADER: &str = "x-nango-webhook-secret";
/// The query parameter with the shared secret of a connection.
pub const SHARED_SECRET_QUERY: &str = "nangoWebhookSecret";
/// The connection metadata key with the shared secret.
pub const SHARED_SECRET_METADATA: &str = "webhookSecret";

/// An inbound webhook request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InboundRequest {
    /// Headers. The keys are lowercase.
    pub headers: BTreeMap<String, String>,
    /// Query parameters.
    pub query: BTreeMap<String, String>,
    /// The raw body.
    pub body: Vec<u8>,
}

impl InboundRequest {
    /// Returns a header value. The name is not case-sensitive.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    /// Returns a query parameter.
    #[must_use]
    pub fn query(&self, name: &str) -> Option<&str> {
        self.query.get(name).map(String::as_str)
    }
}

/// The inputs of [`crate::policy::webhook_check`] for one secret.
#[allow(clippy::struct_excessive_bools)] // One field for each policy input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignatureFacts {
    /// A secret is set.
    pub secret_set: bool,
    /// The request has a signature.
    pub signature_present: bool,
    /// The signature matches.
    pub signature_valid: bool,
    /// The send time is in the tolerance, or the provider sends no time.
    pub fresh: bool,
}

/// Returns the bytes that the provider signs. `${body}` is the raw body,
/// `${header.NAME}` is a header value and `${timestamp}` is `time`. Returns
/// `None` when a value is missing or the template is not closed.
#[must_use]
pub fn signed_bytes(
    template: &str,
    request: &InboundRequest,
    time: Option<&str>,
) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(request.body.len() + template.len());
    let mut rest = template;
    while let Some(at) = rest.find("${") {
        out.extend_from_slice(&rest.as_bytes()[..at]);
        let after = &rest[at + 2..];
        let end = after.find('}')?;
        let name = &after[..end];
        if name == "body" {
            out.extend_from_slice(&request.body);
        } else if name == "timestamp" {
            out.extend_from_slice(time?.as_bytes());
        } else {
            let h = name.strip_prefix("header.")?;
            out.extend_from_slice(request.header(h)?.as_bytes());
        }
        rest = &after[end + 1..];
    }
    out.extend_from_slice(rest.as_bytes());
    Some(out)
}

fn decode_signature(sig: &WebhookSignature, raw: &str) -> Option<Vec<u8>> {
    let raw = raw.trim();
    let text = match sig.prefix.as_deref().filter(|p| !p.is_empty()) {
        Some(p) => raw.strip_prefix(p)?,
        None => raw,
    };
    match sig.encoding {
        SignatureEncoding::Hex => hex::decode(text).ok(),
        SignatureEncoding::Base64 => base64::engine::general_purpose::STANDARD.decode(text).ok(),
    }
}

/// Returns the values of `key` in a header list such as `t=1,v1=ab,v1=cd`.
fn list_values<'a>(header: &'a str, key: &'a str) -> impl Iterator<Item = &'a str> {
    header
        .split(',')
        .filter_map(|part| part.split_once('='))
        .filter(move |(k, _)| k.trim() == key)
        .map(|(_, v)| v.trim())
}

/// Returns `true` when the config tells where the send time is.
const fn is_timed(sig: &WebhookSignature) -> bool {
    sig.timestamp_key.is_some() || sig.timestamp_header.is_some() || sig.timestamp_pointer.is_some()
}

/// Returns the send time as the provider wrote it. `None` when the config or
/// the request has none.
fn send_time(
    sig: &WebhookSignature,
    given: &str,
    request: &InboundRequest,
    payload: &Value,
) -> Option<String> {
    if let Some(key) = &sig.timestamp_key {
        return list_values(given, key).next().map(str::to_owned);
    }
    if let Some(header) = &sig.timestamp_header {
        return request.header(header).map(str::to_owned);
    }
    payload
        .pointer(sig.timestamp_pointer.as_deref()?)
        .and_then(scalar_text)
}

/// Returns a send time in Unix milliseconds.
fn time_ms(format: TimestampFormat, text: &str) -> Option<u64> {
    let text = text.trim();
    match format {
        TimestampFormat::Seconds => text.parse().ok().map(crate::policy::secs_to_ms),
        TimestampFormat::Milliseconds => text.parse().ok(),
        TimestampFormat::Rfc3339 => chrono::DateTime::parse_from_rfc3339(text)
            .ok()
            .and_then(|t| u64::try_from(t.timestamp_millis()).ok()),
    }
}

fn verifies(algorithm: SignatureAlgorithm, secret: &str, data: &[u8], given: &[u8]) -> bool {
    match algorithm {
        SignatureAlgorithm::HmacSha256 => crate::crypto::constant_time_eq(
            &crate::webhook::hmac_sha256(secret.as_bytes(), data),
            given,
        ),
        SignatureAlgorithm::Ed25519 => hex::decode(secret.trim())
            .is_ok_and(|public| crate::sig::ed25519_verify(&public, data, given)),
    }
}

/// Returns the facts of a signature check. `secret` is the webhook secret:
/// an HMAC key or an Ed25519 public key. An empty secret is not set.
/// `payload` is the body as JSON.
#[must_use]
pub fn signature_facts(
    sig: &WebhookSignature,
    secret: Option<&str>,
    request: &InboundRequest,
    payload: &Value,
    now_ms: u64,
) -> SignatureFacts {
    let secret = secret.filter(|s| !s.is_empty());
    let given = request.header(&sig.header);
    let mut facts = SignatureFacts {
        secret_set: secret.is_some(),
        signature_present: given.is_some_and(|g| !g.trim().is_empty()),
        signature_valid: false,
        fresh: true,
    };
    let (Some(secret), Some(given)) = (secret, given) else {
        return facts;
    };
    // The signed time and the time of the age check are one value. Else a
    // header with two times can pass each check with a different one.
    let time = send_time(sig, given, request, payload);
    let template = sig.signed.as_deref().unwrap_or("${body}");
    if let Some(data) = signed_bytes(template, request, time.as_deref()) {
        let valid = |raw: &str| {
            decode_signature(sig, raw)
                .is_some_and(|given| verifies(sig.algorithm, secret, &data, &given))
        };
        facts.signature_valid = sig
            .signature_key
            .as_ref()
            .map_or_else(|| valid(given), |key| list_values(given, key).any(valid));
    }
    if is_timed(sig) {
        let tolerance = sig.tolerance_secs.unwrap_or(DEFAULT_TOLERANCE_SECS);
        facts.fresh = time
            .and_then(|t| time_ms(sig.timestamp_format, &t))
            .is_some_and(|at| {
                crate::policy::webhook_fresh(now_ms, at, crate::policy::secs_to_ms(tolerance))
            });
    }
    facts
}

/// Returns the secrets at a JSON pointer: one entry for each item of the
/// `*` array, `None` for an item with no secret. Empty when the body has no
/// such place.
fn body_secrets<'a>(pointer: &str, payload: &'a Value) -> Vec<Option<&'a str>> {
    let text = |v: Option<&'a Value>| v.and_then(Value::as_str).filter(|s| !s.is_empty());
    match pointer.split_once("/*") {
        Some((array, rest)) => payload
            .pointer(array)
            .and_then(Value::as_array)
            .map(|items| items.iter().map(|i| text(i.pointer(rest))).collect())
            .unwrap_or_default(),
        None => text(payload.pointer(pointer))
            .map(|s| vec![Some(s)])
            .unwrap_or_default(),
    }
}

/// Returns the facts of a shared-secret check.
///
/// `secret` is the `webhookSecret` of the connection metadata. The request sends the secret
/// where `config` says, else in a San Mateo header or in the query.
/// `payload` is the body as JSON.
#[must_use]
pub fn shared_secret_facts(
    config: Option<&WebhookSharedSecret>,
    secret: Option<&str>,
    request: &InboundRequest,
    payload: &Value,
) -> SignatureFacts {
    let secret = secret.filter(|s| !s.is_empty());
    let mut given: Vec<Option<&str>> = config
        .and_then(|c| c.header.as_deref())
        .and_then(|h| request.header(h))
        .filter(|g| !g.is_empty())
        .map(|g| vec![Some(g)])
        .or_else(|| {
            config
                .and_then(|c| c.pointer.as_deref())
                .map(|p| body_secrets(p, payload))
        })
        .unwrap_or_default();
    if given.iter().all(Option::is_none) {
        given = request
            .header(SHARED_SECRET_HEADER)
            .or_else(|| request.header(NANGO_SHARED_SECRET_HEADER))
            .or_else(|| request.query(SHARED_SECRET_QUERY))
            .filter(|g| !g.is_empty())
            .map(|g| vec![Some(g)])
            .unwrap_or_default();
    }
    SignatureFacts {
        secret_set: secret.is_some(),
        signature_present: !given.is_empty(),
        signature_valid: secret.is_some_and(|s| {
            !given.is_empty()
                && given.iter().all(|g| {
                    g.is_some_and(|g| crate::crypto::constant_time_eq(s.as_bytes(), g.as_bytes()))
                })
        }),
        fresh: true,
    }
}

/// Returns the text of a JSON scalar: a string or a number.
#[must_use]
pub fn scalar_text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Returns the reply to a URL check, or `None` when the request is not a
/// check. An empty reply is a 204 with no body.
#[must_use]
pub fn challenge_reply(
    challenge: &WebhookChallenge,
    request: &InboundRequest,
    body: &Value,
) -> Option<String> {
    if let Some(value) = challenge.query.as_deref().and_then(|q| request.query(q)) {
        return Some(value.to_owned());
    }
    let marker = body
        .pointer(challenge.pointer.as_deref()?)
        .and_then(scalar_text)?;
    if Some(marker) != challenge.equals {
        return None;
    }
    challenge.reply.as_deref().map_or_else(
        || Some(String::new()),
        |reply| body.pointer(reply).and_then(scalar_text),
    )
}

/// Returns the event type of a webhook.
#[must_use]
pub fn event_type(
    config: Option<&WebhookEventType>,
    request: &InboundRequest,
    body: &Value,
) -> Option<String> {
    let config = config?;
    config
        .header
        .as_deref()
        .and_then(|h| request.header(h))
        .map(str::to_owned)
        .or_else(|| {
            config
                .pointer
                .as_deref()
                .and_then(|p| body.pointer(p))
                .and_then(scalar_text)
        })
}

/// Returns the first routing rule that has a value in the body, with the
/// value.
#[must_use]
pub fn routed_account<'a>(
    routing: &'a [WebhookRoute],
    body: &Value,
) -> Option<(&'a WebhookRoute, String)> {
    routing.iter().find_map(|route| {
        let value = body.pointer(&route.pointer).and_then(scalar_text)?;
        Some((route, value))
    })
}

/// Returns the first rule that says that this webhook tells of the end of
/// an access. A rule with only one of `pointer` and `equals` never matches.
#[must_use]
pub fn access_ended<'a>(
    rules: &'a [WebhookAccessEnded],
    event: Option<&str>,
    body: &Value,
) -> Option<&'a WebhookAccessEnded> {
    rules.iter().find(|rule| {
        event == Some(rule.event.as_str())
            && match (&rule.pointer, &rule.equals) {
                (None, None) => true,
                (Some(pointer), Some(equals)) => {
                    body.pointer(pointer).and_then(scalar_text).as_ref() == Some(equals)
                }
                _ => false,
            }
    })
}

/// Returns the event time of a webhook that [`access_ended`] matched, in
/// Unix milliseconds.
#[must_use]
pub fn access_ended_ms(rule: &WebhookAccessEnded, body: &Value) -> Option<u64> {
    let text = body
        .pointer(rule.time_pointer.as_deref()?)
        .and_then(scalar_text)?;
    time_ms(rule.time_format, &text)
}

/// Returns `true` when a handler with `subscriptions` takes `event`. `*`
/// takes all events, also events with no type.
#[must_use]
pub fn subscribed(subscriptions: &[String], event: Option<&str>) -> bool {
    subscriptions
        .iter()
        .any(|s| s == "*" || Some(s.as_str()) == event)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::LazyLock;

    /// Secrets made at run time. `CodeQL` (`rust/hard-coded-cryptographic-value`)
    /// reports a key in the source, also in a test.
    fn random_secret() -> String {
        rand::random::<u128>().to_string()
    }

    static S3CRET: LazyLock<String> = LazyLock::new(random_secret);
    static SK: LazyLock<String> = LazyLock::new(random_secret);
    use crate::policy::{WebhookCheck, webhook_check};
    use serde_json::json;

    fn req(headers: &[(&str, &str)], body: &str) -> InboundRequest {
        InboundRequest {
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), (*v).to_owned()))
                .collect(),
            query: BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    fn github() -> WebhookSignature {
        WebhookSignature {
            header: "x-hub-signature-256".into(),
            prefix: Some("sha256=".into()),
            encoding: SignatureEncoding::Hex,
            ..WebhookSignature::default()
        }
    }

    fn slack() -> WebhookSignature {
        WebhookSignature {
            header: "x-slack-signature".into(),
            prefix: Some("v0=".into()),
            encoding: SignatureEncoding::Hex,
            signed: Some("v0:${header.x-slack-request-timestamp}:${body}".into()),
            timestamp_header: Some("x-slack-request-timestamp".into()),
            tolerance_secs: Some(300),
            ..WebhookSignature::default()
        }
    }

    /// The facts of a request whose config reads no body value.
    fn hmac(
        sig: &WebhookSignature,
        secret: Option<&str>,
        request: &InboundRequest,
        now_ms: u64,
    ) -> SignatureFacts {
        signature_facts(sig, secret, request, &Value::Null, now_ms)
    }

    /// The facts of a provider with no place for the secret of its own.
    fn shared(secret: Option<&str>, request: &InboundRequest) -> SignatureFacts {
        shared_secret_facts(None, secret, request, &Value::Null)
    }

    fn decide(f: SignatureFacts, allow: bool) -> WebhookCheck {
        webhook_check(
            f.secret_set,
            f.signature_present,
            f.signature_valid,
            f.fresh,
            allow,
        )
    }

    #[test]
    fn a_github_signature_verifies() {
        let body = r#"{"action":"opened"}"#;
        let sig = format!(
            "sha256={}",
            crate::webhook::sign(S3CRET.as_str(), body.as_bytes())
        );
        let ok = hmac(
            &github(),
            Some(S3CRET.as_str()),
            &req(&[("X-Hub-Signature-256", &sig)], body),
            0,
        );
        assert_eq!(decide(ok, false), WebhookCheck::Verified);
        // An upper-case digest is the same digest.
        let upper = format!(
            "sha256={}",
            crate::webhook::sign(S3CRET.as_str(), body.as_bytes()).to_uppercase()
        );
        let ok = hmac(
            &github(),
            Some(S3CRET.as_str()),
            &req(&[("x-hub-signature-256", &upper)], body),
            0,
        );
        assert!(ok.signature_valid);
    }

    #[test]
    fn a_bad_signature_is_refused_also_when_unverified_is_allowed() {
        let body = r#"{"action":"opened"}"#;
        let good = crate::webhook::sign(S3CRET.as_str(), body.as_bytes());
        for bad in [
            format!(
                "sha256={}",
                crate::webhook::sign(&random_secret(), body.as_bytes())
            ),
            good.clone(),
            "sha256=zz".to_owned(),
            format!("sha1={good}"),
        ] {
            let f = hmac(
                &github(),
                Some(S3CRET.as_str()),
                &req(&[("x-hub-signature-256", &bad)], body),
                0,
            );
            assert!(f.signature_present && !f.signature_valid, "{bad}");
            assert_eq!(decide(f, true), WebhookCheck::Reject, "{bad}");
        }
        // A changed body fails.
        let sig = format!("sha256={good}");
        let f = hmac(
            &github(),
            Some(S3CRET.as_str()),
            &req(&[("x-hub-signature-256", &sig)], "{}"),
            0,
        );
        assert_eq!(decide(f, true), WebhookCheck::Reject);
    }

    #[test]
    fn no_secret_or_no_signature_is_unverified() {
        let body = "{}";
        let sig = format!(
            "sha256={}",
            crate::webhook::sign(S3CRET.as_str(), body.as_bytes())
        );
        let no_secret = hmac(
            &github(),
            None,
            &req(&[("x-hub-signature-256", &sig)], body),
            0,
        );
        assert!(!no_secret.secret_set);
        assert_eq!(decide(no_secret, false), WebhookCheck::Reject);
        assert_eq!(decide(no_secret, true), WebhookCheck::Unverified);
        let empty_secret = hmac(
            &github(),
            Some(String::new().as_str()),
            &req(&[("x-hub-signature-256", &sig)], body),
            0,
        );
        assert!(!empty_secret.secret_set);
        let no_sig = hmac(&github(), Some(S3CRET.as_str()), &req(&[], body), 0);
        assert!(!no_sig.signature_present);
        assert_eq!(decide(no_sig, true), WebhookCheck::Unverified);
        let blank = hmac(
            &github(),
            Some(S3CRET.as_str()),
            &req(&[("x-hub-signature-256", " ")], body),
            0,
        );
        assert!(!blank.signature_present);
    }

    #[test]
    fn a_slack_signature_checks_the_time() {
        let body = "token=x&team_id=T1";
        let base = format!("v0:1700000000:{body}");
        let sig = format!("v0={}", crate::webhook::sign(&SK, base.as_bytes()));
        let headers = [
            ("x-slack-signature", sig.as_str()),
            ("x-slack-request-timestamp", "1700000000"),
        ];
        let now = 1_700_000_000_000;
        let f = hmac(
            &slack(),
            Some(SK.as_str()),
            &req(&headers, body),
            now + 300_000,
        );
        assert_eq!(decide(f, false), WebhookCheck::Verified);
        let stale = hmac(
            &slack(),
            Some(SK.as_str()),
            &req(&headers, body),
            now + 300_001,
        );
        assert!(stale.signature_valid && !stale.fresh);
        assert_eq!(decide(stale, true), WebhookCheck::Reject);
        // No time header: the signed text is not complete and the time is
        // not known.
        let f = hmac(&slack(), Some(SK.as_str()), &req(&headers[..1], body), now);
        assert!(!f.signature_valid && !f.fresh);
        let junk = [
            ("x-slack-signature", sig.as_str()),
            ("x-slack-request-timestamp", "soon"),
        ];
        assert!(!hmac(&slack(), Some(SK.as_str()), &req(&junk, body), now).fresh);
    }

    #[test]
    fn base64_signatures_verify() {
        let body = "{}";
        let mac = crate::webhook::hmac_sha256(SK.as_bytes(), body.as_bytes());
        let b64 = base64::engine::general_purpose::STANDARD.encode(mac);
        let sig = WebhookSignature {
            header: "x-sig".into(),
            prefix: None,
            encoding: SignatureEncoding::Base64,
            ..WebhookSignature::default()
        };
        assert!(hmac(&sig, Some(SK.as_str()), &req(&[("x-sig", &b64)], body), 0).signature_valid);
        assert!(!hmac(&sig, Some(SK.as_str()), &req(&[("x-sig", "!!")], body), 0).signature_valid);
    }

    #[test]
    fn signed_templates() {
        let r = req(&[("x-t", "9")], "B");
        assert_eq!(signed_bytes("${body}", &r, None).unwrap(), b"B");
        assert_eq!(
            signed_bytes("a:${header.X-T}:${body}!", &r, None).unwrap(),
            b"a:9:B!"
        );
        assert_eq!(signed_bytes("${header.nope}", &r, None), None);
        assert_eq!(signed_bytes("${body", &r, None), None);
        assert_eq!(signed_bytes("${method}", &r, None), None);
        assert_eq!(signed_bytes("plain", &r, None).unwrap(), b"plain");
    }

    #[test]
    fn shared_secrets() {
        let mut r = req(&[("X-Nango-Webhook-Secret", "abc")], "{}");
        assert_eq!(
            decide(shared(Some("abc"), &r), false),
            WebhookCheck::Verified
        );
        assert_eq!(decide(shared(Some("abd"), &r), true), WebhookCheck::Reject);
        assert_eq!(decide(shared(None, &r), true), WebhookCheck::Unverified);
        r.headers.clear();
        r.query.insert(SHARED_SECRET_QUERY.into(), "abc".into());
        assert_eq!(
            decide(shared(Some("abc"), &r), false),
            WebhookCheck::Verified
        );
        r.query.clear();
        assert_eq!(decide(shared(Some("abc"), &r), false), WebhookCheck::Reject);
        assert_eq!(
            decide(shared(Some("abc"), &r), true),
            WebhookCheck::Unverified
        );
    }

    #[test]
    fn challenges_and_event_types() {
        let c = WebhookChallenge {
            query: None,
            pointer: Some("/type".into()),
            equals: Some("url_verification".into()),
            reply: Some("/challenge".into()),
        };
        assert_eq!(
            challenge_reply(
                &c,
                &req(&[], ""),
                &json!({"type": "url_verification", "challenge": "xyz"})
            ),
            Some("xyz".into())
        );
        assert_eq!(
            challenge_reply(
                &c,
                &req(&[], ""),
                &json!({"type": "event_callback", "challenge": "x"})
            ),
            None
        );
        assert_eq!(
            challenge_reply(&c, &req(&[], ""), &json!({"type": "url_verification"})),
            None
        );
        let by_header = WebhookEventType {
            header: Some("x-github-event".into()),
            pointer: Some("/kind".into()),
        };
        let r = req(&[("x-github-event", "push")], "{}");
        assert_eq!(
            event_type(Some(&by_header), &r, &json!({"kind": "k"})),
            Some("push".into())
        );
        assert_eq!(
            event_type(Some(&by_header), &req(&[], "{}"), &json!({"kind": "k"})),
            Some("k".into())
        );
        assert_eq!(event_type(None, &r, &json!({})), None);
        let subs = vec!["push".to_owned()];
        assert!(subscribed(&subs, Some("push")));
        assert!(!subscribed(&subs, Some("issues")));
        assert!(!subscribed(&subs, None));
        assert!(subscribed(&["*".to_owned()], None));
        assert!(!subscribed(&[], Some("push")));
        assert_eq!(scalar_text(&json!(7)), Some("7".into()));
        assert_eq!(scalar_text(&json!(true)), None);
    }

    #[test]
    fn times_parse_in_each_format() {
        use TimestampFormat::{Milliseconds, Rfc3339, Seconds};
        assert_eq!(time_ms(Seconds, " 1700000000 "), Some(1_700_000_000_000));
        assert_eq!(
            time_ms(Milliseconds, "1700000000123"),
            Some(1_700_000_000_123)
        );
        assert_eq!(
            time_ms(Rfc3339, "2023-11-14T22:13:20Z"),
            Some(1_700_000_000_000)
        );
        assert_eq!(
            time_ms(Rfc3339, "2023-11-15T00:13:20.500+02:00"),
            Some(1_700_000_000_500)
        );
        for (format, text) in [
            (Seconds, "-1"),
            (Seconds, "2023-11-14T22:13:20Z"),
            (Milliseconds, "1.5"),
            (Rfc3339, "1700000000"),
            (Rfc3339, "1969-12-31T23:59:59Z"),
        ] {
            assert_eq!(time_ms(format, text), None, "{text}");
        }
        // The largest number does not overflow.
        assert!(time_ms(Seconds, &u64::MAX.to_string()).is_some());
    }

    #[test]
    fn a_secret_that_the_provider_puts_elsewhere() {
        let header = WebhookSharedSecret {
            header: Some("X-Bot-Secret".into()),
            pointer: None,
        };
        let facts = |c: &WebhookSharedSecret, r: &InboundRequest, body: &Value| {
            shared_secret_facts(Some(c), Some(S3CRET.as_str()), r, body)
        };
        let good = req(&[("x-bot-secret", &S3CRET)], "{}");
        assert!(facts(&header, &good, &Value::Null).signature_valid);
        // The San Mateo header still works, but not to hide a wrong value.
        let ours = req(&[(SHARED_SECRET_HEADER, &S3CRET)], "{}");
        assert!(facts(&header, &ours, &Value::Null).signature_valid);
        let both = req(
            &[("x-bot-secret", "wrong"), (SHARED_SECRET_HEADER, &S3CRET)],
            "{}",
        );
        let f = facts(&header, &both, &Value::Null);
        assert_eq!(decide(f, true), WebhookCheck::Reject);

        let one = WebhookSharedSecret {
            header: None,
            pointer: Some("/auth/secret".into()),
        };
        let none = req(&[], "{}");
        let body = json!({"auth": {"secret": S3CRET.as_str()}});
        assert!(facts(&one, &none, &body).signature_valid);
        assert!(!facts(&one, &none, &json!({})).signature_present);
        // An item with no secret next to a good one is never unverified.
        let each = WebhookSharedSecret {
            header: None,
            pointer: Some("/value/*/state".into()),
        };
        let mixed = json!({"value": [{"state": S3CRET.as_str()}, {}]});
        let f = facts(&each, &none, &mixed);
        assert_eq!(decide(f, true), WebhookCheck::Reject);
        let bare = facts(&each, &none, &json!({"value": [{}]}));
        assert_eq!(decide(bare, true), WebhookCheck::Unverified);
    }

    #[test]
    fn a_bad_ed25519_key_or_signature_never_passes() {
        let sig = WebhookSignature {
            header: "x-sig".into(),
            algorithm: SignatureAlgorithm::Ed25519,
            ..WebhookSignature::default()
        };
        let zeros = "00".repeat(64);
        for key in ["not hex", "00", &"ff".repeat(32)] {
            for given in [zeros.as_str(), "00", "zz"] {
                let f = hmac(&sig, Some(key), &req(&[("x-sig", given)], "{}"), 0);
                assert_eq!(decide(f, true), WebhookCheck::Reject);
            }
        }
    }

    #[test]
    fn a_check_by_query_or_with_an_empty_reply() {
        let by_query = WebhookChallenge {
            query: Some("token".into()),
            ..WebhookChallenge::default()
        };
        let mut r = req(&[], "");
        assert_eq!(challenge_reply(&by_query, &r, &Value::Null), None);
        r.query.insert("token".into(), "a b".into());
        assert_eq!(
            challenge_reply(&by_query, &r, &Value::Null),
            Some("a b".into())
        );
        let ping = WebhookChallenge {
            pointer: Some("/type".into()),
            equals: Some("0".into()),
            ..WebhookChallenge::default()
        };
        assert_eq!(
            challenge_reply(&ping, &r, &json!({"type": 0})),
            Some(String::new())
        );
        assert_eq!(challenge_reply(&ping, &r, &json!({"type": 1})), None);
        // With no `equals`, nothing is a check.
        let open = WebhookChallenge {
            pointer: Some("/type".into()),
            ..WebhookChallenge::default()
        };
        assert_eq!(challenge_reply(&open, &r, &json!({"type": 0})), None);
    }
}
