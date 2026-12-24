//! Checks of inbound provider webhooks. Pure functions: no I/O.
//!
//! [`crate::policy::webhook_check`] makes the accept decision. This module
//! gives it its inputs: is a signature present, is it valid, is it fresh.

use std::collections::BTreeMap;

use base64::Engine as _;
use serde_json::Value;

use crate::provider::{SignatureEncoding, WebhookChallenge, WebhookEventType, WebhookSignature};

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

/// Returns the bytes that the provider signs. `${body}` is the raw body and
/// `${header.NAME}` is a header value. Returns `None` when a header is
/// missing or the template is not closed.
#[must_use]
pub fn signed_bytes(template: &str, request: &InboundRequest) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(request.body.len() + template.len());
    let mut rest = template;
    while let Some(at) = rest.find("${") {
        out.extend_from_slice(&rest.as_bytes()[..at]);
        let after = &rest[at + 2..];
        let end = after.find('}')?;
        let name = &after[..end];
        if name == "body" {
            out.extend_from_slice(&request.body);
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

/// Returns the facts of an HMAC-SHA256 signature check. `secret` is the
/// webhook secret of the integration. An empty secret is not set.
#[must_use]
pub fn hmac_facts(
    sig: &WebhookSignature,
    secret: Option<&str>,
    request: &InboundRequest,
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
    let template = sig.signed.as_deref().unwrap_or("${body}");
    facts.signature_valid = match (
        signed_bytes(template, request),
        decode_signature(sig, given),
    ) {
        (Some(data), Some(given)) => crate::crypto::constant_time_eq(
            &crate::webhook::hmac_sha256(secret.as_bytes(), &data),
            &given,
        ),
        _ => false,
    };
    if let Some(ts) = &sig.timestamp_header {
        let tolerance = sig.tolerance_secs.unwrap_or(DEFAULT_TOLERANCE_SECS);
        facts.fresh = request
            .header(ts)
            .and_then(|t| t.trim().parse::<u64>().ok())
            .is_some_and(|at| {
                crate::policy::webhook_fresh(
                    now_ms,
                    crate::policy::secs_to_ms(at),
                    crate::policy::secs_to_ms(tolerance),
                )
            });
    }
    facts
}

/// Returns the facts of a shared-secret check. `secret` is the
/// `webhookSecret` of the connection metadata. The request sends the secret
/// in a header or in the query.
#[must_use]
pub fn shared_secret_facts(secret: Option<&str>, request: &InboundRequest) -> SignatureFacts {
    let secret = secret.filter(|s| !s.is_empty());
    let given = request
        .header(SHARED_SECRET_HEADER)
        .or_else(|| request.header(NANGO_SHARED_SECRET_HEADER))
        .or_else(|| request.query(SHARED_SECRET_QUERY))
        .filter(|g| !g.is_empty());
    SignatureFacts {
        secret_set: secret.is_some(),
        signature_present: given.is_some(),
        signature_valid: match (secret, given) {
            (Some(s), Some(g)) => crate::crypto::constant_time_eq(s.as_bytes(), g.as_bytes()),
            _ => false,
        },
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

/// Returns the reply to a URL check, or `None` when the body is not a check.
#[must_use]
pub fn challenge_reply(challenge: &WebhookChallenge, body: &Value) -> Option<String> {
    let marker = body.pointer(&challenge.pointer).and_then(scalar_text)?;
    if marker != challenge.equals {
        return None;
    }
    body.pointer(&challenge.reply).and_then(scalar_text)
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
            signed: None,
            timestamp_header: None,
            tolerance_secs: None,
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
        }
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
        let ok = hmac_facts(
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
        let ok = hmac_facts(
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
            let f = hmac_facts(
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
        let f = hmac_facts(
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
        let no_secret = hmac_facts(
            &github(),
            None,
            &req(&[("x-hub-signature-256", &sig)], body),
            0,
        );
        assert!(!no_secret.secret_set);
        assert_eq!(decide(no_secret, false), WebhookCheck::Reject);
        assert_eq!(decide(no_secret, true), WebhookCheck::Unverified);
        let empty_secret = hmac_facts(
            &github(),
            Some(String::new().as_str()),
            &req(&[("x-hub-signature-256", &sig)], body),
            0,
        );
        assert!(!empty_secret.secret_set);
        let no_sig = hmac_facts(&github(), Some(S3CRET.as_str()), &req(&[], body), 0);
        assert!(!no_sig.signature_present);
        assert_eq!(decide(no_sig, true), WebhookCheck::Unverified);
        let blank = hmac_facts(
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
        let f = hmac_facts(
            &slack(),
            Some(SK.as_str()),
            &req(&headers, body),
            now + 300_000,
        );
        assert_eq!(decide(f, false), WebhookCheck::Verified);
        let stale = hmac_facts(
            &slack(),
            Some(SK.as_str()),
            &req(&headers, body),
            now + 300_001,
        );
        assert!(stale.signature_valid && !stale.fresh);
        assert_eq!(decide(stale, true), WebhookCheck::Reject);
        // No time header: the signed text is not complete and the time is
        // not known.
        let f = hmac_facts(&slack(), Some(SK.as_str()), &req(&headers[..1], body), now);
        assert!(!f.signature_valid && !f.fresh);
        let junk = [
            ("x-slack-signature", sig.as_str()),
            ("x-slack-request-timestamp", "soon"),
        ];
        assert!(!hmac_facts(&slack(), Some(SK.as_str()), &req(&junk, body), now).fresh);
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
            signed: None,
            timestamp_header: None,
            tolerance_secs: None,
        };
        assert!(
            hmac_facts(&sig, Some(SK.as_str()), &req(&[("x-sig", &b64)], body), 0).signature_valid
        );
        assert!(
            !hmac_facts(&sig, Some(SK.as_str()), &req(&[("x-sig", "!!")], body), 0).signature_valid
        );
    }

    #[test]
    fn signed_templates() {
        let r = req(&[("x-t", "9")], "B");
        assert_eq!(signed_bytes("${body}", &r).unwrap(), b"B");
        assert_eq!(
            signed_bytes("a:${header.X-T}:${body}!", &r).unwrap(),
            b"a:9:B!"
        );
        assert_eq!(signed_bytes("${header.nope}", &r), None);
        assert_eq!(signed_bytes("${body", &r), None);
        assert_eq!(signed_bytes("${method}", &r), None);
        assert_eq!(signed_bytes("plain", &r).unwrap(), b"plain");
    }

    #[test]
    fn shared_secrets() {
        let mut r = req(&[("X-Nango-Webhook-Secret", "abc")], "{}");
        assert_eq!(
            decide(shared_secret_facts(Some("abc"), &r), false),
            WebhookCheck::Verified
        );
        assert_eq!(
            decide(shared_secret_facts(Some("abd"), &r), true),
            WebhookCheck::Reject
        );
        assert_eq!(
            decide(shared_secret_facts(None, &r), true),
            WebhookCheck::Unverified
        );
        r.headers.clear();
        r.query.insert(SHARED_SECRET_QUERY.into(), "abc".into());
        assert_eq!(
            decide(shared_secret_facts(Some("abc"), &r), false),
            WebhookCheck::Verified
        );
        r.query.clear();
        assert_eq!(
            decide(shared_secret_facts(Some("abc"), &r), false),
            WebhookCheck::Reject
        );
        assert_eq!(
            decide(shared_secret_facts(Some("abc"), &r), true),
            WebhookCheck::Unverified
        );
    }

    #[test]
    fn challenges_and_event_types() {
        let c = WebhookChallenge {
            pointer: "/type".into(),
            equals: "url_verification".into(),
            reply: "/challenge".into(),
        };
        assert_eq!(
            challenge_reply(&c, &json!({"type": "url_verification", "challenge": "xyz"})),
            Some("xyz".into())
        );
        assert_eq!(
            challenge_reply(&c, &json!({"type": "event_callback", "challenge": "x"})),
            None
        );
        assert_eq!(
            challenge_reply(&c, &json!({"type": "url_verification"})),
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
}
