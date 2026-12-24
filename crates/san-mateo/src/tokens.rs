//! Tokens that San Mateo makes: `TWO_STEP` token requests, signed JWTs
//! (`JWT` mode) and GitHub App JWTs (`APP` mode). Pure functions: the
//! service sends the requests.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, TimeZone, Utc};
use serde_json::{Map, Value, json};

use crate::error::{Error, Result};
use crate::provider::{AuthMode, BodyFormat, Provider, TokenResponse};
use crate::secret::Secret;
use crate::template;
use crate::transport::HttpRequest;

/// The life of a GitHub App JWT: 9 minutes. GitHub allows 10.
pub const APP_JWT_TTL_SECS: i64 = 540;
/// A GitHub App JWT starts 60 seconds in the past, for clock drift.
pub const APP_JWT_SKEW_SECS: i64 = 60;
/// The default life of a `JWT` mode token: 5 minutes.
pub const DEFAULT_JWT_TTL_MS: u64 = 300_000;

fn provider_error(code: &'static str, message: impl Into<String>) -> Error {
    Error::Provider {
        code,
        status: None,
        message: message.into(),
    }
}

fn render_map(
    m: &std::collections::BTreeMap<String, String>,
    vars: &Value,
) -> Result<Vec<(String, String)>> {
    m.iter()
        .map(|(k, v)| Ok((k.clone(), template::render(v, vars)?)))
        .collect()
}

/// Returns the token request of a `TWO_STEP` provider. `vars` has
/// `connectionConfig` and `credentials` (the inputs of the end user).
///
/// The body is `token_params` as JSON, or as a form with
/// `body_format: form`.
///
/// # Errors
///
/// [`Error::Internal`] when the provider has no token URL,
/// [`Error::Template`] for a missing value.
pub fn two_step_request(provider: &Provider, vars: &Value) -> Result<HttpRequest> {
    let url = provider
        .token_url_for(&AuthMode::TwoStep)
        .ok_or_else(|| Error::Internal(format!("provider {} has no token URL", provider.name)))?;
    let url = template::render_url(url, vars)?;
    let params = render_map(&provider.token_params, vars)?;
    let mut req = HttpRequest::new("POST", url)
        .header("accept", "application/json")
        .header("user-agent", crate::oauth2::USER_AGENT);
    req = if provider.body_format == Some(BodyFormat::Form) {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(params.iter())
            .finish();
        req.header("content-type", "application/x-www-form-urlencoded")
            .body(body.into_bytes())
    } else {
        let obj: Map<String, Value> = params.into_iter().map(|(k, v)| (k, json!(v))).collect();
        req.header("content-type", "application/json")
            .body(Value::Object(obj).to_string().into_bytes())
    };
    for (k, v) in render_map(&provider.token_headers, vars)? {
        req = req.header(&k, v);
    }
    Ok(req)
}

/// Reads the token and its expiry from a `TWO_STEP` reply.
///
/// `token_response.token` is the dotted path of the token (default
/// `token`, then `access_token`). `token_expiration` is the path of the
/// expiry. With `token_expiration_strategy: expireAt` it is an instant
/// (RFC 3339 or Unix seconds). Else it is a number of seconds from now.
///
/// # Errors
///
/// [`Error::Provider`] with `token_exchange_failed` when the reply has no
/// token.
pub fn two_step_token(
    provider: &Provider,
    reply: &Value,
    now: DateTime<Utc>,
) -> Result<(Secret, Option<DateTime<Utc>>)> {
    read_token(
        &provider.token_response.clone().unwrap_or_default(),
        reply,
        now,
    )
}

/// Reads a GitHub App installation token reply: `token` and `expires_at`.
///
/// # Errors
///
/// [`Error::Provider`] with `token_exchange_failed` when the reply has no
/// token.
pub fn app_token(reply: &Value, now: DateTime<Utc>) -> Result<(Secret, Option<DateTime<Utc>>)> {
    read_token(
        &TokenResponse {
            token: Some("token".to_owned()),
            token_expiration: Some("expires_at".to_owned()),
            token_expiration_strategy: Some("expireAt".to_owned()),
        },
        reply,
        now,
    )
}

fn read_token(
    cfg: &TokenResponse,
    reply: &Value,
    now: DateTime<Utc>,
) -> Result<(Secret, Option<DateTime<Utc>>)> {
    let paths: Vec<&str> = cfg
        .token
        .as_deref()
        .map_or_else(|| vec!["token", "access_token"], |p| vec![p]);
    let token = paths
        .iter()
        .find_map(|p| template::lookup(reply, p).and_then(Value::as_str))
        .filter(|t| !t.is_empty())
        .ok_or_else(|| provider_error("token_exchange_failed", "the reply has no token"))?;
    let expiry = cfg
        .token_expiration
        .as_deref()
        .and_then(|p| template::lookup(reply, p))
        .and_then(|v| {
            if cfg.token_expiration_strategy.as_deref() == Some("expireAt") {
                instant(v)
            } else {
                seconds(v).map(|s| now + chrono::Duration::seconds(s))
            }
        });
    Ok((Secret::new(token), expiry))
}

fn seconds(v: &Value) -> Option<i64> {
    let f = match v {
        Value::Number(n) => return n.as_i64().or_else(|| n.as_f64().and_then(whole)),
        Value::String(s) => s.trim().parse::<f64>().ok()?,
        _ => return None,
    };
    whole(f)
}

/// The whole part of `f`, when it is a finite number of seconds within
/// 10 000 years.
#[allow(
    clippy::cast_possible_truncation,
    reason = "the range check keeps the value inside i64"
)]
fn whole(f: f64) -> Option<i64> {
    const MAX: f64 = 315_576_000_000.0;
    (f.is_finite() && f.abs() <= MAX).then(|| f.trunc() as i64)
}

fn instant(v: &Value) -> Option<DateTime<Utc>> {
    match v {
        Value::String(s) => DateTime::parse_from_rfc3339(s.trim())
            .ok()
            .map(|t| t.with_timezone(&Utc))
            .or_else(|| seconds(v).and_then(|s| Utc.timestamp_opt(s, 0).single())),
        Value::Number(_) => seconds(v).and_then(|s| Utc.timestamp_opt(s, 0).single()),
        _ => None,
    }
}

/// The JWT algorithms that San Mateo signs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtAlg {
    /// HMAC-SHA256 with a shared secret.
    Hs256,
    /// RSA PKCS#1 v1.5 with SHA-256 and a PEM private key.
    Rs256,
}

impl JwtAlg {
    const fn name(self) -> &'static str {
        match self {
            Self::Hs256 => "HS256",
            Self::Rs256 => "RS256",
        }
    }
}

/// Signs `header.payload` and returns the compact JWT.
///
/// # Errors
///
/// [`Error::Invalid`] for a key that cannot sign.
pub fn sign_jwt(
    alg: JwtAlg,
    key: &str,
    header: &Map<String, Value>,
    payload: &Value,
) -> Result<String> {
    let mut header = header.clone();
    header.insert("alg".to_owned(), json!(alg.name()));
    header
        .entry("typ".to_owned())
        .or_insert_with(|| json!("JWT"));
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(Value::Object(header).to_string()),
        URL_SAFE_NO_PAD.encode(payload.to_string())
    );
    let signature = match alg {
        JwtAlg::Hs256 => crate::webhook::hmac_sha256(key.as_bytes(), input.as_bytes()).to_vec(),
        JwtAlg::Rs256 => rs256(key, input.as_bytes())?,
    };
    Ok(format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature)))
}

/// Signs `message` with RSA PKCS#1 v1.5 and SHA-256. The key is a PEM
/// private key: PKCS#1 (`RSA PRIVATE KEY`) or PKCS#8 (`PRIVATE KEY`).
fn rs256(pem: &str, message: &[u8]) -> Result<Vec<u8>> {
    crate::sig::rs256_sign(pem, message)
        .map_err(|_| Error::Invalid("the private key is not a valid RSA PEM key".to_owned()))
}

/// Returns the token of a `JWT` provider and its expiry.
///
/// The provider `token` block gives the signing key template (default
/// `${credentials.privateKey}`), the header and payload templates and the
/// life (`expires_in_ms`, default 5 minutes). `signature.protocol: RSA`
/// (or `alg: RS256`) signs with RS256. Else HS256. San Mateo adds `iat` and
/// `exp`.
///
/// # Errors
///
/// [`Error::Template`] for a missing value, [`Error::Invalid`] for a bad
/// key.
pub fn jwt_token(
    provider: &Provider,
    vars: &Value,
    now: DateTime<Utc>,
) -> Result<(Secret, DateTime<Utc>)> {
    let cfg = provider.token.clone().unwrap_or_default();
    let key = template::render(
        cfg.signing_key
            .as_deref()
            .unwrap_or("${credentials.privateKey}"),
        vars,
    )?;
    let header: Map<String, Value> = render_map(&cfg.header, vars)?
        .into_iter()
        .map(|(k, v)| (k, json!(v)))
        .collect();
    let rsa = header.get("alg").and_then(Value::as_str) == Some("RS256")
        || provider
            .signature
            .as_ref()
            .is_some_and(|s| s.protocol.eq_ignore_ascii_case("RSA"));
    let alg = if rsa { JwtAlg::Rs256 } else { JwtAlg::Hs256 };
    let ttl_ms = cfg.expires_in_ms.unwrap_or(DEFAULT_JWT_TTL_MS);
    let exp = now + chrono::Duration::milliseconds(i64::try_from(ttl_ms).unwrap_or(i64::MAX / 4));
    let mut payload: Map<String, Value> = render_map(&cfg.payload, vars)?
        .into_iter()
        .map(|(k, v)| (k, json!(v)))
        .collect();
    payload.insert("iat".to_owned(), json!(now.timestamp()));
    payload.insert("exp".to_owned(), json!(exp.timestamp()));
    let token = sign_jwt(alg, &key, &header, &Value::Object(payload))?;
    Ok((Secret::new(token), exp))
}

/// Returns the JWT that authenticates a GitHub App: RS256, `iss` = the app
/// id, `iat` 60 seconds in the past, `exp` 9 minutes ahead.
///
/// # Errors
///
/// [`Error::Invalid`] for a bad key.
pub fn github_app_jwt(app_id: &str, private_key_pem: &str, now: DateTime<Utc>) -> Result<String> {
    let payload = json!({
        "iat": now.timestamp() - APP_JWT_SKEW_SECS,
        "exp": now.timestamp() + APP_JWT_TTL_SECS,
        "iss": app_id,
    });
    sign_jwt(JwtAlg::Rs256, private_key_pem, &Map::new(), &payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::Catalog;

    use std::sync::LazyLock;

    // The keys and secrets come at run time. CodeQL
    // (`rust/hard-coded-cryptographic-value`) reports a key in the source,
    // also in a test.
    static PKCS1: LazyLock<String> =
        LazyLock::new(|| crate::test_data::text("test-only-rsa-pkcs1.pem"));
    static PKCS8: LazyLock<String> =
        LazyLock::new(|| crate::test_data::text("test-only-rsa-pkcs8.pem"));

    fn random_secret() -> String {
        rand::random::<u128>().to_string()
    }

    fn decode(part: &str) -> Value {
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
    }

    fn now() -> DateTime<Utc> {
        Utc.timestamp_opt(1_700_000_000, 0).unwrap()
    }

    const CATALOG: &str = r"
two:
    auth_mode: TWO_STEP
    token_url: https://${connectionConfig.instance}.example.com/api/token
    token_headers:
        authorization: Basic ${base64(${credentials.username}:${credentials.password})}
    token_params:
        scope: all
    token_response:
        token: data.token
        token_expiration: data.expires
        token_expiration_strategy: expireAt
form:
    auth_mode: TWO_STEP
    token_url: https://form.example.com/token
    body_format: form
    token_params:
        user: ${credentials.username}
jwt-hmac:
    auth_mode: JWT
    signature:
        protocol: HMAC
    token:
        signing_key: ${credentials.privateKey.secret}
        expires_in_ms: 300000
        header:
            kid: ${credentials.privateKey.id}
        payload:
            aud: /admin/
jwt-rsa:
    auth_mode: JWT
    signature:
        protocol: RSA
    token:
        signing_key: ${credentials.privateKey}
        payload:
            iss: ${credentials.issuer}
";

    #[test]
    fn rs256_matches_openssl_for_both_pem_forms() {
        // `printf hello | openssl dgst -sha256 -sign <key>`, base64url.
        let want = "IeW2DMbou9KxFB4zj5JNVo2hDjYTLsPm3YcUzpElwigckNt77l2vtbIBWkJz94JnqF2xvSS4BWxyS7ZjFN35N1-mzqVpCHLsND1qK5sM21HB1T0K47lR2owDhjmFmZi6Xsrj-MadVQp1vt-XRcABSSbIQNle0lQhVPfqXLZez9pPmXcxwzm77aB-4bbrXok2_tSiE3s40wI56rB_69DxeT1wBne-QyypacH_zLd_J9a6xGtP0UAMljIjkc7YWR_EgwrM-PM-1LHxaBBnXyPUawUuAUmlgbECj1IKN1qBQ8OO3SzADjTQZutHCHpKsBc-WiQpmYJKIgJjlZUNjdYXGA";
        for pem in [PKCS1.as_str(), PKCS8.as_str()] {
            assert_eq!(URL_SAFE_NO_PAD.encode(rs256(pem, b"hello").unwrap()), want);
        }
        assert!(rs256("not a key", b"x").is_err());
    }

    #[test]
    fn hs256_matches_rfc_7515_shape() {
        let k = random_secret();
        let t = sign_jwt(JwtAlg::Hs256, &k, &Map::new(), &json!({"a": 1})).unwrap();
        let parts: Vec<&str> = t.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(decode(parts[0]), json!({"alg": "HS256", "typ": "JWT"}));
        assert_eq!(decode(parts[1]), json!({"a": 1}));
        let mac = crate::webhook::hmac_sha256(
            k.as_bytes(),
            format!("{}.{}", parts[0], parts[1]).as_bytes(),
        );
        assert_eq!(URL_SAFE_NO_PAD.decode(parts[2]).unwrap(), mac);
    }

    #[test]
    fn github_app_jwts() {
        let t = github_app_jwt("123", PKCS1.as_str(), now()).unwrap();
        let parts: Vec<&str> = t.split('.').collect();
        assert_eq!(decode(parts[0])["alg"], "RS256");
        assert_eq!(
            decode(parts[1]),
            json!({"iss": "123", "iat": 1_699_999_940, "exp": 1_700_000_540})
        );
        assert!(github_app_jwt("123", &random_secret(), now()).is_err());
        let (tok, exp) = app_token(
            &json!({"token": "ghs_1", "expires_at": "2023-11-15T00:13:20Z"}),
            now(),
        )
        .unwrap();
        assert_eq!(tok.expose(), "ghs_1");
        assert_eq!(exp, Some(now() + chrono::Duration::hours(2)));
        assert!(app_token(&json!({}), now()).is_err());
    }

    #[test]
    fn two_step_requests_and_replies() {
        let c = Catalog::from_yaml_str(CATALOG).unwrap();
        let p = c.get("two").unwrap();
        let vars = json!({"connectionConfig": {"instance": "acme"}, "credentials": {"username": "u", "password": "p"}});
        let r = two_step_request(&p, &vars).unwrap();
        assert_eq!(r.method, "POST");
        assert_eq!(r.url, "https://acme.example.com/api/token");
        assert_eq!(r.header_value("authorization"), Some("Basic dTpw"));
        assert_eq!(r.header_value("content-type"), Some("application/json"));
        assert_eq!(
            serde_json::from_slice::<Value>(&r.body).unwrap(),
            json!({"scope": "all"})
        );
        let (tok, exp) = two_step_token(
            &p,
            &json!({"data": {"token": "t1", "expires": "2023-11-14T23:13:20Z"}}),
            now(),
        )
        .unwrap();
        assert_eq!(tok.expose(), "t1");
        assert_eq!(exp, Some(now() + chrono::Duration::hours(1)));
        let (_, exp) = two_step_token(
            &p,
            &json!({"data": {"token": "t1", "expires": 1_700_003_600}}),
            now(),
        )
        .unwrap();
        assert_eq!(exp, Some(now() + chrono::Duration::hours(1)));
        assert!(two_step_token(&p, &json!({"data": {}}), now()).is_err());
        assert!(two_step_token(&p, &json!({"data": {"token": ""}}), now()).is_err());

        let f = c.get("form").unwrap();
        let r = two_step_request(&f, &vars).unwrap();
        assert_eq!(r.body, b"user=u");
        // Default paths and an expiry in seconds.
        let (tok, exp) = two_step_token(&f, &json!({"access_token": "a", "x": 1}), now()).unwrap();
        assert_eq!((tok.expose(), exp), ("a", None));
        let mut p2 = (*f).clone();
        p2.token_response = Some(TokenResponse {
            token: None,
            token_expiration: Some("ttl".into()),
            token_expiration_strategy: Some("expireIn".into()),
        });
        let (_, exp) = two_step_token(&p2, &json!({"token": "a", "ttl": "60"}), now()).unwrap();
        assert_eq!(exp, Some(now() + chrono::Duration::seconds(60)));
        // A missing value in a template fails.
        assert!(two_step_request(&p, &json!({"connectionConfig": {}})).is_err());
    }

    #[test]
    fn jwt_mode_tokens() {
        let c = Catalog::from_yaml_str(CATALOG).unwrap();
        let p = c.get("jwt-hmac").unwrap();
        let s3 = random_secret();
        let vars = json!({"credentials": {"privateKey": {"id": "kid-1", "secret": s3}}});
        let (tok, exp) = jwt_token(&p, &vars, now()).unwrap();
        assert_eq!(exp, now() + chrono::Duration::minutes(5));
        let parts: Vec<&str> = tok.expose().split('.').collect();
        assert_eq!(
            decode(parts[0]),
            json!({"alg": "HS256", "typ": "JWT", "kid": "kid-1"})
        );
        assert_eq!(
            decode(parts[1]),
            json!({"aud": "/admin/", "iat": 1_700_000_000, "exp": 1_700_000_300})
        );
        let mac = crate::webhook::hmac_sha256(
            s3.as_bytes(),
            format!("{}.{}", parts[0], parts[1]).as_bytes(),
        );
        assert_eq!(URL_SAFE_NO_PAD.decode(parts[2]).unwrap(), mac);

        let r = c.get("jwt-rsa").unwrap();
        let vars = json!({"credentials": {"privateKey": PKCS8.as_str(), "issuer": "me"}});
        let (tok, _) = jwt_token(&r, &vars, now()).unwrap();
        let parts: Vec<&str> = tok.expose().split('.').collect();
        assert_eq!(decode(parts[0])["alg"], "RS256");
        assert_eq!(decode(parts[1])["iss"], "me");
        assert!(
            jwt_token(
                &r,
                &json!({"credentials": {"privateKey": "x", "issuer": "me"}}),
                now()
            )
            .is_err()
        );
        assert!(jwt_token(&r, &json!({"credentials": {}}), now()).is_err());
    }
}
