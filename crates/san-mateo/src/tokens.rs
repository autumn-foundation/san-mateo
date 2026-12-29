//! Tokens that San Mateo makes: `TWO_STEP` token requests, signed JWTs
//! (`JWT` mode) and GitHub App JWTs (`APP` mode). Pure functions: the
//! service sends the requests.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, TimeZone, Utc};
use serde_json::{Map, Value, json};

use crate::error::{Error, Result};
use crate::provider::{AuthMode, BodyFormat, Provider, TokenResponse, TokenStep};
use crate::secret::Secret;
use crate::sig::{self, PemAlg};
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

fn render_map(m: &BTreeMap<String, String>, vars: &Value) -> Result<Vec<(String, String)>> {
    m.iter()
        .map(|(k, v)| Ok((k.clone(), template::render(v, vars)?)))
        .collect()
}

/// The token calls of a `TWO_STEP` provider, in order.
///
/// # Errors
///
/// [`Error::Internal`] when the provider has no token URL.
pub fn two_step_calls(provider: &Provider) -> Result<Vec<TokenStep>> {
    let url = provider
        .token_url_for(&AuthMode::TwoStep)
        .ok_or_else(|| Error::Internal(format!("provider {} has no token URL", provider.name)))?;
    let first = TokenStep {
        token_request_method: provider.token_request_method.clone(),
        token_url: url.to_owned(),
        token_headers: provider.token_headers.clone(),
        token_params: provider.token_params.clone(),
        body_format: provider.body_format,
    };
    let mut calls = vec![first];
    calls.extend(provider.additional_steps.iter().cloned());
    Ok(calls)
}

/// Returns the request of one `TWO_STEP` token call. `vars` has
/// `connectionConfig`, `credentials` (the inputs of the end user) and
/// `stepN` (the earlier replies).
///
/// The body is `token_params` as JSON, or as a form with
/// `body_format: form`. A `GET` has no body: they go into the query.
///
/// # Errors
///
/// [`Error::Template`] for a missing value.
pub fn two_step_call_request(call: &TokenStep, vars: &Value) -> Result<HttpRequest> {
    let mut url = template::render_url(&call.token_url, vars)?;
    let params = render_map(&call.token_params, vars)?;
    let form = || {
        url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(params.iter())
            .finish()
    };
    let get = call
        .token_request_method
        .as_deref()
        .is_some_and(|m| m.eq_ignore_ascii_case("GET"));
    if get && !params.is_empty() {
        url.push(if url.contains('?') { '&' } else { '?' });
        url.push_str(&form());
    }
    let mut req = HttpRequest::new(if get { "GET" } else { "POST" }, url)
        .header("accept", "application/json")
        .header("user-agent", crate::oauth2::USER_AGENT);
    if !get {
        req = if call.body_format == Some(BodyFormat::Form) {
            req.header("content-type", "application/x-www-form-urlencoded")
                .body(form().into_bytes())
        } else {
            let obj: Map<String, Value> = params.into_iter().map(|(k, v)| (k, json!(v))).collect();
            req.header("content-type", "application/json")
                .body(Value::Object(obj).to_string().into_bytes())
        };
    }
    for (k, v) in render_map(&call.token_headers, vars)? {
        req = req.header(&k, v);
    }
    Ok(req)
}

/// Returns the first token request of a `TWO_STEP` provider, see
/// [`two_step_call_request`].
///
/// # Errors
///
/// The errors of [`two_step_calls`] and [`two_step_call_request`].
pub fn two_step_request(provider: &Provider, vars: &Value) -> Result<HttpRequest> {
    let calls = two_step_calls(provider)?;
    two_step_call_request(&calls[0], vars)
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
    /// RSA PKCS#1 v1.5 with SHA-384 and a PEM private key.
    Rs384,
    /// RSA-PSS with SHA-256 and a PEM private key.
    Ps256,
    /// ECDSA with a PEM private key on P-256.
    Es256,
    /// ECDSA with a PEM private key on P-384.
    Es384,
}

impl JwtAlg {
    const fn name(self) -> &'static str {
        match self {
            Self::Hs256 => "HS256",
            Self::Rs256 => "RS256",
            Self::Rs384 => "RS384",
            Self::Ps256 => "PS256",
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
        }
    }

    /// Reads the algorithm of a catalog entry: the `alg` of the header, else
    /// the `protocol` of the signature, else HS256.
    fn of(alg: Option<&str>, protocol: Option<&str>) -> Result<Self> {
        const ALL: [JwtAlg; 6] = [
            JwtAlg::Hs256,
            JwtAlg::Rs256,
            JwtAlg::Rs384,
            JwtAlg::Ps256,
            JwtAlg::Es256,
            JwtAlg::Es384,
        ];
        if let Some(name) = alg {
            return ALL.into_iter().find(|a| a.name() == name).ok_or_else(|| {
                Error::Internal(format!("no support for the JWT algorithm {name}"))
            });
        }
        let is = |p: &str| protocol.is_some_and(|x| x.eq_ignore_ascii_case(p));
        Ok(if is("RSA") {
            Self::Rs256
        } else if is("EC") {
            Self::Es256
        } else {
            Self::Hs256
        })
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
    let pem = match alg {
        JwtAlg::Hs256 => None,
        JwtAlg::Rs256 => Some(PemAlg::Rs256),
        JwtAlg::Rs384 => Some(PemAlg::Rs384),
        JwtAlg::Ps256 => Some(PemAlg::Ps256),
        JwtAlg::Es256 => Some(PemAlg::Es256),
        JwtAlg::Es384 => Some(PemAlg::Es384),
    };
    let signature = match pem {
        None => crate::webhook::hmac_sha256(key.as_bytes(), input.as_bytes()).to_vec(),
        Some(pem) => sig::sign(pem, key, input.as_bytes()).map_err(|_| {
            Error::Invalid(format!(
                "the private key is not a valid PEM key for {}",
                alg.name()
            ))
        })?,
    };
    Ok(format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature)))
}

/// Renders the claims or the header of a JWT.
///
/// A claim that reads an empty optional input is left out: an empty `sub`
/// names nobody, and Google refuses it.
fn render_claims(
    provider: &Provider,
    claims: &BTreeMap<String, String>,
    vars: &Value,
) -> Result<Map<String, Value>> {
    let empty_option = |path: &String| {
        let Some((group, name)) = path.split_once('.') else {
            return false;
        };
        let schema = match group {
            "credentials" => provider.credentials.get(name),
            "assertionOption" => provider.assertion_option.get(name),
            _ => None,
        };
        let value = template::lookup(vars, path).and_then(Value::as_str);
        schema.is_some_and(crate::provider::FieldSchema::can_be_empty)
            && value.is_none_or(str::is_empty)
    };
    let mut out = Map::new();
    for (name, value) in claims {
        if !template::paths(value)?.iter().any(empty_option) {
            out.insert(name.clone(), json!(template::render(value, vars)?));
        }
    }
    Ok(out)
}

/// A JWT to sign, from the catalog.
struct JwtSpec<'a> {
    key: &'a str,
    header: &'a BTreeMap<String, String>,
    payload: &'a BTreeMap<String, String>,
    ttl_ms: u64,
}

/// Signs the JWT of `spec`. San Mateo adds `iat` and `exp`.
fn sign_spec(
    provider: &Provider,
    spec: &JwtSpec<'_>,
    vars: &Value,
    now: DateTime<Utc>,
) -> Result<(Secret, DateTime<Utc>)> {
    let key = template::render(spec.key, vars)?;
    let header = render_claims(provider, spec.header, vars)?;
    let alg = JwtAlg::of(
        header.get("alg").and_then(Value::as_str),
        provider.signature.as_ref().map(|s| s.protocol.as_str()),
    )?;
    let ttl_ms = i64::try_from(spec.ttl_ms).unwrap_or(i64::MAX);
    let exp = chrono::Duration::try_milliseconds(ttl_ms)
        .and_then(|ttl| now.checked_add_signed(ttl))
        .ok_or_else(|| Error::Internal("the JWT life in the catalog is too long".to_owned()))?;
    let mut payload = render_claims(provider, spec.payload, vars)?;
    payload.insert("iat".to_owned(), json!(now.timestamp()));
    payload.insert("exp".to_owned(), json!(exp.timestamp()));
    let token = sign_jwt(alg, &key, &header, &Value::Object(payload))?;
    Ok((Secret::new(token), exp))
}

/// Returns the token of a `JWT` provider and its expiry.
///
/// The provider `token` block gives the signing key template (default
/// `${credentials.privateKey}`), the header and payload templates and the
/// life (`expires_in_ms`, default 5 minutes). The `alg` of the header, or
/// else `signature.protocol`, gives the algorithm. See [`JwtAlg`].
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
    let spec = JwtSpec {
        key: cfg
            .signing_key
            .as_deref()
            .unwrap_or("${credentials.privateKey}"),
        header: &cfg.header,
        payload: &cfg.payload,
        ttl_ms: cfg.expires_in_ms.unwrap_or(DEFAULT_JWT_TTL_MS),
    };
    sign_spec(provider, &spec, vars, now)
}

/// Signs what the token request of a `TWO_STEP` provider reads: `${token}`
/// from the `token` block, and `${credentials.assertion}` from the
/// `assertion` block. A provider with neither block leaves `vars` as it is.
///
/// # Errors
///
/// The errors of [`jwt_token`].
pub fn sign_two_step(provider: &Provider, vars: &mut Value, now: DateTime<Utc>) -> Result<()> {
    if provider.token.is_some() {
        let (token, _) = jwt_token(provider, vars, now)?;
        vars["token"] = json!(token.expose());
    }
    if let Some(a) = provider.signed_assertion() {
        let spec = JwtSpec {
            key: a.key.as_deref().unwrap_or("${credentials.privateKey}"),
            header: &a.header,
            payload: &a.payload,
            ttl_ms: a
                .lifetime_in_seconds
                .map_or(DEFAULT_JWT_TTL_MS, crate::policy::secs_to_ms),
        };
        let (assertion, _) = sign_spec(provider, &spec, vars, now)?;
        vars["credentials"]["assertion"] = json!(assertion.expose());
    }
    Ok(())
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
            assert_eq!(
                URL_SAFE_NO_PAD.encode(sig::rs256_sign(pem, b"hello").unwrap()),
                want
            );
        }
        assert!(sig::rs256_sign("not a key", b"x").is_err());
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
    fn the_catalog_names_the_algorithm() {
        for (alg, protocol, want) in [
            (Some("ES384"), Some("RSA"), JwtAlg::Es384),
            (Some("HS256"), None, JwtAlg::Hs256),
            (None, Some("rsa"), JwtAlg::Rs256),
            (None, Some("EC"), JwtAlg::Es256),
            (None, Some("HMAC"), JwtAlg::Hs256),
            (None, None, JwtAlg::Hs256),
        ] {
            assert_eq!(JwtAlg::of(alg, protocol).unwrap(), want);
        }
        // Never another algorithm than the catalog names.
        assert!(JwtAlg::of(Some("none"), None).is_err());
        assert!(JwtAlg::of(Some("RS512"), Some("RSA")).is_err());
    }

    #[test]
    fn a_get_call_puts_the_params_in_the_query() {
        let call = TokenStep {
            token_request_method: Some("get".to_owned()),
            token_url: "https://a.example.com/t?x=1".to_owned(),
            token_params: BTreeMap::from([("q".to_owned(), "${step1.v}".to_owned())]),
            ..TokenStep::default()
        };
        let r = two_step_call_request(&call, &json!({"step1": {"v": "a b&c"}})).unwrap();
        assert_eq!(r.method, "GET");
        assert_eq!(r.url, "https://a.example.com/t?x=1&q=a+b%26c");
        assert!(r.body.is_empty());
        assert!(two_step_call_request(&call, &json!({})).is_err());
    }

    /// Each provider of the full Nango catalog that needs a signed token gets
    /// one, when `SAN_MATEO_NANGO_PROVIDERS` names the catalog.
    #[test]
    fn signs_for_each_provider_of_the_full_nango_catalog() {
        use aws_lc_rs::signature as s;
        let Ok(path) = std::env::var("SAN_MATEO_NANGO_PROVIDERS") else {
            return;
        };
        let ec = |alg| {
            let doc = s::EcdsaKeyPair::generate_pkcs8(alg, &aws_lc_rs::rand::SystemRandom::new());
            let b64 = base64::engine::general_purpose::STANDARD.encode(doc.unwrap().as_ref());
            format!("-----BEGIN PRIVATE KEY-----{b64}-----END PRIVATE KEY-----")
        };
        let p256 = ec(&s::ECDSA_P256_SHA256_FIXED_SIGNING);
        let p384 = ec(&s::ECDSA_P384_SHA384_FIXED_SIGNING);
        let mut signed = Vec::new();
        for p in Catalog::from_yaml_file(path).unwrap().iter() {
            let spec = p.signed_assertion().map(|a| &a.header);
            let Some(header) = spec.or_else(|| p.token.as_ref().map(|t| &t.header)) else {
                continue;
            };
            if p.auth_mode != AuthMode::TwoStep {
                continue;
            }
            let key = match header.get("alg").map(String::as_str) {
                Some("ES256") => p256.as_str(),
                Some("ES384") => p384.as_str(),
                _ => PKCS8.as_str(),
            };
            let inputs = |fields: Vec<&String>| -> Map<String, Value> {
                let value = |n: &String| if n == "privateKey" { key } else { "v" };
                fields
                    .iter()
                    .map(|n| ((*n).clone(), json!(value(n))))
                    .collect()
            };
            let mut fields = inputs(p.person_fields().map(|(n, _)| n).collect());
            fields.extend(inputs(p.integration_config.keys().collect()));
            let mut vars = json!({
                "connectionConfig": inputs(p.connection_config.keys().collect()),
                "assertionOption": fields,
                "credentials": fields,
                "random": "r",
            });
            sign_two_step(p, &mut vars, now()).unwrap_or_else(|e| panic!("{}: {e}", p.name));
            let request = two_step_request(p, &vars);
            assert!(request.is_ok(), "{}: {:?}", p.name, request.err());
            signed.push(p.name.clone());
        }
        assert!(signed.len() >= 10, "{signed:?}");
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
