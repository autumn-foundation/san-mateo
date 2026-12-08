//! Checks of signed JWTs from other parties: ID-JAGs and `private_key_jwt`
//! client assertions (ADR 0021).
//!
//! This module is pure. It parses a compact JWT and a JSON Web Key Set, and
//! checks a signature with `aws-lc-rs`. Only RS256 and ES256 are accepted.
//! `none` and HMAC algorithms are refused, so a public key can never act as
//! a shared secret. The service code decides trust, audience and times with
//! [`crate::policy::assertion_check`].

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents, UnparsedPublicKey,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Map, Value};

use crate::error::{Error, Result};

/// The largest JWT that San Mateo parses: 16 KiB.
pub const MAX_JWT_BYTES: usize = 16 * 1024;
/// The largest key set that San Mateo parses: 64 KiB.
pub const MAX_JWKS_BYTES: usize = 64 * 1024;
/// The most keys that San Mateo reads from one key set.
const MAX_KEYS: usize = 32;

/// The algorithms that San Mateo checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alg {
    /// RSA PKCS#1 v1.5 with SHA-256, keys of 2048 to 8192 bits.
    Rs256,
    /// ECDSA on P-256 with SHA-256.
    Es256,
}

impl Alg {
    fn parse(name: &str) -> Option<Self> {
        match name {
            "RS256" => Some(Self::Rs256),
            "ES256" => Some(Self::Es256),
            _ => None,
        }
    }
}

fn bad(why: &str) -> Error {
    Error::Invalid(format!("the JWT {why}"))
}

fn object(part: &str) -> Option<Map<String, Value>> {
    let bytes = URL_SAFE_NO_PAD.decode(part).ok()?;
    match serde_json::from_slice::<Value>(&bytes).ok()? {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

/// A parsed compact JWS. The signature is not checked yet.
#[derive(Debug, Clone)]
pub struct Jwt {
    header: Map<String, Value>,
    claims: Map<String, Value>,
    signing_input: String,
    signature: Vec<u8>,
}

impl Jwt {
    /// Parses a compact JWS: three base64url parts, a JSON header and JSON
    /// claims.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a token that is too large or not well formed.
    pub fn parse(token: &str) -> Result<Self> {
        if token.len() > MAX_JWT_BYTES {
            return Err(bad("is too large"));
        }
        let mut parts = token.split('.');
        let (Some(h), Some(c), Some(s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(bad("must have three parts"));
        };
        let header = object(h).ok_or_else(|| bad("header is not valid"))?;
        let claims = object(c).ok_or_else(|| bad("claims are not valid"))?;
        let signature = URL_SAFE_NO_PAD
            .decode(s)
            .map_err(|_| bad("signature is not valid"))?;
        Ok(Self {
            header,
            claims,
            signing_input: format!("{h}.{c}"),
            signature,
        })
    }

    /// A text field of the header.
    #[must_use]
    pub fn header_str(&self, name: &str) -> Option<&str> {
        self.header.get(name).and_then(Value::as_str)
    }

    /// `true` when the header has the field.
    #[must_use]
    pub fn has_header(&self, name: &str) -> bool {
        self.header.contains_key(name)
    }

    /// The algorithm of the header, when San Mateo checks it.
    #[must_use]
    pub fn alg(&self) -> Option<Alg> {
        self.header_str("alg").and_then(Alg::parse)
    }

    /// A text claim.
    #[must_use]
    pub fn claim_str(&self, name: &str) -> Option<&str> {
        self.claims.get(name).and_then(Value::as_str)
    }

    /// `true` when the claims have the field.
    #[must_use]
    pub fn has_claim(&self, name: &str) -> bool {
        self.claims.contains_key(name)
    }

    /// A time claim (a `NumericDate` in seconds), in milliseconds since the
    /// epoch. `None` for a missing, negative or too large value.
    #[must_use]
    pub fn time_ms(&self, name: &str) -> Option<u64> {
        let v = self.claims.get(name)?;
        let secs = v.as_u64().or_else(|| {
            v.as_f64()
                .filter(|f| f.is_finite() && *f >= 0.0 && *f < 1e15)
                .map(|f| {
                    #[allow(
                        clippy::cast_possible_truncation,
                        clippy::cast_sign_loss,
                        reason = "the value is finite, not negative and below 1e15"
                    )]
                    let whole = f.trunc() as u64;
                    whole
                })
        })?;
        secs.checked_mul(1000)
    }

    /// `true` when `aud` is `audience`: one string, or an array of exactly
    /// one string. The ID-JAG draft (section 4.4.1) asks for this form.
    #[must_use]
    pub fn audience_is(&self, audience: &str) -> bool {
        match self.claims.get("aud") {
            Some(Value::String(a)) => a == audience,
            Some(Value::Array(items)) => {
                items.len() == 1 && items.first().and_then(Value::as_str) == Some(audience)
            }
            _ => false,
        }
    }

    /// `true` when `aud` holds one of `audiences`, as a string or an array
    /// item. A client assertion (RFC 7523, section 3) uses this form.
    #[must_use]
    pub fn audience_in(&self, audiences: &[&str]) -> bool {
        match self.claims.get("aud") {
            Some(Value::String(a)) => audiences.contains(&a.as_str()),
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(Value::as_str)
                .any(|a| audiences.contains(&a)),
            _ => false,
        }
    }

    /// The `scope` claim, split at spaces. `None` when it is missing.
    #[must_use]
    pub fn scopes(&self) -> Option<Vec<String>> {
        self.claim_str("scope")
            .map(|s| s.split_whitespace().map(str::to_owned).collect())
    }
}

/// One public key of a key set.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Key {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    P256 { point: Vec<u8> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Jwk {
    kid: Option<String>,
    alg: Option<String>,
    key: Key,
}

fn b64_field(map: &Map<String, Value>, name: &str) -> Option<Vec<u8>> {
    map.get(name)
        .and_then(Value::as_str)
        .and_then(|s| URL_SAFE_NO_PAD.decode(s).ok())
}

impl Jwk {
    /// Reads one signing key. `None` for a key of another use or type: it
    /// is not an error, because a key set can hold other keys.
    fn read(map: &Map<String, Value>) -> Option<Self> {
        if map.get("use").is_some_and(|u| u != "sig") {
            return None;
        }
        let key = match map.get("kty").and_then(Value::as_str)? {
            "RSA" => Key::Rsa {
                n: b64_field(map, "n")?,
                e: b64_field(map, "e")?,
            },
            "EC" if map.get("crv").and_then(Value::as_str) == Some("P-256") => {
                let x = b64_field(map, "x")?;
                let y = b64_field(map, "y")?;
                if x.len() != 32 || y.len() != 32 {
                    return None;
                }
                let mut point = Vec::with_capacity(65);
                point.push(4);
                point.extend_from_slice(&x);
                point.extend_from_slice(&y);
                Key::P256 { point }
            }
            _ => return None,
        };
        Some(Self {
            kid: map.get("kid").and_then(Value::as_str).map(str::to_owned),
            alg: map.get("alg").and_then(Value::as_str).map(str::to_owned),
            key,
        })
    }

    fn fits(&self, alg: Alg) -> bool {
        let named = |n: &str| self.alg.as_deref().is_none_or(|a| a == n);
        match (&self.key, alg) {
            (Key::Rsa { .. }, Alg::Rs256) => named("RS256"),
            (Key::P256 { .. }, Alg::Es256) => named("ES256"),
            _ => false,
        }
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        match &self.key {
            Key::Rsa { n, e } => RsaPublicKeyComponents { n, e }
                .verify(&RSA_PKCS1_2048_8192_SHA256, message, signature)
                .is_ok(),
            Key::P256 { point } => UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
                .verify(message, signature)
                .is_ok(),
        }
    }
}

/// A JSON Web Key Set (RFC 7517) with the signing keys that San Mateo
/// can use.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Jwks {
    keys: Vec<Jwk>,
}

impl Jwks {
    /// Parses a key set: `{"keys": [...]}`. Keys of another type or use
    /// are skipped.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a set that is too large or not well formed.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_JWKS_BYTES {
            return Err(Error::Invalid("the key set is too large".to_owned()));
        }
        let value: Value = serde_json::from_slice(bytes)
            .map_err(|_| Error::Invalid("the key set is not valid JSON".to_owned()))?;
        Self::from_value(&value)
    }

    /// Reads a key set from JSON.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `keys` is not an array.
    pub fn from_value(value: &Value) -> Result<Self> {
        let keys = value
            .get("keys")
            .and_then(Value::as_array)
            .ok_or_else(|| Error::Invalid("the key set has no keys array".to_owned()))?;
        let keys = keys
            .iter()
            .take(MAX_KEYS)
            .filter_map(Value::as_object)
            .filter_map(Jwk::read)
            .collect();
        Ok(Self { keys })
    }

    /// The number of keys that San Mateo can use.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.keys.len()
    }

    /// `true` when the set has no key that San Mateo can use.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// `true` when the set has a key with this id.
    #[must_use]
    pub fn has_kid(&self, kid: &str) -> bool {
        self.keys.iter().any(|k| k.kid.as_deref() == Some(kid))
    }

    /// Checks the signature of a JWT. The header `alg` must be RS256 or
    /// ES256. With a `kid`, only the key with that id is tried. Without
    /// one, each key of the type is tried.
    #[must_use]
    pub fn verify(&self, jwt: &Jwt) -> bool {
        let Some(alg) = jwt.alg() else {
            return false;
        };
        let kid = jwt.header_str("kid");
        self.keys
            .iter()
            .filter(|k| kid.is_none_or(|id| k.kid.as_deref() == Some(id)))
            .filter(|k| k.fits(alg))
            .any(|k| k.verify(jwt.signing_input.as_bytes(), &jwt.signature))
    }
}

// Test keys. The integration tests include the same file.
#[cfg(test)]
#[path = "jwt_test_keys.rs"]
pub(crate) mod testing;

#[cfg(test)]
mod tests {
    use super::testing::SigningKey;
    use super::*;
    use serde_json::json;

    fn header() -> Value {
        json!({"typ": "oauth-id-jag+jwt"})
    }

    #[test]
    fn a_good_signature_passes_for_each_algorithm() {
        for key in [SigningKey::rsa("r1"), SigningKey::p256("e1")] {
            let jwks = Jwks::from_value(&key.jwks()).unwrap();
            assert_eq!(jwks.len(), 1);
            let token = key.sign(&header(), &json!({"iss": "https://idp"}));
            let jwt = Jwt::parse(&token).unwrap();
            assert!(jwks.verify(&jwt));
            assert_eq!(jwt.claim_str("iss"), Some("https://idp"));
            assert_eq!(jwt.header_str("typ"), Some("oauth-id-jag+jwt"));
        }
    }

    #[test]
    fn a_changed_claim_or_another_key_fails() {
        let key = SigningKey::rsa("r1");
        let other = SigningKey::rsa("r1");
        let token = key.sign(&header(), &json!({"sub": "a"}));
        let jwks = Jwks::from_value(&key.jwks()).unwrap();
        let (h, rest) = token.split_once('.').unwrap();
        let (_, sig) = rest.split_once('.').unwrap();
        let forged = format!("{h}.{}.{sig}", URL_SAFE_NO_PAD.encode(r#"{"sub":"b"}"#));
        assert!(!jwks.verify(&Jwt::parse(&forged).unwrap()));
        let theirs = Jwks::from_value(&other.jwks()).unwrap();
        assert!(!theirs.verify(&Jwt::parse(&token).unwrap()));
    }

    #[test]
    fn none_and_hmac_are_refused() {
        let key = SigningKey::rsa("r1");
        let jwks = Jwks::from_value(&key.jwks()).unwrap();
        let token = key.sign(&header(), &json!({}));
        let (_, rest) = token.split_once('.').unwrap();
        for alg in ["none", "HS256", "RS512"] {
            let h = URL_SAFE_NO_PAD.encode(json!({"alg": alg, "kid": "r1"}).to_string());
            let jwt = Jwt::parse(&format!("{h}.{rest}")).unwrap();
            assert!(jwt.alg().is_none(), "{alg}");
            assert!(!jwks.verify(&jwt), "{alg}");
        }
    }

    #[test]
    fn the_kid_picks_the_key_and_the_key_alg_must_fit() {
        let a = SigningKey::p256("a");
        let b = SigningKey::p256("b");
        let set = json!({"keys": [a.jwk(), b.jwk()]});
        let jwks = Jwks::from_value(&set).unwrap();
        assert!(jwks.has_kid("a") && jwks.has_kid("b") && !jwks.has_kid("c"));
        let token = b.sign(&header(), &json!({}));
        assert!(jwks.verify(&Jwt::parse(&token).unwrap()));
        // The kid of key a, the signature of key b.
        let wrong = b.sign(&json!({"kid": "a"}), &json!({}));
        assert!(!jwks.verify(&Jwt::parse(&wrong).unwrap()));
        // No kid: each key of the type is tried.
        let mut no_kid = b.jwk();
        no_kid.as_object_mut().unwrap().remove("kid");
        let jwks = Jwks::from_value(&json!({"keys": [a.jwk(), no_kid]})).unwrap();
        let token = b.sign(&json!({"kid": null}), &json!({}));
        let jwt = Jwt::parse(&token).unwrap();
        assert!(jwks.verify(&jwt));
        // An RSA key named for another algorithm is not used.
        let r = SigningKey::rsa("r");
        let mut jwk = r.jwk();
        jwk["alg"] = json!("PS256");
        let jwks = Jwks::from_value(&json!({"keys": [jwk]})).unwrap();
        assert!(!jwks.verify(&Jwt::parse(&r.sign(&header(), &json!({}))).unwrap()));
    }

    #[test]
    fn key_sets_skip_keys_that_cannot_sign() {
        let set = json!({"keys": [
            {"kty": "RSA", "use": "enc", "n": "AQAB", "e": "AQAB"},
            {"kty": "oct", "k": "c2VjcmV0"},
            {"kty": "EC", "crv": "P-384", "x": "AA", "y": "AA"},
            {"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"},
            "not an object"
        ]});
        assert!(Jwks::from_value(&set).unwrap().is_empty());
        assert!(Jwks::parse(b"{}").is_err());
        assert!(Jwks::parse(b"not json").is_err());
        assert!(Jwks::parse(&vec![b' '; MAX_JWKS_BYTES + 1]).is_err());
    }

    #[test]
    fn parse_refuses_bad_forms() {
        for bad in [
            "",
            "a.b",
            "a.b.c.d",
            "!!.e30.",
            "e30.!!.",
            "W10.e30.",
            "e30.e30.!!",
        ] {
            assert!(Jwt::parse(bad).is_err(), "{bad}");
        }
        assert!(Jwt::parse(&"a".repeat(MAX_JWT_BYTES + 1)).is_err());
        assert!(Jwt::parse("e30.e30.").is_ok());
    }

    #[test]
    fn claims_read_times_audiences_and_scopes() {
        let claims = json!({
            "iat": 1_700_000_000, "exp": 1_700_000_300.9, "neg": -1, "big": 1e300,
            "aud": "https://as", "scope": "a  b"
        });
        let token = format!("e30.{}.", URL_SAFE_NO_PAD.encode(claims.to_string()));
        let jwt = Jwt::parse(&token).unwrap();
        assert_eq!(jwt.time_ms("iat"), Some(1_700_000_000_000));
        assert_eq!(jwt.time_ms("exp"), Some(1_700_000_300_000));
        assert_eq!(jwt.time_ms("neg"), None);
        assert_eq!(jwt.time_ms("big"), None);
        assert_eq!(jwt.time_ms("none"), None);
        assert!(jwt.audience_is("https://as"));
        assert!(jwt.audience_in(&["x", "https://as"]));
        assert_eq!(jwt.scopes(), Some(vec!["a".to_owned(), "b".to_owned()]));
        assert!(jwt.has_claim("aud") && !jwt.has_claim("cnf"));
        let one = Jwt::parse(&format!(
            "e30.{}.",
            URL_SAFE_NO_PAD.encode(json!({"aud": ["https://as"]}).to_string())
        ))
        .unwrap();
        assert!(one.audience_is("https://as"));
        let two = Jwt::parse(&format!(
            "e30.{}.",
            URL_SAFE_NO_PAD.encode(json!({"aud": ["https://as", "x"]}).to_string())
        ))
        .unwrap();
        assert!(!two.audience_is("https://as"));
        assert!(two.audience_in(&["x"]));
        assert!(!two.audience_in(&["y"]));
        assert!(!Jwt::parse("e30.e30.").unwrap().audience_in(&["y"]));
        assert_eq!(Jwt::parse("e30.e30.").unwrap().scopes(), None);
    }
}
