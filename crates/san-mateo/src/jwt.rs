//! Checks of signed JWTs from other parties: ID-JAGs and `private_key_jwt`
//! client assertions (ADR 0021), and DPoP proofs (ADR 0046).
//!
//! This module is pure. It parses a compact JWT and a JSON Web Key Set, and
//! checks a signature with [`crate::sig`]. Only RS256 and ES256 are accepted.
//! `none` and HMAC algorithms are refused, so a public key can never act as
//! a shared secret. The service code decides trust, audience and times with
//! [`crate::policy::assertion_check`].

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Map, Value};

use crate::error::{Error, Result};
use crate::secret::Secret;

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

    /// A field of the header, as JSON.
    #[must_use]
    pub fn header_value(&self, name: &str) -> Option<&Value> {
        self.header.get(name)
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

    /// A claim, as JSON.
    #[must_use]
    pub fn claim(&self, name: &str) -> Option<&Value> {
        self.claims.get(name)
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
            Key::Rsa { n, e } => crate::sig::rs256_verify(n, e, message, signature),
            Key::P256 { point } => crate::sig::es256_verify(point, message, signature),
        }
    }
}

/// The private members of an RSA or an EC JWK (RFC 7518).
const PRIVATE_MEMBERS: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

/// One public signing key from JSON, such as the `jwk` header of a DPoP
/// proof (RFC 9449), with its RFC 7638 thumbprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicJwk {
    key: Jwk,
    thumbprint: String,
}

impl PublicJwk {
    /// Reads one public RSA or P-256 key. `None` for a key of another type
    /// or use, and for a key with a private member.
    #[must_use]
    pub fn from_value(value: &Value) -> Option<Self> {
        let map = value.as_object()?;
        if PRIVATE_MEMBERS.iter().any(|m| map.contains_key(*m)) {
            return None;
        }
        let key = Jwk::read(map)?;
        // RFC 7638: the required members only, in lexicographic order, with
        // no white space. The base64url values are encoded again from their
        // bytes, so that one key has one thumbprint.
        let canonical = match &key.key {
            Key::Rsa { n, e } => format!(
                r#"{{"e":"{}","kty":"RSA","n":"{}"}}"#,
                URL_SAFE_NO_PAD.encode(e),
                URL_SAFE_NO_PAD.encode(n)
            ),
            Key::P256 { point } => format!(
                r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
                URL_SAFE_NO_PAD.encode(&point[1..33]),
                URL_SAFE_NO_PAD.encode(&point[33..65])
            ),
        };
        let digest = <sha2::Sha256 as sha2::Digest>::digest(canonical.as_bytes());
        Some(Self {
            key,
            thumbprint: URL_SAFE_NO_PAD.encode(digest),
        })
    }

    /// The JWK SHA-256 thumbprint (RFC 7638), base64url with no padding.
    #[must_use]
    pub fn thumbprint(&self) -> &str {
        &self.thumbprint
    }

    /// Checks the signature of a JWT with this key. The header `alg` must
    /// be RS256 or ES256 and fit the key.
    #[must_use]
    pub fn verify(&self, jwt: &Jwt) -> bool {
        jwt.alg().is_some_and(|alg| self.key.fits(alg))
            && self
                .key
                .verify(jwt.signing_input.as_bytes(), &jwt.signature)
    }
}

/// A P-256 private key that signs JWTs with ES256.
#[derive(Clone)]
pub(crate) struct Es256Key {
    d: Secret,
    jwk: Value,
    thumbprint: String,
}

impl std::fmt::Debug for Es256Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Es256Key")
            .field("thumbprint", &self.thumbprint)
            .finish_non_exhaustive()
    }
}

impl Es256Key {
    /// Makes a key from its private scalar. `None` for bytes that are not a
    /// scalar of P-256.
    pub(crate) fn from_bytes(d: &[u8; 32]) -> Option<Self> {
        let point = crate::sig::es256_public(d).ok()?;
        let jwk = serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(point.get(1..33)?),
            "y": URL_SAFE_NO_PAD.encode(point.get(33..65)?),
        });
        let thumbprint = PublicJwk::from_value(&jwk)?.thumbprint().to_owned();
        Some(Self {
            d: Secret::new(URL_SAFE_NO_PAD.encode(d)),
            jwk,
            thumbprint,
        })
    }

    /// Reads the text of [`Self::secret`].
    pub(crate) fn from_secret(d: &Secret) -> Option<Self> {
        let bytes = URL_SAFE_NO_PAD.decode(d.expose()).ok()?;
        Self::from_bytes(&bytes.try_into().ok()?)
    }

    /// Takes the first of eight values of `next` that is a scalar. About one
    /// of 2^32 random values is not, so only a broken source fails.
    pub(crate) fn first(mut next: impl FnMut(u8) -> [u8; 32]) -> Result<Self> {
        (0..8)
            .find_map(|i| Self::from_bytes(&next(i)))
            .ok_or_else(|| Error::Internal("the random source gives no P-256 key".to_owned()))
    }

    /// The private scalar as base64url: the `d` of a JWK.
    pub(crate) const fn secret(&self) -> &Secret {
        &self.d
    }

    /// The public JWK, with the required members only.
    pub(crate) const fn jwk(&self) -> &Value {
        &self.jwk
    }

    /// The JWK SHA-256 thumbprint (RFC 7638).
    pub(crate) fn thumbprint(&self) -> &str {
        &self.thumbprint
    }

    /// Signs a JWT. `header` gets `alg`.
    pub(crate) fn sign(&self, mut header: Value, claims: &Value) -> Result<String> {
        let bad = || Error::Internal("the P-256 key does not sign".to_owned());
        header["alg"] = "ES256".into();
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let d = URL_SAFE_NO_PAD
            .decode(self.d.expose())
            .ok()
            .and_then(|d| <[u8; 32]>::try_from(d).ok())
            .ok_or_else(bad)?;
        let sig = crate::sig::es256_sign(&d, input.as_bytes()).map_err(|_| bad())?;
        Ok(format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig)))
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
#[cfg(all(test, feature = "aws-lc"))]
#[path = "jwt_test_keys.rs"]
pub(crate) mod testing;

#[cfg(all(test, feature = "aws-lc"))]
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
    fn a_public_jwk_checks_its_own_signature_only() {
        for key in [SigningKey::rsa("r1"), SigningKey::p256("e1")] {
            let jwk = PublicJwk::from_value(&key.jwk()).unwrap();
            let token = key.sign(&json!({}), &json!({"a": 1}));
            assert!(jwk.verify(&Jwt::parse(&token).unwrap()));
            let other = key_like(&key);
            assert!(!jwk.verify(&Jwt::parse(&other.sign(&json!({}), &json!({}))).unwrap()));
        }
        // An RSA key does not check an ES256 token.
        let r = PublicJwk::from_value(&SigningKey::rsa("r").jwk()).unwrap();
        let e = SigningKey::p256("e").sign(&json!({}), &json!({}));
        assert!(!r.verify(&Jwt::parse(&e).unwrap()));
    }

    fn key_like(key: &SigningKey) -> SigningKey {
        match key {
            SigningKey::Rsa(..) => SigningKey::rsa("x"),
            SigningKey::P256(..) => SigningKey::p256("x"),
        }
    }

    #[test]
    fn a_public_jwk_refuses_private_members_and_other_types() {
        let mut jwk = SigningKey::p256("e").jwk();
        jwk["d"] = json!("AAAA");
        assert!(PublicJwk::from_value(&jwk).is_none());
        assert!(PublicJwk::from_value(&json!({"kty": "oct", "k": "c2VjcmV0"})).is_none());
        assert!(PublicJwk::from_value(&json!("not an object")).is_none());
    }

    #[test]
    fn the_thumbprint_is_rfc_7638() {
        // The example key of RFC 7638, section 3.1.
        let jwk = json!({
            "kty": "RSA",
            "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
            "e": "AQAB",
            "alg": "RS256",
            "kid": "2011-04-29"
        });
        let jwk = PublicJwk::from_value(&jwk).unwrap();
        assert_eq!(
            jwk.thumbprint(),
            "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
        );
        // Optional members do not change it.
        let a = SigningKey::p256("a");
        let mut bare = a.jwk();
        for m in ["kid", "alg"] {
            bare.as_object_mut().unwrap().remove(m);
        }
        assert_eq!(
            PublicJwk::from_value(&a.jwk()).unwrap().thumbprint(),
            PublicJwk::from_value(&bare).unwrap().thumbprint()
        );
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
