//! DPoP (RFC 9449): proofs that bind a grant token to a key of its holder
//! (ADR 0046).
//!
//! A holder of a DPoP grant sends `Authorization: DPoP <token>` and a
//! `DPoP` header with a proof: a JWT of type `dpop+jwt`, signed with the
//! private key of the holder, with the public key in its `jwk` header.
//! The proof names the method (`htm`), the URL with no query (`htu`), the
//! time (`iat`), a unique id (`jti`) and the hash of the token (`ath`). A
//! stolen token alone does not use the grant: the thief has no key.
//!
//! This module is pure. [`check_proof`] checks one proof against one
//! request with [`crate::policy::dpop_proof_check`]. The service records
//! the `jti` and compares the key thumbprint with the key of the grant.
//! [`DpopKey`] makes proofs for a client.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};

use crate::clock::{Clock, Entropy};
use crate::error::{Error, Result};
use crate::jwt::{Es256Key, Jwt, PublicJwk};
use crate::policy::{
    DPOP_ACCEPT, DPOP_MAX_AGE_MS, DPOP_NOT_SIGNED, DPOP_SKEW_MS, DPOP_WRONG_REQUEST,
    dpop_proof_check,
};
use crate::secret::Secret;

/// The name of the proof header.
pub const DPOP_HEADER: &str = "DPoP";
/// The `typ` of a DPoP proof.
pub const DPOP_TYP: &str = "dpop+jwt";
/// The reply header with the nonce for the next proof.
pub const DPOP_NONCE_HEADER: &str = "DPoP-Nonce";
/// The error code of a server that wants a proof with its nonce.
pub const USE_DPOP_NONCE: &str = "use_dpop_nonce";
/// The algorithms of a DPoP proof that San Mateo checks.
pub const DPOP_ALGS: [&str; 2] = ["ES256", "RS256"];
/// The longest `jti` that San Mateo takes.
pub const MAX_JTI_CHARS: usize = 256;

/// The base64url SHA-256 of an access token: the `ath` claim of a proof.
#[must_use]
pub fn token_hash(token: &str) -> String {
    URL_SAFE_NO_PAD.encode(<sha2::Sha256 as sha2::Digest>::digest(token.as_bytes()))
}

/// Normalizes an `htu` for comparison (RFC 9449, section 4.3): a lower-case
/// scheme and host, no default port, no query and no fragment. `None` for a
/// URL that does not parse, or that is not `http` or `https`.
#[must_use]
pub fn normalize_htu(url: &str) -> Option<String> {
    let mut u = url::Url::parse(url).ok()?;
    if !matches!(u.scheme(), "http" | "https") || u.host().is_none() {
        return None;
    }
    u.set_query(None);
    u.set_fragment(None);
    Some(u.to_string())
}

/// The request that a proof must name.
#[derive(Debug, Clone, Copy)]
pub struct ProofRequest<'a> {
    /// The HTTP method, in upper case.
    pub method: &'a str,
    /// The URLs of this request that the proof can name: the URL under the
    /// configured server URL, and the URL that the client used when the
    /// router is nested. Each is normalized with [`normalize_htu`].
    pub urls: &'a [String],
    /// The access token that the request sends. `None` at the token
    /// endpoint, where a proof has no `ath` (RFC 9449, section 4.3).
    pub token: Option<&'a str>,
    /// The time now, in milliseconds since the epoch.
    pub now_ms: u64,
}

/// A proof that [`check_proof`] accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedProof {
    /// The JWK SHA-256 thumbprint of the key of the proof (RFC 7638).
    pub jkt: String,
    /// The unique id of the proof.
    pub jti: String,
    /// The time of the proof, in milliseconds since the epoch.
    pub iat_ms: u64,
}

impl CheckedProof {
    /// The time until which the store keeps the `jti`: after it, the proof
    /// is too old, so a replay fails the age check.
    #[must_use]
    pub const fn keep_until_ms(&self) -> u64 {
        self.iat_ms.saturating_add(DPOP_MAX_AGE_MS)
    }
}

/// Checks one DPoP proof against `request`. Returns the checked proof, or
/// a `DPOP_*` verdict. The caller still checks that the `jti` is new and
/// that the key is the key of the grant.
///
/// # Errors
///
/// A `DPOP_*` verdict other than [`DPOP_ACCEPT`].
pub fn check_proof(
    proof: &str,
    request: &ProofRequest<'_>,
) -> std::result::Result<CheckedProof, u8> {
    let jwt = Jwt::parse(proof).map_err(|_| DPOP_NOT_SIGNED)?;
    let key = jwt.header_value("jwk").and_then(PublicJwk::from_value);
    let signed =
        jwt.header_str("typ") == Some(DPOP_TYP) && key.as_ref().is_some_and(|k| k.verify(&jwt));
    let jti = jwt
        .claim_str("jti")
        .filter(|j| !j.is_empty() && j.chars().count() <= MAX_JTI_CHARS);
    let (Some(key), Some(jti), Some(iat_ms)) = (key.filter(|_| signed), jti, jwt.time_ms("iat"))
    else {
        return Err(if signed {
            DPOP_WRONG_REQUEST
        } else {
            DPOP_NOT_SIGNED
        });
    };
    let htu = jwt.claim_str("htu").and_then(normalize_htu);
    let request_ok = jwt.claim_str("htm") == Some(request.method)
        && htu.is_some_and(|h| request.urls.contains(&h));
    let ath = jwt.claim_str("ath");
    let token_ok = request.token.map_or_else(
        || ath.is_none(),
        |token| ath == Some(token_hash(token).as_str()),
    );
    let verdict = dpop_proof_check(
        true,
        request_ok,
        token_ok,
        request.now_ms,
        iat_ms,
        DPOP_MAX_AGE_MS,
        DPOP_SKEW_MS,
    );
    if verdict == DPOP_ACCEPT {
        Ok(CheckedProof {
            jkt: key.thumbprint().to_owned(),
            jti: jti.to_owned(),
            iat_ms,
        })
    } else {
        Err(verdict)
    }
}

/// The private part of a [`DpopKey`].
#[derive(Clone)]
enum Signer {
    /// A PEM RSA key.
    Rs256(Secret),
    /// A P-256 key.
    Es256(Es256Key),
}

/// A key that makes DPoP proofs for a client: an RSA key for RS256, or a
/// P-256 key for ES256.
#[derive(Clone)]
pub struct DpopKey {
    signer: Signer,
    jwk: Value,
    jkt: String,
    clock: Arc<dyn Clock>,
    entropy: Arc<dyn Entropy>,
}

impl std::fmt::Debug for DpopKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DpopKey")
            .field("jkt", &self.jkt)
            .finish_non_exhaustive()
    }
}

impl DpopKey {
    /// Makes a key from a PEM RSA private key (PKCS#1 or PKCS#8) of 2048 to
    /// 8192 bits. The clock gives `iat`, and the entropy gives `jti`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a key that is not an RSA PEM key of a good
    /// size.
    pub fn from_rsa_pem(
        pem: Secret,
        clock: Arc<dyn Clock>,
        entropy: Arc<dyn Entropy>,
    ) -> Result<Self> {
        let bad = || Error::Invalid("the DPoP key is not an RSA PEM key".to_owned());
        let (n, e) = crate::sig::rs256_public(pem.expose()).map_err(|_| bad())?;
        let jwk = json!({
            "kty": "RSA",
            "n": URL_SAFE_NO_PAD.encode(&n),
            "e": URL_SAFE_NO_PAD.encode(&e),
        });
        let public = PublicJwk::from_value(&jwk).ok_or_else(bad)?;
        if !(crate::sig::RSA_MIN_BITS..=crate::sig::RSA_MAX_BITS).contains(&(n.len() * 8)) {
            return Err(bad());
        }
        Ok(Self {
            jkt: public.thumbprint().to_owned(),
            signer: Signer::Rs256(pem),
            jwk,
            clock,
            entropy,
        })
    }

    /// Makes a key from a P-256 private key: the base64url of its 32 bytes,
    /// as the `d` of a JWK. The clock gives `iat`, and the entropy gives
    /// `jti`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a value that is not a P-256 private key.
    pub fn from_p256(d: &Secret, clock: Arc<dyn Clock>, entropy: Arc<dyn Entropy>) -> Result<Self> {
        let key = Es256Key::from_secret(d)
            .ok_or_else(|| Error::Invalid("the DPoP key is not a P-256 private key".to_owned()))?;
        Ok(Self {
            jkt: key.thumbprint().to_owned(),
            jwk: key.jwk().clone(),
            signer: Signer::Es256(key),
            clock,
            entropy,
        })
    }

    /// The JWK SHA-256 thumbprint of the key: the `dpop_jkt` of a grant
    /// that this key holds.
    #[must_use]
    pub fn jkt(&self) -> &str {
        &self.jkt
    }

    /// The public JWK.
    #[must_use]
    pub const fn jwk(&self) -> &Value {
        &self.jwk
    }

    /// Makes a proof for one request: `method` to `url`, with `token`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the key does not sign.
    pub fn proof(&self, method: &str, url: &str, token: &str) -> Result<String> {
        self.proof_with(method, url, Some(token), None)
    }

    /// Makes a proof for one request. A token endpoint request has no
    /// `token`. `nonce` is the last `DPoP-Nonce` of the server (RFC 9449,
    /// sections 8 and 9).
    ///
    /// # Errors
    ///
    /// The errors of [`Self::proof`].
    pub fn proof_with(
        &self,
        method: &str,
        url: &str,
        token: Option<&str>,
        nonce: Option<&str>,
    ) -> Result<String> {
        let htu = normalize_htu(url).unwrap_or_else(|| url.to_owned());
        let mut claims = json!({
            "jti": self.entropy.hex(16),
            "htm": method.to_ascii_uppercase(),
            "htu": htu,
            "iat": self.clock.now_ms() / 1000,
        });
        if let Some(token) = token {
            claims["ath"] = token_hash(token).into();
        }
        if let Some(nonce) = nonce {
            claims["nonce"] = nonce.into();
        }
        let mut header = json!({"typ": DPOP_TYP, "jwk": self.jwk});
        let pem = match &self.signer {
            Signer::Es256(key) => return key.sign(header, &claims),
            Signer::Rs256(pem) => pem,
        };
        header["alg"] = "RS256".into();
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let sig = crate::sig::rs256_sign(pem.expose(), input.as_bytes())
            .map_err(|_| Error::Invalid("the DPoP key does not sign".to_owned()))?;
        Ok(format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig)))
    }
}

#[cfg(all(test, feature = "aws-lc"))]
#[allow(clippy::unwrap_used, reason = "test helpers")]
mod tests {
    use super::*;
    use crate::clock::{ManualClock, SeqEntropy};
    use crate::jwt::testing::SigningKey;
    use crate::policy::{DPOP_NOT_YET_VALID, DPOP_TOO_OLD, DPOP_WRONG_TOKEN};

    const URL: &str = "https://sm.example.com/grant/proxy/github/user";
    const NOW: u64 = 1_800_000_000_000;

    fn urls() -> Vec<String> {
        vec![normalize_htu(URL).unwrap()]
    }

    fn claims(token: &str) -> Value {
        json!({
            "jti": "j1", "htm": "GET", "htu": URL, "iat": NOW / 1000,
            "ath": token_hash(token),
        })
    }

    fn proof_of(key: &SigningKey, header: &Value, claims: &Value) -> String {
        let mut h = header.clone();
        h["jwk"] = key.jwk();
        key.sign(&h, claims)
    }

    const fn request<'a>(urls: &'a [String], token: &'a str) -> ProofRequest<'a> {
        ProofRequest {
            method: "GET",
            urls,
            token: Some(token),
            now_ms: NOW,
        }
    }

    #[test]
    fn a_token_endpoint_proof_has_no_ath() {
        let key = SigningKey::p256("p");
        let urls = urls();
        let mut c = claims("smg_t");
        let at_token = ProofRequest {
            token: None,
            ..request(&urls, "smg_t")
        };
        // A proof with an `ath` names an access token: not here.
        let p = proof_of(&key, &json!({"typ": DPOP_TYP}), &c);
        assert_eq!(check_proof(&p, &at_token), Err(DPOP_WRONG_TOKEN));
        c.as_object_mut().unwrap().remove("ath");
        let p = proof_of(&key, &json!({"typ": DPOP_TYP}), &c);
        assert!(check_proof(&p, &at_token).is_ok());
        // A resource request needs the `ath`.
        assert_eq!(
            check_proof(&p, &request(&urls, "smg_t")),
            Err(DPOP_WRONG_TOKEN)
        );
    }

    #[test]
    fn the_htu_is_normalized() {
        assert_eq!(
            normalize_htu("HTTPS://SM.example.com:443/a/b?x=1#f").as_deref(),
            Some("https://sm.example.com/a/b")
        );
        assert_eq!(
            normalize_htu("http://h:8080/p").as_deref(),
            Some("http://h:8080/p")
        );
        assert_eq!(normalize_htu("ftp://h/p"), None);
        assert_eq!(normalize_htu("not a url"), None);
    }

    #[test]
    fn a_good_proof_of_each_algorithm_passes() {
        for key in [SigningKey::p256("p"), SigningKey::rsa("r")] {
            let urls = urls();
            let p = proof_of(&key, &json!({"typ": DPOP_TYP}), &claims("smg_t"));
            let checked = check_proof(&p, &request(&urls, "smg_t")).unwrap();
            let jkt = PublicJwk::from_value(&key.jwk()).unwrap();
            assert_eq!(checked.jkt, jkt.thumbprint());
            assert_eq!(checked.jti, "j1");
            assert_eq!(checked.keep_until_ms(), NOW + DPOP_MAX_AGE_MS);
        }
    }

    #[test]
    fn each_wrong_part_is_refused() {
        let key = SigningKey::p256("p");
        let urls = urls();
        let good = json!({"typ": DPOP_TYP});
        let check =
            |h: &Value, c: &Value| check_proof(&proof_of(&key, h, c), &request(&urls, "smg_t"));
        let mut c = claims("smg_t");
        // The type.
        assert_eq!(check(&json!({"typ": "JWT"}), &c), Err(DPOP_NOT_SIGNED));
        // The method, the URL and the token.
        c["htm"] = json!("POST");
        assert_eq!(check(&good, &c), Err(DPOP_WRONG_REQUEST));
        c = claims("smg_t");
        c["htu"] = json!("https://sm.example.com/grant/proxy/github/other");
        assert_eq!(check(&good, &c), Err(DPOP_WRONG_REQUEST));
        c = claims("smg_other");
        assert_eq!(check(&good, &c), Err(DPOP_WRONG_TOKEN));
        // The query of the URL does not count.
        c = claims("smg_t");
        c["htu"] = json!(format!("{URL}?page=2"));
        assert!(check(&good, &c).is_ok());
        // The times.
        c = claims("smg_t");
        c["iat"] = json!((NOW + DPOP_SKEW_MS + 1000) / 1000);
        assert_eq!(check(&good, &c), Err(DPOP_NOT_YET_VALID));
        c["iat"] = json!((NOW - DPOP_MAX_AGE_MS) / 1000);
        assert_eq!(check(&good, &c), Err(DPOP_TOO_OLD));
        // No jti, or no iat.
        for drop in ["jti", "iat"] {
            let mut c = claims("smg_t");
            c.as_object_mut().unwrap().remove(drop);
            assert_eq!(check(&good, &c), Err(DPOP_WRONG_REQUEST), "{drop}");
        }
    }

    #[test]
    fn a_proof_with_a_private_key_or_another_signer_is_refused() {
        let key = SigningKey::p256("p");
        let other = SigningKey::p256("o");
        let urls = urls();
        // The header names one key, and another key signs.
        let mut h = json!({"typ": DPOP_TYP, "jwk": key.jwk()});
        let forged = other.sign(&h, &claims("smg_t"));
        assert_eq!(
            check_proof(&forged, &request(&urls, "smg_t")),
            Err(DPOP_NOT_SIGNED)
        );
        // A private member in the header key.
        h["jwk"]["d"] = json!("AAAA");
        let p = key.sign(&h, &claims("smg_t"));
        assert_eq!(
            check_proof(&p, &request(&urls, "smg_t")),
            Err(DPOP_NOT_SIGNED)
        );
        // No key in the header.
        let p = key.sign(&json!({"typ": DPOP_TYP}), &claims("smg_t"));
        assert_eq!(
            check_proof(&p, &request(&urls, "smg_t")),
            Err(DPOP_NOT_SIGNED)
        );
        assert_eq!(
            check_proof("not a jwt", &request(&urls, "smg_t")),
            Err(DPOP_NOT_SIGNED)
        );
    }

    #[test]
    fn a_client_key_makes_proofs_that_pass() {
        let pem = include_str!("../tests/data/test-only-rsa-pkcs8.pem");
        let clock = Arc::new(ManualClock::new(crate::clock::from_ms(NOW)));
        let key = DpopKey::from_rsa_pem(
            Secret::new(pem.to_owned()),
            clock,
            Arc::new(SeqEntropy::default()),
        )
        .unwrap();
        let urls = urls();
        let p = key.proof("get", &format!("{URL}?q=1"), "smg_t").unwrap();
        let checked = check_proof(&p, &request(&urls, "smg_t")).unwrap();
        assert_eq!(checked.jkt, key.jkt());
        let second = key.proof("GET", URL, "smg_t").unwrap();
        assert_ne!(
            check_proof(&second, &request(&urls, "smg_t")).unwrap().jti,
            checked.jti
        );
        assert!(!format!("{key:?}").contains("PRIVATE"));
        assert!(
            DpopKey::from_rsa_pem(
                Secret::new("nope".to_owned()),
                Arc::new(ManualClock::new(crate::clock::from_ms(NOW))),
                Arc::new(SeqEntropy::default()),
            )
            .is_err()
        );
    }

    #[test]
    fn a_p256_key_makes_proofs_with_a_nonce() {
        let made = Es256Key::first(|_| rand::random()).unwrap();
        let clock = Arc::new(ManualClock::new(crate::clock::from_ms(NOW)));
        let key = DpopKey::from_p256(
            made.secret(),
            clock.clone(),
            Arc::new(SeqEntropy::default()),
        )
        .unwrap();
        let urls = urls();
        let p = key.proof("GET", URL, "smg_t").unwrap();
        let checked = check_proof(&p, &request(&urls, "smg_t")).unwrap();
        assert_eq!(checked.jkt, key.jkt());
        assert_eq!(Jwt::parse(&p).unwrap().claim_str("nonce"), None);
        // A token endpoint proof: no `ath`, with the nonce of the server.
        let p = key.proof_with("GET", URL, None, Some("n-1")).unwrap();
        let at_token = ProofRequest {
            token: None,
            ..request(&urls, "smg_t")
        };
        assert!(check_proof(&p, &at_token).is_ok());
        let jwt = Jwt::parse(&p).unwrap();
        assert_eq!(jwt.claim_str("nonce"), Some("n-1"));
        assert_eq!(jwt.header_str("alg"), Some("ES256"));
        // The private part is in no output.
        assert!(key.jwk().get("d").is_none());
        assert!(!format!("{key:?} {made:?}").contains(made.secret().expose()));
        for bad in ["", "AAAA", "not base64!"] {
            let bad = Secret::new(bad.to_owned());
            assert!(
                DpopKey::from_p256(&bad, clock.clone(), Arc::new(SeqEntropy::default())).is_err()
            );
        }
        assert!(Es256Key::first(|_| [0; 32]).is_err());
    }
}
