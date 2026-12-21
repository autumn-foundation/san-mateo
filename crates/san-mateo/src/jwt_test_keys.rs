//! Test keys that sign JWTs: RS256 and ES256, with their public JWKs.
//!
//! Only tests use this file. `jwt.rs` includes it as `jwt::testing`, and
//! the integration tests include it with `#[path]`.

#![allow(clippy::unwrap_used, dead_code)]

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _, RSA_PKCS1_SHA256,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};

/// A key that signs JWTs, with its public JWK.
pub enum SigningKey {
    /// An RSA 2048 key for RS256.
    Rsa(aws_lc_rs::rsa::KeyPair, String),
    /// A P-256 key for ES256.
    P256(EcdsaKeyPair, String),
}

impl SigningKey {
    /// Makes an RSA 2048 key with this key id.
    ///
    /// # Panics
    ///
    /// When the key cannot be made. Tests only.
    #[must_use]
    pub fn rsa(kid: &str) -> Self {
        let k = aws_lc_rs::rsa::KeyPair::generate(KeySize::Rsa2048).unwrap();
        Self::Rsa(k, kid.to_owned())
    }

    /// Makes a P-256 key with this key id.
    ///
    /// # Panics
    ///
    /// When the key cannot be made. Tests only.
    #[must_use]
    pub fn p256(kid: &str) -> Self {
        let k = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        Self::P256(k, kid.to_owned())
    }

    /// The public JWK.
    #[must_use]
    pub fn jwk(&self) -> Value {
        match self {
            Self::Rsa(k, kid) => {
                let public = k.public_key();
                json!({
                    "kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
                    "n": URL_SAFE_NO_PAD.encode(public.modulus().big_endian_without_leading_zero()),
                    "e": URL_SAFE_NO_PAD.encode(public.exponent().big_endian_without_leading_zero()),
                })
            }
            Self::P256(k, kid) => {
                let point = k.public_key().as_ref();
                json!({
                    "kty": "EC", "crv": "P-256", "kid": kid, "alg": "ES256",
                    "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
                    "y": URL_SAFE_NO_PAD.encode(&point[33..65]),
                })
            }
        }
    }

    /// A key set with this key only.
    #[must_use]
    pub fn jwks(&self) -> Value {
        json!({"keys": [self.jwk()]})
    }

    /// Signs `claims` with `header` (the key adds `alg` and `kid`).
    ///
    /// # Panics
    ///
    /// When the key cannot sign. Tests only.
    #[must_use]
    pub fn sign(&self, header: &Value, claims: &Value) -> String {
        let mut header = header.clone();
        let (alg, kid) = match self {
            Self::Rsa(_, kid) => ("RS256", kid),
            Self::P256(_, kid) => ("ES256", kid),
        };
        header["alg"] = json!(alg);
        if header.get("kid").is_none() {
            header["kid"] = json!(kid);
        }
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let rng = SystemRandom::new();
        let sig = match self {
            Self::Rsa(k, _) => {
                let mut sig = vec![0; k.public_modulus_len()];
                k.sign(&RSA_PKCS1_SHA256, &rng, input.as_bytes(), &mut sig)
                    .unwrap();
                sig
            }
            Self::P256(k, _) => k.sign(&rng, input.as_bytes()).unwrap().as_ref().to_vec(),
        };
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
    }
}

/// A PKCS#8 PEM of a new RSA 2048 key, for a key that signs inside San
/// Mateo, such as the key of the transaction tokens.
///
/// # Panics
///
/// When the key cannot be made. Tests only.
#[must_use]
pub fn rsa_pem() -> String {
    use aws_lc_rs::encoding::{AsDer as _, Pkcs8V1Der};
    let key = aws_lc_rs::rsa::KeyPair::generate(KeySize::Rsa2048).unwrap();
    let der: Pkcs8V1Der<'_> = key.as_der().unwrap();
    let b64 = base64::engine::general_purpose::STANDARD.encode(der.as_ref());
    let lines: Vec<&str> = b64
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        lines.join("\n")
    )
}
