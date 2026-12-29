//! Public key signatures: RS256 signing and its public key, and RS256,
//! ES256 and Ed25519 checks.
//!
//! Two backends give the same five functions (ADR 0028):
//!
//! - `aws-lc`: aws-lc-rs, a C library. Servers and desktop apps use it.
//! - `rustcrypto`: `rsa` 0.10, `p256` and `ed25519-dalek`, pure Rust. A WebAssembly host,
//!   such as a Cloudflare Worker, uses it.
//!
//! When both features are on, `aws-lc` is in use. RSA PKCS#1 v1.5 is
//! deterministic, so the tests require the same signature bytes from both
//! backends.

#[cfg(not(any(feature = "aws-lc", feature = "rustcrypto")))]
compile_error!("san-mateo needs a signature backend: turn on the `aws-lc` or `rustcrypto` feature");

use std::borrow::Cow;

/// The smallest RSA modulus that a check accepts, in bits.
pub const RSA_MIN_BITS: usize = 2048;
/// The largest RSA modulus that a check accepts, in bits.
pub const RSA_MAX_BITS: usize = 8192;

/// The private key is not a valid RSA PEM key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadKey;

/// Returns the size of a big-endian unsigned integer in bits.
fn bit_len(bytes: &[u8]) -> usize {
    let skip = bytes.iter().take_while(|b| **b == 0).count();
    let rest = &bytes[skip..];
    rest.first()
        .map_or(0, |top| rest.len() * 8 - top.leading_zeros() as usize)
}

/// Returns `true` when `n` is a modulus of [`RSA_MIN_BITS`] to
/// [`RSA_MAX_BITS`] bits.
fn rsa_size_ok(n: &[u8]) -> bool {
    (RSA_MIN_BITS..=RSA_MAX_BITS).contains(&bit_len(n))
}

#[cfg(feature = "aws-lc")]
mod aws {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::rsa::KeyPair;
    use aws_lc_rs::signature::KeyPair as _;
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_FIXED, ED25519, RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_SHA256,
        RsaPublicKeyComponents, UnparsedPublicKey,
    };
    use rustls_pki_types::PrivateKeyDer;
    use rustls_pki_types::pem::PemObject as _;

    use super::BadKey;

    fn key_pair(pem: &str) -> Result<KeyPair, BadKey> {
        let der = PrivateKeyDer::from_pem_slice(pem.trim().as_bytes()).map_err(|_| BadKey)?;
        match &der {
            PrivateKeyDer::Pkcs1(k) => KeyPair::from_der(k.secret_pkcs1_der()),
            PrivateKeyDer::Pkcs8(k) => KeyPair::from_pkcs8(k.secret_pkcs8_der()),
            _ => return Err(BadKey),
        }
        .map_err(|_| BadKey)
    }

    pub fn rs256_public(pem: &str) -> Result<(Vec<u8>, Vec<u8>), BadKey> {
        let key = key_pair(pem)?;
        let public = key.public_key();
        Ok((
            public.modulus().big_endian_without_leading_zero().to_vec(),
            public.exponent().big_endian_without_leading_zero().to_vec(),
        ))
    }

    pub fn rs256_sign(pem: &str, message: &[u8]) -> Result<Vec<u8>, BadKey> {
        let key = key_pair(pem)?;
        let mut out = vec![0; key.public_modulus_len()];
        key.sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), message, &mut out)
            .map_err(|_| BadKey)?;
        Ok(out)
    }

    pub fn rs256_verify(n: &[u8], e: &[u8], message: &[u8], signature: &[u8]) -> bool {
        RsaPublicKeyComponents { n, e }
            .verify(&RSA_PKCS1_2048_8192_SHA256, message, signature)
            .is_ok()
    }

    pub fn es256_verify(point: &[u8], message: &[u8], signature: &[u8]) -> bool {
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
            .verify(message, signature)
            .is_ok()
    }

    pub fn ed25519_verify(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
        UnparsedPublicKey::new(&ED25519, public)
            .verify(message, signature)
            .is_ok()
    }
}

// With both features, `aws-lc` is in use and only the tests call `rc`.
#[cfg(all(feature = "rustcrypto", any(test, not(feature = "aws-lc"))))]
mod rc {
    use p256::ecdsa::signature::Verifier as _;
    use rsa::pkcs1::DecodeRsaPrivateKey as _;
    use rsa::pkcs1v15::{Signature, SigningKey, VerifyingKey};
    use rsa::pkcs8::DecodePrivateKey as _;
    use rsa::sha2::Sha256;
    use rsa::signature::{SignatureEncoding as _, Signer as _};
    use rsa::traits::PublicKeyParts as _;
    use rsa::{BoxedUint, PrivateKey, PublicKey};

    use super::{BadKey, rsa_size_ok};

    fn private_key(pem: &str) -> Result<PrivateKey, BadKey> {
        let pem = pem.trim();
        PrivateKey::from_pkcs1_pem(pem)
            .or_else(|_| PrivateKey::from_pkcs8_pem(pem))
            .map_err(|_| BadKey)
    }

    pub fn rs256_public(pem: &str) -> Result<(Vec<u8>, Vec<u8>), BadKey> {
        let key = private_key(pem)?;
        Ok((key.n_bytes().to_vec(), key.e_bytes().to_vec()))
    }

    pub fn rs256_sign(pem: &str, message: &[u8]) -> Result<Vec<u8>, BadKey> {
        let key = private_key(pem)?;
        let signer = SigningKey::<Sha256>::new(key);
        let sig = signer.try_sign(message).map_err(|_| BadKey)?;
        Ok(sig.to_vec())
    }

    pub fn rs256_verify(n: &[u8], e: &[u8], message: &[u8], signature: &[u8]) -> bool {
        if !rsa_size_ok(n) {
            return false;
        }
        let Ok(key) = PublicKey::new(
            BoxedUint::from_be_slice_vartime(n),
            BoxedUint::from_be_slice_vartime(e),
        ) else {
            return false;
        };
        let Ok(sig) = Signature::try_from(signature) else {
            return false;
        };
        rsa::signature::Verifier::verify(&VerifyingKey::<Sha256>::new(key), message, &sig).is_ok()
    }

    pub fn es256_verify(point: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let Ok(key) = p256::ecdsa::VerifyingKey::from_sec1_bytes(point) else {
            return false;
        };
        let Ok(sig) = p256::ecdsa::Signature::from_slice(signature) else {
            return false;
        };
        key.verify(message, &sig).is_ok()
    }

    pub fn ed25519_verify(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let Ok(key) = ed25519_dalek::VerifyingKey::try_from(public) else {
            return false;
        };
        let Ok(sig) = ed25519_dalek::Signature::from_slice(signature) else {
            return false;
        };
        key.verify_strict(message, &sig).is_ok()
    }
}

#[cfg(feature = "aws-lc")]
use aws as backend;
#[cfg(all(feature = "rustcrypto", not(feature = "aws-lc")))]
use rc as backend;

/// Gives a PEM key its line breaks back. A one-line input drops them, and
/// a JSON file shows them as `\n`. Text that is not one PEM block, and an
/// encrypted block with its own headers, stays as it is: the parser
/// decides.
fn with_line_breaks(pem: &str) -> Cow<'_, str> {
    let parts = || {
        let text = pem.trim().strip_prefix("-----BEGIN ")?;
        let (label, text) = text.split_once("-----")?;
        let (body, _) = text.split_once("-----END ")?;
        Some((label, body))
    };
    let Some((label, body)) = parts().filter(|(_, body)| !body.contains(':')) else {
        return Cow::Borrowed(pem);
    };
    let body: String = body
        .replace("\\r", "")
        .replace("\\n", "")
        .split_whitespace()
        .collect();
    let mut out = format!("-----BEGIN {label}-----\n");
    for (i, c) in body.chars().enumerate() {
        if i > 0 && i % 64 == 0 {
            out.push('\n');
        }
        out.push(c);
    }
    out.push_str("\n-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    Cow::Owned(out)
}

/// Signs `message` with RSA PKCS#1 v1.5 and SHA-256. The key is a PEM
/// private key: PKCS#1 (`RSA PRIVATE KEY`) or PKCS#8 (`PRIVATE KEY`).
///
/// # Errors
///
/// [`BadKey`] for a key that is not an RSA PEM key.
pub fn rs256_sign(pem: &str, message: &[u8]) -> Result<Vec<u8>, BadKey> {
    backend::rs256_sign(&with_line_breaks(pem), message)
}

/// The public key `(n, e)` of a PEM RSA private key, both big-endian with
/// no leading zero bytes. A JWK of the key holds them as `n` and `e`.
///
/// # Errors
///
/// [`BadKey`] for a key that is not an RSA PEM key.
pub fn rs256_public(pem: &str) -> Result<(Vec<u8>, Vec<u8>), BadKey> {
    backend::rs256_public(&with_line_breaks(pem))
}

/// Checks an RS256 signature with the public key `(n, e)`, both big-endian.
/// The modulus must have [`RSA_MIN_BITS`] to [`RSA_MAX_BITS`] bits.
#[must_use]
pub fn rs256_verify(n: &[u8], e: &[u8], message: &[u8], signature: &[u8]) -> bool {
    rsa_size_ok(n) && backend::rs256_verify(n, e, message, signature)
}

/// Checks an ES256 signature (`r || s`, 64 bytes) with an uncompressed
/// SEC1 point on P-256.
#[must_use]
pub fn es256_verify(point: &[u8], message: &[u8], signature: &[u8]) -> bool {
    backend::es256_verify(point, message, signature)
}

/// Checks an Ed25519 signature (64 bytes) with a public key of 32 bytes.
#[must_use]
pub fn ed25519_verify(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    backend::ed25519_verify(public, message, signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bit_len_counts_from_the_top_set_bit() {
        assert_eq!(bit_len(&[]), 0);
        assert_eq!(bit_len(&[0, 0]), 0);
        assert_eq!(bit_len(&[1]), 1);
        assert_eq!(bit_len(&[0, 0x80, 0]), 16);
        assert_eq!(bit_len(&[0x7f; 256]), 2047);
        assert!(!rsa_size_ok(&[0x7f; 256]));
        assert!(rsa_size_ok(&[0x80; 256]));
        assert!(rsa_size_ok(&[0xff; 1024]));
        assert!(!rsa_size_ok(&[0x01; 1025]));
    }

    #[test]
    fn a_bad_pem_is_refused() {
        assert_eq!(rs256_sign("not a key", b"m"), Err(BadKey));
        assert_eq!(rs256_public("not a key"), Err(BadKey));
        assert_eq!(
            rs256_sign(
                "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----",
                b"m"
            ),
            Err(BadKey)
        );
    }

    #[test]
    fn a_key_that_lost_its_line_breaks_signs() {
        let pem = crate::jwt::testing::rsa_pem();
        let want = rs256_sign(&pem, b"m");
        assert!(want.is_ok());
        // A one-line input drops the line breaks. A JSON file and many
        // provider pages show them as `\\n`. A paste can make them spaces.
        for joint in ["", " ", "\\n", "\\r\\n", "\r\n"] {
            let pasted = pem.trim().replace('\n', joint);
            assert!(rs256_sign(&pasted, b"m") == want, "joined with {joint:?}");
            assert_eq!(rs256_public(&pasted), rs256_public(&pem), "{joint:?}");
        }
    }

    #[test]
    fn bad_public_keys_never_pass() {
        assert!(!rs256_verify(&[0xff; 256], &[1, 0, 1], b"m", &[0; 256]));
        assert!(!rs256_verify(&[0xff; 128], &[1, 0, 1], b"m", &[0; 128]));
        assert!(!es256_verify(&[4; 65], b"m", &[0; 64]));
        assert!(!es256_verify(&[], b"m", &[]));
        assert!(!ed25519_verify(&[], b"m", &[]));
        assert!(!ed25519_verify(&[1; 31], b"m", &[0; 64]));
        assert!(!ed25519_verify(&[0xff; 32], b"m", &[0; 64]));
    }

    /// RFC 8032, section 7.1, test 2.
    #[test]
    fn the_rfc_8032_ed25519_vector_passes() {
        let public =
            hex::decode("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
                .unwrap();
        let sig = hex::decode(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        )
        .unwrap();
        assert!(ed25519_verify(&public, &[0x72], &sig));
        assert!(!ed25519_verify(&public, &[0x73], &sig));
    }

    /// Both backends on: they must agree byte for byte.
    #[cfg(all(feature = "aws-lc", feature = "rustcrypto"))]
    mod both {
        use aws_lc_rs::encoding::AsDer as _;
        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::rsa::KeySize;
        use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
        use base64::Engine as _;

        use super::super::{aws, rc};

        /// A PKCS#8 PEM of a new RSA key, and its `(n, e)`.
        fn rsa_key(size: KeySize) -> (String, Vec<u8>, Vec<u8>) {
            let k = aws_lc_rs::rsa::KeyPair::generate(size).unwrap();
            let der = k.as_der().unwrap();
            let der: aws_lc_rs::encoding::Pkcs8V1Der<'_> = der;
            let b64 = base64::engine::general_purpose::STANDARD.encode(der.as_ref());
            let lines: Vec<&str> = b64
                .as_bytes()
                .chunks(64)
                .map(|c| std::str::from_utf8(c).unwrap())
                .collect();
            let pem = format!(
                "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
                lines.join("\n")
            );
            let public = k.public_key();
            let n = public.modulus().big_endian_without_leading_zero().to_vec();
            let e = public.exponent().big_endian_without_leading_zero().to_vec();
            (pem, n, e)
        }

        #[test]
        fn rs256_signatures_are_the_same_bytes_and_cross_check() {
            for size in [KeySize::Rsa2048, KeySize::Rsa3072] {
                let (pem, n, e) = rsa_key(size);
                assert_eq!(aws::rs256_public(&pem), Ok((n.clone(), e.clone())));
                assert_eq!(rc::rs256_public(&pem), Ok((n.clone(), e.clone())));
                let message = b"header.payload";
                let a = aws::rs256_sign(&pem, message).unwrap();
                let r = rc::rs256_sign(&pem, message).unwrap();
                assert_eq!(a, r);
                assert_eq!(aws::rs256_public(&pem).unwrap(), (n.clone(), e.clone()));
                assert_eq!(rc::rs256_public(&pem).unwrap(), (n.clone(), e.clone()));
                assert!(aws::rs256_verify(&n, &e, message, &r));
                assert!(rc::rs256_verify(&n, &e, message, &a));
                assert!(!rc::rs256_verify(&n, &e, b"header.other", &a));
                let mut flipped = a.clone();
                flipped[10] ^= 1;
                assert!(!rc::rs256_verify(&n, &e, message, &flipped));
            }
        }

        #[test]
        fn both_match_openssl_for_both_pem_forms() {
            // `printf hello | openssl dgst -sha256 -sign <key>`, base64url.
            let want = "IeW2DMbou9KxFB4zj5JNVo2hDjYTLsPm3YcUzpElwigckNt77l2vtbIBWkJz94JnqF2xvSS4BWxyS7ZjFN35N1-mzqVpCHLsND1qK5sM21HB1T0K47lR2owDhjmFmZi6Xsrj-MadVQp1vt-XRcABSSbIQNle0lQhVPfqXLZez9pPmXcxwzm77aB-4bbrXok2_tSiE3s40wI56rB_69DxeT1wBne-QyypacH_zLd_J9a6xGtP0UAMljIjkc7YWR_EgwrM-PM-1LHxaBBnXyPUawUuAUmlgbECj1IKN1qBQ8OO3SzADjTQZutHCHpKsBc-WiQpmYJKIgJjlZUNjdYXGA";
            let pkcs1 = include_str!("../tests/data/test-only-rsa-pkcs1.pem");
            let pkcs8 = include_str!("../tests/data/test-only-rsa-pkcs8.pem");
            let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
            for pem in [pkcs1, pkcs8] {
                assert_eq!(b64.encode(aws::rs256_sign(pem, b"hello").unwrap()), want);
                assert_eq!(b64.encode(rc::rs256_sign(pem, b"hello").unwrap()), want);
                assert_eq!(aws::rs256_public(pem), rc::rs256_public(pem));
            }
        }

        #[test]
        fn es256_signatures_cross_check() {
            let rng = SystemRandom::new();
            let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
            let k =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref()).unwrap();
            let point = k.public_key().as_ref().to_vec();
            // ECDSA is randomized: many signatures cover high and low `s`.
            for i in 0..32_u8 {
                let message = [i; 9];
                let sig = k.sign(&rng, &message).unwrap();
                assert!(aws::es256_verify(&point, &message, sig.as_ref()));
                assert!(rc::es256_verify(&point, &message, sig.as_ref()), "{i}");
                assert!(!rc::es256_verify(&point, b"other", sig.as_ref()));
            }
        }

        #[test]
        fn ed25519_signatures_cross_check() {
            use aws_lc_rs::signature::Ed25519KeyPair;
            for i in 0..32_u8 {
                let k = Ed25519KeyPair::generate().unwrap();
                let public = k.public_key().as_ref().to_vec();
                let message = [i; 9];
                let sig = k.sign(&message);
                assert!(aws::ed25519_verify(&public, &message, sig.as_ref()));
                assert!(rc::ed25519_verify(&public, &message, sig.as_ref()), "{i}");
                assert!(!aws::ed25519_verify(&public, b"other", sig.as_ref()));
                assert!(!rc::ed25519_verify(&public, b"other", sig.as_ref()));
            }
        }

        #[test]
        fn both_refuse_a_small_rsa_key() {
            let (_, n, e) = rsa_key(KeySize::Rsa2048);
            let short = &n[..128];
            assert!(!super::super::rs256_verify(short, &e, b"m", &[0; 128]));
            assert!(!rc::rs256_verify(short, &e, b"m", &[0; 128]));
        }
    }
}
