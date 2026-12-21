//! The bytes that San Mateo stores or sends do not change when a crypto
//! dependency moves to a new version.
//!
//! A database holds sealed secrets and lookup hashes from earlier
//! releases, and providers check the webhook signatures. The values here
//! come from `aes-gcm` 0.10, `hmac` 0.12 and `sha2` 0.10. A new version of
//! these crates must open, find and sign with the same bytes.

#![allow(clippy::unwrap_used, missing_docs)]

use san_mateo::KeyRing;

/// The ring of the pinned values.
fn ring() -> KeyRing {
    KeyRing::new("k1", [7_u8; 32]).unwrap()
}

#[test]
fn a_secret_sealed_by_an_earlier_release_opens() {
    let sealed = "sm1.k1.jLhgFn6HU7roxxBp.le5jRLfglYdnsJOFJCtHBGJ3-SI3XKnX070FmfG9GY9dx7w";
    let opened = ring().open(sealed, b"connections|env|c1").unwrap();
    assert!(
        opened == b"refresh-token-value",
        "the sealed value did not open to its text"
    );
    assert!(
        ring().open(sealed, b"connections|env|c2").is_err(),
        "the sealed value opened with the AAD of another row"
    );
}

#[test]
fn a_new_seal_opens_with_the_same_ring() {
    let r = ring();
    let sealed = r.seal(b"value", b"row").unwrap();
    assert_eq!(r.open(&sealed, b"row").unwrap(), b"value");
}

#[test]
fn the_lookup_hash_is_the_same() {
    assert_eq!(
        ring().lookup_hash("sm_live_token"),
        "16c4b35578da025e679a034685abb64249e9e65e0a4deb2a9f1f9b1cf5e9e642"
    );
}

#[test]
fn the_keyed_hash_is_the_same() {
    let r = ring();
    let pinned = "956710155cf70e132b54cf39dd687f4b1ab101ea4b12faa05a8ac85d40f1d0a5";
    assert_eq!(r.keyed_hash("state", b"abc"), pinned);
    assert_eq!(r.keyed_hasher("state").hash(b"abc"), pinned);
}

#[test]
fn the_webhook_signature_is_the_same() {
    // HMAC-SHA256 of the body with the secret, as hex.
    assert_eq!(
        san_mateo::webhook::sign("whsec", b"{\"a\":1}"),
        "19373ef0e8c66f206e49d251e4402291615bbce6ef00922e94a47a213fb76ee1"
    );
}
