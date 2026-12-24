//! The bytes that San Mateo stores or sends do not change when a crypto
//! dependency moves to a new version.
//!
//! A database holds sealed secrets and lookup hashes from earlier
//! releases, and providers check the webhook signatures. The values here
//! come from `aes-gcm` 0.10, `hmac` 0.12 and `sha2` 0.10. A new version of
//! these crates must open, find and sign with the same bytes. Python
//! `hmac` and `cryptography` (AES-GCM) give the same values from the key
//! and the secret in `tests/data/test-only-stored-formats-*`.
//!
//! The key and the secret are in data files, not in the source. `CodeQL`
//! (`rust/hard-coded-cryptographic-value`) reports a key in the source.

#![allow(clippy::unwrap_used, missing_docs)]

use san_mateo::KeyRing;

/// Reads a file of `tests/data`, with no end of line.
fn data(name: &str) -> String {
    let path = format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(path).unwrap().trim_end().to_owned()
}

/// The ring of the pinned values.
fn ring() -> KeyRing {
    let key: [u8; 32] = hex::decode(data("test-only-stored-formats-key.hex"))
        .unwrap()
        .try_into()
        .unwrap();
    KeyRing::new("k1", key).unwrap()
}

#[test]
fn a_secret_sealed_by_an_earlier_release_opens() {
    let sealed = "sm1.k1.AAECAwQFBgcICQoL.PkgyOvlQSxPqXG2OvJHz4kGf92UmNl6mFSF9pc_QNcw_ZJQ";
    let opened = ring().open(sealed, b"connections|env|c1").unwrap();
    assert_eq!(
        opened, b"refresh-token-value",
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
        "d56ff319faef5928d3a10d1dda81e3c92af94419538c4aa4cf9f9f5ef09bc377"
    );
}

#[test]
fn the_keyed_hash_is_the_same() {
    let r = ring();
    let pinned = "553e78c6d5ed34febd138aef3bda1854d40a94354426247f418278586e2c2c96";
    assert_eq!(r.keyed_hash("state", b"abc"), pinned);
    assert_eq!(r.keyed_hasher("state").hash(b"abc"), pinned);
}

#[test]
fn the_webhook_signature_is_the_same() {
    // HMAC-SHA256 of the body with the secret, as hex.
    assert_eq!(
        san_mateo::webhook::sign(&data("test-only-stored-formats-whsec.txt"), b"{\"a\":1}"),
        "51426af50a41dd7ff2cd3f116594734766d4018d15d6fb07169aee5d2959adf5"
    );
}
