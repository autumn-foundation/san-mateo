//! AES-256-GCM seal and open with AAD, and keyed lookup hashes.
//!
//! A sealed value is `sm1.<key_id>.<nonce>.<ciphertext>`. The nonce and the
//! ciphertext (with the tag) are base64url with no padding. See ADR 0003.

use std::collections::BTreeMap;

use aes_gcm::aead::{Aead, AeadInOut, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::error::{Error, Result};

/// The prefix of a sealed value.
pub const SEALED_PREFIX: &str = "sm1";

/// One 256-bit key.
#[derive(Clone)]
struct Key([u8; 32]);

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key(<redacted>)")
    }
}

/// Keys with ids. One key is active.
///
/// `seal` uses the active key. `open` uses the key that the sealed value
/// names. The lookup key for [`KeyRing::lookup_hash`] comes from the key with
/// the lookup id. It stays the same when the active key changes.
#[derive(Clone)]
pub struct KeyRing {
    keys: BTreeMap<String, Key>,
    active: String,
    lookup_id: String,
    /// The HMAC of the lookup key, with no data yet. A clone of it does not
    /// derive the lookup key or hash the key pads again.
    lookup_mac: Hmac<Sha256>,
}

impl std::fmt::Debug for KeyRing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyRing")
            .field("active", &self.active)
            .field("keys", &self.keys.keys().collect::<Vec<_>>())
            .field("lookup", &self.lookup_id)
            // The lookup HMAC holds key material. It stays out.
            .finish_non_exhaustive()
    }
}

impl KeyRing {
    /// Makes a ring with one key. The key is active and gives the lookup key.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the id is not 1 to 32 chars of `[A-Za-z0-9_-]`.
    pub fn new(id: &str, key: [u8; 32]) -> Result<Self> {
        check_id(id)?;
        let mut keys = BTreeMap::new();
        keys.insert(id.to_owned(), Key(key));
        Ok(Self {
            keys,
            active: id.to_owned(),
            lookup_id: id.to_owned(),
            lookup_mac: lookup_mac(&key),
        })
    }

    /// Makes a ring from a base64 (standard or URL-safe) 32-byte key.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the value does not decode to exactly 32 bytes,
    /// or when the id is not valid.
    pub fn from_base64(id: &str, key_b64: &str) -> Result<Self> {
        Self::new(id, decode_key(key_b64)?)
    }

    /// Adds a key that can open data. The active key does not change.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the id is not valid or is in the ring already.
    pub fn with_key(mut self, id: &str, key: [u8; 32]) -> Result<Self> {
        check_id(id)?;
        if self.keys.contains_key(id) {
            return Err(invalid("the key id is in the ring already"));
        }
        self.keys.insert(id.to_owned(), Key(key));
        Ok(self)
    }

    /// Adds a base64 key that can open data.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the value does not decode to exactly 32 bytes,
    /// or when the id is not valid or is in the ring already.
    pub fn with_base64_key(self, id: &str, key_b64: &str) -> Result<Self> {
        let key = decode_key(key_b64)?;
        self.with_key(id, key)
    }

    /// Makes the key with `id` the active key.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the ring does not hold the key.
    pub fn activate(mut self, id: &str) -> Result<Self> {
        if !self.keys.contains_key(id) {
            return Err(invalid("the key id is not in the ring"));
        }
        id.clone_into(&mut self.active);
        Ok(self)
    }

    /// Uses the key with `id` for lookup hashes.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the ring does not hold the key.
    pub fn lookup_with(mut self, id: &str) -> Result<Self> {
        let Some(key) = self.keys.get(id) else {
            return Err(invalid("the key id is not in the ring"));
        };
        self.lookup_mac = lookup_mac(&key.0);
        id.clone_into(&mut self.lookup_id);
        Ok(self)
    }

    /// Returns the id of the active key.
    #[must_use]
    pub fn active_key_id(&self) -> &str {
        &self.active
    }

    /// Returns the id of the key for lookup hashes.
    #[must_use]
    pub fn lookup_key_id(&self) -> &str {
        &self.lookup_id
    }

    /// Returns the ids of the keys in the ring, sorted.
    pub fn key_ids(&self) -> impl Iterator<Item = &str> {
        self.keys.keys().map(String::as_str)
    }

    /// Encrypts `plaintext`. `aad` binds the value to its row.
    ///
    /// # Errors
    ///
    /// Fails only when the cipher fails.
    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<String> {
        let key = self.keys.get(&self.active).ok_or(Error::Crypto)?;
        let cipher = Aes256Gcm::new(&key.0.into());
        let mut nonce = [0_u8; 12];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
        let ct = cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| Error::Crypto)?;
        // Write the text into one buffer of the full length: a `format!`
        // of the parts grows its buffer and makes a `String` for each part.
        let len = SEALED_PREFIX.len()
            + self.active.len()
            + 3
            + base64::encoded_len(nonce.len(), false).unwrap_or(0)
            + base64::encoded_len(ct.len(), false).unwrap_or(0);
        let mut out = String::with_capacity(len);
        out.push_str(SEALED_PREFIX);
        out.push('.');
        out.push_str(&self.active);
        out.push('.');
        URL_SAFE_NO_PAD.encode_string(nonce, &mut out);
        out.push('.');
        URL_SAFE_NO_PAD.encode_string(&ct, &mut out);
        Ok(out)
    }

    /// Decrypts a sealed value.
    ///
    /// # Errors
    ///
    /// [`Error::Crypto`] when the format, the key id, the AAD or the tag is wrong.
    pub fn open(&self, sealed: &str, aad: &[u8]) -> Result<Vec<u8>> {
        let mut parts = sealed.split('.');
        let (Some(prefix), Some(id), Some(nonce), Some(ct), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(Error::Crypto);
        };
        if prefix != SEALED_PREFIX {
            return Err(Error::Crypto);
        }
        let key = self.keys.get(id).ok_or(Error::Crypto)?;
        // Decode the nonce on the stack and decrypt in the buffer of the
        // sealed bytes: one heap block for each open, not three.
        let mut nonce_bytes = [0_u8; 12];
        let nonce_len = URL_SAFE_NO_PAD
            .decode_slice(nonce, &mut nonce_bytes)
            .map_err(|_| Error::Crypto)?;
        let mut buf = URL_SAFE_NO_PAD.decode(ct).map_err(|_| Error::Crypto)?;
        if nonce_len != nonce_bytes.len() {
            return Err(Error::Crypto);
        }
        let cipher = Aes256Gcm::new(&key.0.into());
        cipher
            .decrypt_in_place(&Nonce::from(nonce_bytes), aad, &mut buf)
            .map_err(|_| Error::Crypto)?;
        Ok(buf)
    }

    /// Seals a value as JSON.
    ///
    /// # Errors
    ///
    /// Fails when the value does not serialize.
    pub fn seal_json<T: serde::Serialize>(&self, value: &T, aad: &[u8]) -> Result<String> {
        let bytes =
            serde_json::to_vec(value).map_err(|e| Error::Internal(format!("serialize: {e}")))?;
        self.seal(&bytes, aad)
    }

    /// Opens a JSON value.
    ///
    /// # Errors
    ///
    /// [`Error::Crypto`] when the value does not open or does not parse.
    pub fn open_json<T: serde::de::DeserializeOwned>(&self, sealed: &str, aad: &[u8]) -> Result<T> {
        let bytes = self.open(sealed, aad)?;
        serde_json::from_slice(&bytes).map_err(|_| Error::Crypto)
    }

    /// Returns the hex HMAC-SHA256 of `value` with the lookup key.
    ///
    /// Use it to find high-entropy tokens. Do not use it for passwords.
    #[must_use]
    pub fn lookup_hash(&self, value: &str) -> String {
        hex::encode(
            self.lookup_mac
                .clone()
                .chain_update(value)
                .finalize()
                .into_bytes(),
        )
    }

    /// Returns the hex HMAC-SHA256 of `data` with a key for `purpose`.
    ///
    /// The key comes from the lookup key and `purpose`, so each purpose has
    /// its own key.
    #[must_use]
    pub fn keyed_hash(&self, purpose: &str, data: &[u8]) -> String {
        self.keyed_hasher(purpose).hash(data)
    }

    /// Returns the hasher of [`KeyRing::keyed_hash`] for `purpose`.
    ///
    /// Make the hasher one time and use it for each value. Then the key for
    /// `purpose` and its HMAC pads are not made again for each value.
    #[must_use]
    pub fn keyed_hasher(&self, purpose: &str) -> KeyedHasher {
        let key: [u8; 32] = self
            .lookup_mac
            .clone()
            .chain_update(format!("purpose:{purpose}"))
            .finalize()
            .into_bytes()
            .into();
        KeyedHasher(
            <Hmac<Sha256> as KeyInit>::new_from_slice(&key).unwrap_or_else(|_| unreachable!()),
        )
    }
}

/// The HMAC-SHA256 with the key for one purpose, with no data yet. See
/// [`KeyRing::keyed_hasher`].
#[derive(Clone)]
pub struct KeyedHasher(Hmac<Sha256>);

impl std::fmt::Debug for KeyedHasher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The HMAC holds key material. It stays out.
        f.write_str("KeyedHasher(<redacted>)")
    }
}

impl KeyedHasher {
    /// Returns the hex HMAC-SHA256 of `data`. It is equal to
    /// [`KeyRing::keyed_hash`] with the same key and purpose.
    #[must_use]
    pub fn hash(&self, data: &[u8]) -> String {
        hex::encode(self.0.clone().chain_update(data).finalize().into_bytes())
    }

    /// Returns the hex HMAC-SHA256 of the text that `write` writes, with no
    /// buffer for the text. It is equal to [`Self::hash`] of the same text.
    #[must_use]
    pub(crate) fn hash_text(&self, write: impl FnOnce(&mut MacText) -> std::fmt::Result) -> String {
        let mut text = MacText(self.0.clone());
        // A write to the HMAC does not fail.
        let _ = write(&mut text);
        hex::encode(text.0.finalize().into_bytes())
    }
}

/// An HMAC that takes text through `fmt::Write`.
pub(crate) struct MacText(Hmac<Sha256>);

impl std::fmt::Write for MacText {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.0.update(s.as_bytes());
        Ok(())
    }
}

/// The HMAC with the lookup key that comes from `base`, with no data yet.
fn lookup_mac(base: &[u8; 32]) -> Hmac<Sha256> {
    let lookup_key = hmac(base, b"san-mateo/lookup/v1");
    <Hmac<Sha256> as KeyInit>::new_from_slice(&lookup_key).unwrap_or_else(|_| unreachable!())
}

fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    // HMAC accepts a key of any length.
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap_or_else(|_| unreachable!());
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn check_id(id: &str) -> Result<()> {
    let ok = !id.is_empty()
        && id.len() <= 32
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(invalid("a key id must be 1 to 32 chars of [A-Za-z0-9_-]"))
    }
}

fn decode_key(key_b64: &str) -> Result<[u8; 32]> {
    let t = key_b64.trim();
    let bytes = STANDARD
        .decode(t)
        .or_else(|_| URL_SAFE_NO_PAD.decode(t))
        .or_else(|_| URL_SAFE.decode(t))
        .map_err(|_| invalid("the key is not base64"))?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| invalid("the key must be 32 bytes"))
}

/// Returns the key id in a sealed value. `None` when the value does not
/// start with `sm1.<key id>.`.
#[must_use]
pub fn sealed_key_id(sealed: &str) -> Option<&str> {
    let (id, _) = sealed
        .strip_prefix(SEALED_PREFIX)?
        .strip_prefix('.')?
        .split_once('.')?;
    check_id(id).is_ok().then_some(id)
}

/// Returns the start of each value that the key `id` seals.
#[must_use]
pub fn sealed_start(id: &str) -> String {
    format!("{SEALED_PREFIX}.{id}.")
}

/// Returns `true` when `a` and `b` are equal. The time does not depend on the
/// position of the first difference.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// Builds an AAD from parts. Each part has a length prefix, so different
/// parts never give the same AAD.
#[must_use]
pub fn aad(parts: &[&str]) -> Vec<u8> {
    let mut out = Vec::with_capacity(parts.iter().map(|p| 4 + p.len()).sum());
    for p in parts {
        let len = u32::try_from(p.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(p.as_bytes());
    }
    out
}

fn invalid(msg: &str) -> Error {
    Error::Invalid(msg.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// The key of [`ring`], random for each test process. `CodeQL`
    /// (`rust/hard-coded-cryptographic-value`) reports a key in the source.
    static TEST_KEY: std::sync::LazyLock<[u8; 32]> = std::sync::LazyLock::new(rand::random);

    fn ring() -> KeyRing {
        KeyRing::new("k1", *TEST_KEY).unwrap()
    }

    /// The ring of the golden values. Its key is in a data file, not in
    /// the source.
    fn golden_ring() -> KeyRing {
        KeyRing::new("k1", crate::test_data::key("test-only-golden-ring-key.hex")).unwrap()
    }

    #[test]
    fn seal_then_open() {
        let r = ring();
        let s = r.seal(b"hello", b"row-1").unwrap();
        assert!(s.starts_with("sm1.k1."));
        assert_eq!(s.split('.').count(), 4);
        assert_eq!(r.open(&s, b"row-1").unwrap(), b"hello");
    }

    #[test]
    fn wrong_aad_fails() {
        let r = ring();
        let s = r.seal(b"hello", b"row-1").unwrap();
        assert_eq!(r.open(&s, b"row-2"), Err(Error::Crypto));
    }

    #[test]
    fn tampered_value_fails() {
        let r = ring();
        let s = r.seal(b"hello", b"a").unwrap();
        let mut parts: Vec<String> = s.split('.').map(str::to_owned).collect();
        let mut ct = parts[3].clone().into_bytes();
        ct[0] = if ct[0] == b'A' { b'B' } else { b'A' };
        parts[3] = String::from_utf8(ct).unwrap();
        assert_eq!(r.open(&parts.join("."), b"a"), Err(Error::Crypto));
    }

    #[test]
    fn malformed_values_fail() {
        let r = ring();
        for bad in [
            "",
            "sm1",
            "sm1.k1",
            "sm1.k1.x",
            "sm2.k1.AAAA.AAAA",
            "sm1.k1.!!.AAAA",
            "sm1.k1.AAAAAAAAAAAAAAAA.AAAA",
            // A nonce of 11, 13 and 48 bytes.
            "sm1.k1.AAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAA",
            "sm1.k1.AAAAAAAAAAAAAAAAAQ.AAAAAAAAAAAAAAAAAAAAAA",
            "sm1.k1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAA",
            // Bits after the last byte of the nonce.
            "sm1.k1.AAAAAAAAAAAAAAAB.AAAAAAAAAAAAAAAAAAAAAA",
            // Sealed bytes shorter than the tag.
            "sm1.k1.AAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAA",
        ] {
            assert_eq!(r.open(bad, b""), Err(Error::Crypto), "{bad}");
        }
    }

    #[test]
    fn unknown_key_fails() {
        let s = ring().seal(b"x", b"").unwrap();
        let other = KeyRing::new("k2", *TEST_KEY).unwrap();
        assert_eq!(other.open(&s, b""), Err(Error::Crypto));
    }

    #[test]
    fn nonces_differ() {
        let r = ring();
        assert_ne!(r.seal(b"x", b"").unwrap(), r.seal(b"x", b"").unwrap());
    }

    #[test]
    fn rotation_keeps_old_data_readable() {
        let old = ring();
        let sealed_old = old.seal(b"old", b"r").unwrap();
        let rotated = old
            .with_key("k2", rand::random())
            .unwrap()
            .activate("k2")
            .unwrap();
        assert_eq!(rotated.active_key_id(), "k2");
        assert_eq!(rotated.open(&sealed_old, b"r").unwrap(), b"old");
        let sealed_new = rotated.seal(b"new", b"r").unwrap();
        assert!(sealed_new.starts_with("sm1.k2."));
        assert_eq!(rotated.open(&sealed_new, b"r").unwrap(), b"new");
        // The lookup key stays on k1 after the rotation.
        assert_eq!(rotated.lookup_hash("t"), ring().lookup_hash("t"));
    }

    #[test]
    fn a_sealed_value_names_its_key() {
        let r = ring();
        let s = r.seal(b"x", b"").unwrap();
        assert_eq!(sealed_key_id(&s), Some("k1"));
        assert!(s.starts_with(&sealed_start("k1")));
        for bad in [
            "",
            "sm1",
            "sm1.",
            "sm1.k1",
            "sm1..x",
            "sm2.k1.x",
            "sm1.a b.x",
        ] {
            assert_eq!(sealed_key_id(bad), None, "{bad}");
        }
        let r = r.with_key("a", [1; 32]).unwrap().activate("a").unwrap();
        assert_eq!(r.key_ids().collect::<Vec<_>>(), ["a", "k1"]);
        assert_eq!((r.active_key_id(), r.lookup_key_id()), ("a", "k1"));
    }

    #[test]
    fn key_ids_are_checked() {
        for bad in ["", "a.b", "has space", "x".repeat(33).as_str()] {
            assert!(KeyRing::new(bad, rand::random()).is_err(), "{bad}");
        }
        for good in ["a_b", "a-b", "_", "-", "K1", "x".repeat(32).as_str()] {
            assert!(KeyRing::new(good, rand::random()).is_ok(), "{good}");
        }
        for bad in ["k.1", "k 1", "k/1", "k\u{e9}", "x".repeat(33).as_str()] {
            assert!(
                matches!(ring().with_key(bad, rand::random()), Err(Error::Invalid(_))),
                "{bad}"
            );
        }
        assert!(ring().with_key("k_2-b", rand::random()).is_ok());
        assert!(ring().with_key("k1", rand::random()).is_err());
        assert!(ring().activate("nope").is_err());
        assert!(ring().lookup_with("nope").is_err());
    }

    #[test]
    fn base64_keys() {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD.encode([3_u8; 32]);
        let url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([3_u8; 32]);
        let a = KeyRing::from_base64("a", &b64).unwrap();
        let b = KeyRing::from_base64("a", &url).unwrap();
        assert_eq!(a.lookup_hash("x"), b.lookup_hash("x"));
        assert!(KeyRing::from_base64("a", "c2hvcnQ=").is_err());
        assert!(KeyRing::from_base64("a", "not base64 !").is_err());
        assert!(a.with_base64_key("b", &url).is_ok());
    }

    #[test]
    fn lookup_hash_is_keyed_and_stable() {
        let r = ring();
        let h = r.lookup_hash("token");
        assert_eq!(h.len(), 64);
        assert_eq!(h, r.lookup_hash("token"));
        assert_ne!(h, r.lookup_hash("token2"));
        assert_ne!(
            h,
            KeyRing::new("k1", rand::random())
                .unwrap()
                .lookup_hash("token")
        );
        assert_ne!(
            r.keyed_hash("records", b"token"),
            r.keyed_hash("other", b"token")
        );
        let k9_key: [u8; 32] = rand::random();
        let moved = r.with_key("k9", k9_key).unwrap().lookup_with("k9").unwrap();
        assert_ne!(moved.lookup_hash("token"), h);
        // A moved lookup key gives the hashes of a ring that started with it.
        let k9 = KeyRing::new("k9", k9_key).unwrap();
        assert_eq!(moved.lookup_hash("token"), k9.lookup_hash("token"));
        assert_eq!(
            moved.keyed_hash("records", b"token"),
            k9.keyed_hash("records", b"token")
        );
        // A new active key does not change the lookup key.
        let rotated = ring()
            .with_key("k2", rand::random())
            .unwrap()
            .activate("k2")
            .unwrap();
        assert_eq!(rotated.lookup_hash("token"), h);
    }

    #[test]
    fn lookup_hashes_are_golden() {
        // Stored rows hold these hashes. If a value changes, stored tokens
        // and records are not found again.
        let r = golden_ring();
        assert_eq!(
            r.lookup_hash("token"),
            "51bfe4b279e903f4135eb2c05b8fdb4b78fc1cd2e8cdfefd09dfdfebfbff8df3"
        );
        assert_eq!(
            r.lookup_hash(""),
            "1c257d07c3e95f9322718ce4e36d34978ab82641f171fb5151843f180bdbe2cc"
        );
        assert_eq!(
            r.keyed_hash("records", b"token"),
            "bc75be904e0e8e1e81972abb5c9bcabda35f49d9d6cdf1248e9e650d054ae232"
        );
    }

    #[test]
    fn keyed_hasher_matches_keyed_hash() {
        let r = golden_ring();
        let h = r.keyed_hasher("records");
        for data in [&b""[..], b"token", &[7_u8; 300]] {
            assert_eq!(h.hash(data), r.keyed_hash("records", data));
            assert_eq!(h.hash(data), h.clone().hash(data));
        }
        assert_eq!(
            h.hash(b"token"),
            "bc75be904e0e8e1e81972abb5c9bcabda35f49d9d6cdf1248e9e650d054ae232"
        );
        assert_ne!(h.hash(b"token"), r.keyed_hasher("other").hash(b"token"));
        // The hasher holds key material. Debug does not show it.
        assert_eq!(format!("{h:?}"), "KeyedHasher(<redacted>)");
    }

    #[test]
    fn hash_text_is_the_hash_of_the_written_text() {
        use std::fmt::Write as _;
        let h = ring().keyed_hasher("records");
        let text = "{\"a\":\"\u{e9}\"}".repeat(20);
        let (head, tail) = text.split_at(8);
        let streamed = h.hash_text(|w| {
            w.write_str(head)?;
            w.write_char('|')?;
            w.write_str(tail)
        });
        assert_eq!(streamed, h.hash(format!("{head}|{tail}").as_bytes()));
        assert_eq!(h.hash_text(|_| Ok(())), h.hash(b""));
    }

    #[test]
    fn json_round_trip() {
        let r = ring();
        let s = r.seal_json(&serde_json::json!({"a": 1}), b"j").unwrap();
        let v: serde_json::Value = r.open_json(&s, b"j").unwrap();
        assert_eq!(v["a"], 1);
        let not_json = r.seal(b"{", b"j").unwrap();
        assert_eq!(
            r.open_json::<serde_json::Value>(&not_json, b"j"),
            Err(Error::Crypto)
        );
    }

    #[test]
    fn debug_has_no_key_bytes() {
        let d = format!("{:?}", ring());
        assert!(d.contains("k1"));
        assert!(!d.contains("7, 7"));
    }

    #[test]
    fn aad_parts_do_not_collide() {
        assert_ne!(aad(&["ab", "c"]), aad(&["a", "bc"]));
        assert_eq!(aad(&["a", "b"]), aad(&["a", "b"]));
    }

    #[test]
    fn aad_bytes_are_golden() {
        // Sealed rows use these bytes. If they change, no row opens.
        assert_eq!(
            aad(&["record", "ab", ""]),
            b"\0\0\0\x06record\0\0\0\x02ab\0\0\0\0".to_vec()
        );
        assert!(aad(&[]).is_empty());
    }

    #[test]
    fn constant_time_compare() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }

    /// The first `open`: it decodes the nonce and the sealed bytes into
    /// new buffers and decrypts into a third buffer.
    fn open_model(r: &KeyRing, sealed: &str, aad: &[u8]) -> Result<Vec<u8>> {
        let parts: Vec<&str> = sealed.split('.').collect();
        let [prefix, id, nonce, ct] = parts[..] else {
            return Err(Error::Crypto);
        };
        if prefix != SEALED_PREFIX {
            return Err(Error::Crypto);
        }
        let key = r.keys.get(id).ok_or(Error::Crypto)?;
        let nonce = URL_SAFE_NO_PAD.decode(nonce).map_err(|_| Error::Crypto)?;
        let ct = URL_SAFE_NO_PAD.decode(ct).map_err(|_| Error::Crypto)?;
        if nonce.len() != 12 {
            return Err(Error::Crypto);
        }
        Aes256Gcm::new(&key.0.into())
            .decrypt(
                &Nonce::try_from(nonce.as_slice()).map_err(|_| Error::Crypto)?,
                Payload { msg: &ct, aad },
            )
            .map_err(|_| Error::Crypto)
    }

    proptest! {
        #[test]
        fn open_matches_the_model_for_changed_text(
            data in proptest::collection::vec(any::<u8>(), 0..256),
            part in 0_usize..4,
            text in "[A-Za-z0-9_+/=!-]{0,40}",
            aad_bytes in proptest::collection::vec(any::<u8>(), 0..8),
        ) {
            let r = ring();
            let s = r.seal(&data, b"row").unwrap();
            prop_assert_eq!(r.open(&s, b"row"), open_model(&r, &s, b"row"));
            let mut parts: Vec<&str> = s.split('.').collect();
            parts[part] = &text;
            let changed = parts.join(".");
            prop_assert_eq!(r.open(&changed, &aad_bytes), open_model(&r, &changed, &aad_bytes));
            prop_assert_eq!(r.open(&changed, b"row"), open_model(&r, &changed, b"row"));
        }

        #[test]
        fn open_matches_the_model_for_any_nonce(
            data in proptest::collection::vec(any::<u8>(), 0..64),
            nonce in proptest::collection::vec(any::<u8>(), 0..40),
        ) {
            let r = ring();
            let s = r.seal(&data, b"row").unwrap();
            let parts: Vec<&str> = s.split('.').collect();
            let changed = format!(
                "{}.{}.{}.{}",
                parts[0],
                parts[1],
                URL_SAFE_NO_PAD.encode(&nonce),
                parts[3]
            );
            prop_assert_eq!(r.open(&changed, b"row"), open_model(&r, &changed, b"row"));
        }

        #[test]
        fn any_value_round_trips(data in proptest::collection::vec(any::<u8>(), 0..512), aad_bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
            let r = ring();
            let s = r.seal(&data, &aad_bytes).unwrap();
            prop_assert_eq!(r.open(&s, &aad_bytes).unwrap(), data);
        }

        #[test]
        fn sealed_text_has_the_documented_layout(data in proptest::collection::vec(any::<u8>(), 0..512), id in "[A-Za-z0-9_-]{1,32}") {
            let r = KeyRing::new(&id, rand::random()).unwrap();
            let s = r.seal(&data, b"row").unwrap();
            let parts: Vec<&str> = s.split('.').collect();
            prop_assert_eq!(parts.len(), 4);
            prop_assert_eq!(parts[0], SEALED_PREFIX);
            prop_assert_eq!(parts[1], id.as_str());
            let nonce = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
            let ct = URL_SAFE_NO_PAD.decode(parts[3]).unwrap();
            prop_assert_eq!(nonce.len(), 12);
            prop_assert_eq!(ct.len(), data.len() + 16);
            let model = format!(
                "{SEALED_PREFIX}.{id}.{}.{}",
                URL_SAFE_NO_PAD.encode(&nonce),
                URL_SAFE_NO_PAD.encode(&ct)
            );
            prop_assert_eq!(s, model);
        }

        #[test]
        fn aad_matches_the_growing_model(parts in proptest::collection::vec(".{0,40}", 0..6)) {
            let refs: Vec<&str> = parts.iter().map(String::as_str).collect();
            let mut model = Vec::new();
            for p in &parts {
                model.extend_from_slice(&u32::try_from(p.len()).unwrap().to_be_bytes());
                model.extend_from_slice(p.as_bytes());
            }
            prop_assert_eq!(aad(&refs), model);
        }
    }
}
