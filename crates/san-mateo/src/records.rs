//! Records that syncs save: stable ids, keyed content hashes, change
//! classes and cursors.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt::{self, Write};
use uuid::Uuid;

use crate::crypto::{KeyRing, KeyedHasher};
use crate::error::{Error, Result};

/// The largest page of records.
pub const MAX_LIMIT: u32 = 10_000;
/// The default page of records.
pub const DEFAULT_LIMIT: u32 = 100;
/// The largest number of ids in one query.
pub const MAX_IDS: usize = 100;

/// The last change of a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum LastAction {
    /// The record is new, or it came back after a delete.
    Added,
    /// The record changed.
    Updated,
    /// The record is deleted.
    Deleted,
}

impl LastAction {
    /// Parses `added`, `updated` or `deleted`. Case does not matter.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "added" => Some(Self::Added),
            "updated" => Some(Self::Updated),
            "deleted" => Some(Self::Deleted),
            _ => None,
        }
    }
}

/// The result of one write to one record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// A new record, or a record that came back after a delete.
    Added,
    /// The content changed.
    Updated,
    /// The content is the same.
    Unchanged,
    /// The record is now deleted.
    Deleted,
    /// A delete of a record that is missing or already deleted.
    Ignored,
}

/// The stored state of a record that a write compares with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordState {
    /// The keyed content hash.
    pub data_hash: String,
    /// `true` when the record is deleted.
    pub deleted: bool,
}

/// Classifies an upsert.
#[must_use]
pub fn classify_upsert(existing: Option<&RecordState>, new_hash: &str) -> Change {
    match existing {
        None => Change::Added,
        Some(s) if s.deleted => Change::Added,
        Some(s) if s.data_hash == new_hash => Change::Unchanged,
        Some(_) => Change::Updated,
    }
}

/// Classifies a delete.
#[must_use]
pub const fn classify_delete(existing: Option<&RecordState>) -> Change {
    match existing {
        Some(s) if !s.deleted => Change::Deleted,
        _ => Change::Ignored,
    }
}

/// Returns the write time of a record batch.
///
/// The time is `now`, or 1 µs after `newest` (the newest `updated_at` of the
/// connection and model) when that is later. So write times only go up, also
/// for a slow batch or a clock step back, and a cursor that a reader holds
/// does not skip a later batch.
#[must_use]
pub fn next_write_time(now: DateTime<Utc>, newest: Option<DateTime<Utc>>) -> DateTime<Utc> {
    newest
        .and_then(|t| t.checked_add_signed(chrono::Duration::microseconds(1)))
        .map_or(now, |next| next.max(now))
}

/// Returns the stable id of a record: a UUID v5 from the connection, the
/// model and the external id.
#[must_use]
pub fn record_id(connection: Uuid, model: &str, external_id: &str) -> Uuid {
    let mut c = Uuid::encode_buffer();
    let name = crate::crypto::aad(&[
        connection.hyphenated().encode_lower(&mut c),
        model,
        external_id,
    ]);
    Uuid::new_v5(&RECORD_NAMESPACE, &name)
}

/// The UUID v5 namespace of record ids.
const RECORD_NAMESPACE: Uuid = Uuid::from_u128(0x5a4e_4d41_5445_4f00_8000_7265_636f_7264);

/// The most characters of a refused record id in an error message.
const MAX_SHOWN_ID: usize = 64;

/// Returns the external id of a record: its `id` field (a string or a number).
///
/// # Errors
///
/// [`Error::Invalid`] when the field is missing, empty or of another type,
/// or when it has U+0000, which no store takes. The message then has the
/// id, because an author must find the record at the provider.
pub fn external_id(record: &Value) -> Result<String> {
    match record.get("id") {
        Some(Value::String(s)) if s.contains('\0') => {
            let id: String = s.chars().take(MAX_SHOWN_ID).collect();
            Err(invalid(format!(
                "the record id {id:?} must not have the character U+0000"
            )))
        }
        Some(Value::String(s)) if !s.is_empty() => Ok(s.clone()),
        Some(Value::Number(n)) => Ok(n.to_string()),
        _ => Err(invalid("each record needs an `id` (text or number)")),
    }
}

/// Returns JSON text with sorted object keys and no white space.
///
/// The text escapes and numbers are the same bytes as `serde_json` writes.
/// Stored data hashes depend on these bytes.
#[must_use]
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    // A write to a `String` does not fail.
    let _ = write_canonical(value, &mut out);
    out
}

/// Writes the text of [`canonical_json`] for `value` at the end of `out`.
pub(crate) fn push_canonical(value: &Value, out: &mut String) {
    // A write to a `String` does not fail.
    let _ = write_canonical(value, out);
}

/// Writes `s` as a JSON string, with the escapes of [`canonical_json`], at
/// the end of `out`.
pub(crate) fn push_json_str(s: &str, out: &mut String) {
    // A write to a `String` does not fail.
    let _ = write_json_str(s, out);
}

fn write_canonical<W: Write + ?Sized>(value: &Value, out: &mut W) -> fmt::Result {
    match value {
        Value::Object(map) => {
            out.write_char('{')?;
            // A `serde_json::Map` is a `BTreeMap` and gives its keys in order.
            // With the `preserve_order` feature it does not, so sort them.
            if map.keys().is_sorted() {
                write_members(map.iter(), out)?;
            } else {
                let mut members: Vec<(&String, &Value)> = map.iter().collect();
                members.sort_unstable_by(|a, b| a.0.cmp(b.0));
                write_members(members.into_iter(), out)?;
            }
            out.write_char('}')
        }
        Value::Array(items) => {
            out.write_char('[')?;
            for (i, v) in items.iter().enumerate() {
                if i > 0 {
                    out.write_char(',')?;
                }
                write_canonical(v, out)?;
            }
            out.write_char(']')
        }
        Value::String(s) => write_json_str(s, out),
        Value::Number(n) => write!(out, "{n}"),
        Value::Bool(b) => out.write_str(if *b { "true" } else { "false" }),
        Value::Null => out.write_str("null"),
    }
}

fn write_members<'a, W: Write + ?Sized>(
    members: impl Iterator<Item = (&'a String, &'a Value)>,
    out: &mut W,
) -> fmt::Result {
    for (i, (k, v)) in members.enumerate() {
        if i > 0 {
            out.write_char(',')?;
        }
        write_json_str(k, out)?;
        out.write_char(':')?;
        write_canonical(v, out)?;
    }
    Ok(())
}

/// Writes `s` as a JSON string with the escapes of `serde_json`: a short
/// escape for `"`, `\`, backspace, form feed, new line, carriage return and
/// tab, `\u00xx` (lower case hex) for the other control characters, and all
/// other characters as they are.
fn write_json_str<W: Write + ?Sized>(s: &str, out: &mut W) -> fmt::Result {
    out.write_char('"')?;
    let mut start = 0;
    for (i, b) in s.bytes().enumerate() {
        let escape = ESCAPE[usize::from(b)];
        if escape == 0 {
            continue;
        }
        // `b` is ASCII, so `i` is on a character boundary.
        out.write_str(s.get(start..i).unwrap_or_default())?;
        if escape == b'u' {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            out.write_str("\\u00")?;
            out.write_char(char::from(HEX[usize::from(b >> 4)]))?;
            out.write_char(char::from(HEX[usize::from(b & 0xf)]))?;
        } else {
            out.write_char('\\')?;
            out.write_char(char::from(escape))?;
        }
        start = i + 1;
    }
    out.write_str(s.get(start..).unwrap_or_default())?;
    out.write_char('"')
}

/// For each byte: 0 when JSON text keeps it as it is, else the letter after
/// the back slash of its escape (`u` for `\u00xx`).
static ESCAPE: [u8; 256] = {
    let mut table = [0; 256];
    let mut b = 0;
    while b < 0x20 {
        table[b] = b'u';
        b += 1;
    }
    table[0x08] = b'b';
    table[0x09] = b't';
    table[0x0a] = b'n';
    table[0x0c] = b'f';
    table[0x0d] = b'r';
    table[b'"' as usize] = b'"';
    table[b'\\' as usize] = b'\\';
    table
};

/// Returns the keyed content hash of a record.
#[must_use]
pub fn data_hash(keys: &KeyRing, value: &Value) -> String {
    hash_data(&data_hasher(keys), value)
}

/// Returns the hasher of [`data_hash`]. Make it one time for a batch of
/// records, then give it to [`hash_data`] for each record.
#[must_use]
pub fn data_hasher(keys: &KeyRing) -> KeyedHasher {
    keys.keyed_hasher("records")
}

/// Returns the keyed content hash of a record with a hasher from
/// [`data_hasher`]. It is equal to [`data_hash`].
#[must_use]
pub fn hash_data(hasher: &KeyedHasher, value: &Value) -> String {
    hasher.hash_text(|out| write_canonical(value, out))
}

/// A position in a record list: after this `(updated_at, id)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cursor {
    /// The change time of the last record, in microseconds.
    pub updated_at_us: i64,
    /// The id of the last record.
    pub id: Uuid,
}

impl Cursor {
    /// Encodes the cursor as base64url text.
    #[must_use]
    pub fn encode(&self) -> String {
        URL_SAFE_NO_PAD.encode(format!("{}:{}", self.updated_at_us, self.id))
    }

    /// Writes the text of [`Cursor::encode`] into `out`. It makes no heap
    /// block when `out` has the capacity, and it uses no `fmt` machinery.
    pub(crate) fn write_to(&self, out: &mut Vec<u8>) {
        // The text before base64: `-`, at most 19 digits, `:` and the 36
        // bytes of the id.
        let mut plain = [0_u8; 57];
        let mut digits = [0_u8; 19];
        let mut n = self.updated_at_us.unsigned_abs();
        let mut first = digits.len();
        while first > 0 {
            first -= 1;
            digits[first] = b"0123456789"[usize::try_from(n % 10).unwrap_or(0)];
            n /= 10;
            if n == 0 {
                break;
            }
        }
        // A negative time starts with `-`. Else the digits write over it.
        plain[0] = b'-';
        let mut len = usize::from(self.updated_at_us < 0);
        let digits = &digits[first..];
        plain[len..len + digits.len()].copy_from_slice(digits);
        len += digits.len();
        plain[len] = b':';
        len += 1;
        let mut id = Uuid::encode_buffer();
        let id = self.id.hyphenated().encode_lower(&mut id).as_bytes();
        plain[len..len + id.len()].copy_from_slice(id);
        len += id.len();
        let start = out.len();
        if let Some(size) = base64::encoded_len(len, false) {
            out.resize(start + size, 0);
            if URL_SAFE_NO_PAD.encode_slice(&plain[..len], &mut out[start..]) == Ok(size) {
                return;
            }
        }
        out.truncate(start);
        out.extend_from_slice(self.encode().as_bytes());
    }

    /// Decodes a cursor.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the text is not a cursor.
    pub fn decode(s: &str) -> Result<Self> {
        let bad = || invalid("the cursor is not valid");
        let bytes = URL_SAFE_NO_PAD.decode(s.trim()).map_err(|_| bad())?;
        let text = String::from_utf8(bytes).map_err(|_| bad())?;
        let (us, id) = text.split_once(':').ok_or_else(bad)?;
        Ok(Self {
            updated_at_us: us.parse().map_err(|_| bad())?,
            id: Uuid::parse_str(id).map_err(|_| bad())?,
        })
    }
}

/// Truncates a time to whole microseconds. Stores keep microseconds.
#[must_use]
pub const fn to_micros(t: DateTime<Utc>) -> i64 {
    t.timestamp_micros()
}

/// Counts of a batch write, by external id.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchOutcome {
    /// Ids of added records.
    pub added: Vec<String>,
    /// Ids of updated records.
    pub updated: Vec<String>,
    /// Ids of deleted records.
    pub deleted: Vec<String>,
    /// Ids of records with no change.
    pub unchanged: Vec<String>,
}

impl BatchOutcome {
    /// Adds one result.
    pub fn push(&mut self, external_id: String, change: Change) {
        match change {
            Change::Added => self.added.push(external_id),
            Change::Updated => self.updated.push(external_id),
            Change::Deleted => self.deleted.push(external_id),
            Change::Unchanged => self.unchanged.push(external_id),
            Change::Ignored => {}
        }
    }

    /// Adds the counts of `other`.
    pub fn extend(&mut self, other: Self) {
        self.added.extend(other.added);
        self.updated.extend(other.updated);
        self.deleted.extend(other.deleted);
        self.unchanged.extend(other.unchanged);
    }
}

/// A query for records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecordQuery {
    /// The model name.
    pub model: String,
    /// Return records after this position.
    pub cursor: Option<Cursor>,
    /// Return records changed at or after this time, in microseconds.
    pub modified_after_us: Option<i64>,
    /// The page size, 1 to [`MAX_LIMIT`].
    pub limit: u32,
    /// Return only records with these last actions. Empty means all.
    pub filter: Vec<LastAction>,
    /// Return only records with these external ids. Empty means all.
    pub external_ids: Vec<String>,
}

/// Returns the page size: the default when `None`, else checked.
///
/// # Errors
///
/// [`Error::Invalid`] when the value is 0 or above [`MAX_LIMIT`].
pub fn check_limit(limit: Option<u32>) -> Result<u32> {
    match limit {
        None => Ok(DEFAULT_LIMIT),
        Some(n) if (1..=MAX_LIMIT).contains(&n) => Ok(n),
        Some(_) => Err(invalid(format!("the limit must be 1 to {MAX_LIMIT}"))),
    }
}

/// Parses a filter such as `added,updated`.
///
/// # Errors
///
/// [`Error::Invalid`] for an unknown action.
pub fn parse_filter(s: &str) -> Result<Vec<LastAction>> {
    s.split(',')
        .map(|part| {
            LastAction::parse(part)
                .ok_or_else(|| invalid("the filter must be added, updated or deleted"))
        })
        .collect()
}

fn invalid(msg: impl Into<String>) -> Error {
    Error::Invalid(msg.into())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    #[test]
    fn write_times_only_go_up() {
        let t = |us: i64| DateTime::<Utc>::from_timestamp_micros(us).unwrap();
        assert_eq!(next_write_time(t(10), None), t(10));
        assert_eq!(next_write_time(t(10), Some(t(5))), t(10));
        assert_eq!(next_write_time(t(10), Some(t(10))), t(11));
        assert_eq!(next_write_time(t(5), Some(t(10))), t(11));
        assert_eq!(
            next_write_time(t(5), Some(DateTime::<Utc>::MAX_UTC)),
            t(5),
            "no overflow"
        );
    }

    #[test]
    fn upsert_classes() {
        let live = RecordState {
            data_hash: "h1".into(),
            deleted: false,
        };
        let dead = RecordState {
            data_hash: "h1".into(),
            deleted: true,
        };
        assert_eq!(classify_upsert(None, "h1"), Change::Added);
        assert_eq!(classify_upsert(Some(&live), "h1"), Change::Unchanged);
        assert_eq!(classify_upsert(Some(&live), "h2"), Change::Updated);
        assert_eq!(classify_upsert(Some(&dead), "h1"), Change::Added);
        assert_eq!(classify_delete(Some(&live)), Change::Deleted);
        assert_eq!(classify_delete(Some(&dead)), Change::Ignored);
        assert_eq!(classify_delete(None), Change::Ignored);
    }

    #[test]
    fn ids_are_stable_and_distinct() {
        let c = Uuid::from_u128(1);
        let a = record_id(c, "contacts", "42");
        assert_eq!(a, record_id(c, "contacts", "42"));
        assert_eq!(a.get_version_num(), 5);
        assert_ne!(a, record_id(c, "contacts", "43"));
        assert_ne!(a, record_id(c, "deals", "42"));
        assert_ne!(a, record_id(Uuid::from_u128(2), "contacts", "42"));
        // The parts have length prefixes: no collision when text moves.
        assert_ne!(record_id(c, "ab", "c"), record_id(c, "a", "bc"));
    }

    #[test]
    fn ids_and_hashes_are_golden() {
        // Stored rows hold these values. If a value changes, a sync writes
        // each record again as a new record.
        assert_eq!(
            record_id(Uuid::from_u128(1), "contacts", "42").to_string(),
            "e2667ab0-488c-5351-97d6-dc854f70857e"
        );
        let k = KeyRing::new(
            "k",
            crate::test_data::key("test-only-golden-records-key.hex"),
        )
        .unwrap();
        assert_eq!(
            data_hash(&k, &json!({"b": [true, null, "x"], "a": 1})),
            "8a0977254a6f07b84a66044774b888d6ed2584ab86e636f57f1b02958006f5e6"
        );
    }

    #[test]
    fn data_hasher_matches_data_hash() {
        let k = KeyRing::new("k", rand::random()).unwrap();
        let h = data_hasher(&k);
        for v in [
            json!({"b": [true, null, "x"], "a": 1}),
            json!(null),
            json!({"id": 7}),
        ] {
            assert_eq!(hash_data(&h, &v), data_hash(&k, &v));
        }
    }

    #[test]
    fn external_ids() {
        assert_eq!(external_id(&json!({"id": "a1"})).unwrap(), "a1");
        assert_eq!(external_id(&json!({"id": 7})).unwrap(), "7");
        for bad in [
            json!({}),
            json!({"id": ""}),
            json!({"id": null}),
            json!({"id": [1]}),
            json!(5),
        ] {
            assert!(external_id(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn canonical_json_sorts_keys() {
        assert_eq!(
            canonical_json(&json!({"b": 1, "a": {"d": [2, {"z": 1, "y": 2}], "c": null}})),
            r#"{"a":{"c":null,"d":[2,{"y":2,"z":1}]},"b":1}"#
        );
        assert_eq!(canonical_json(&json!("x\"y")), r#""x\"y""#);
    }

    #[test]
    fn hashes_ignore_key_order_and_use_the_key() {
        let k = KeyRing::new("k", rand::random()).unwrap();
        let h1 = data_hash(&k, &json!({"a": 1, "b": 2}));
        assert_eq!(h1, data_hash(&k, &json!({"b": 2, "a": 1})));
        assert_ne!(h1, data_hash(&k, &json!({"a": 1, "b": 3})));
        assert_ne!(
            h1,
            data_hash(
                &KeyRing::new("k", rand::random()).unwrap(),
                &json!({"a": 1, "b": 2})
            )
        );
    }

    #[test]
    fn cursor_round_trip_and_errors() {
        let c = Cursor {
            updated_at_us: 1_700_000_000_123_456,
            id: Uuid::from_u128(99),
        };
        assert_eq!(Cursor::decode(&c.encode()).unwrap(), c);
        assert!(!c.encode().contains('='));
        for bad in ["", "!!!", "YWJj", "MTI6bm90LWEtdXVpZA"] {
            assert!(Cursor::decode(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn batch_counts() {
        let mut b = BatchOutcome::default();
        b.push("1".into(), Change::Added);
        b.push("2".into(), Change::Updated);
        b.push("3".into(), Change::Deleted);
        b.push("4".into(), Change::Unchanged);
        b.push("5".into(), Change::Ignored);
        assert_eq!(
            (
                b.added.len(),
                b.updated.len(),
                b.deleted.len(),
                b.unchanged.len()
            ),
            (1, 1, 1, 1)
        );
        let mut c = BatchOutcome::default();
        c.extend(b);
        assert_eq!(c.added, vec!["1"]);
    }

    #[test]
    fn limits_and_filters() {
        assert_eq!(check_limit(None).unwrap(), DEFAULT_LIMIT);
        assert_eq!(check_limit(Some(1)).unwrap(), 1);
        assert_eq!(check_limit(Some(MAX_LIMIT)).unwrap(), MAX_LIMIT);
        assert!(check_limit(Some(0)).is_err());
        assert!(check_limit(Some(MAX_LIMIT + 1)).is_err());
        assert_eq!(
            parse_filter("added,UPDATED").unwrap(),
            vec![LastAction::Added, LastAction::Updated]
        );
        assert_eq!(parse_filter("deleted").unwrap(), vec![LastAction::Deleted]);
        assert!(parse_filter("added,nope").is_err());
        assert_eq!(LastAction::parse("Deleted"), Some(LastAction::Deleted));
        assert_eq!(
            serde_json::to_value(LastAction::Added).unwrap(),
            json!("ADDED")
        );
    }

    /// The first `canonical_json`: `serde_json` writes each key and each
    /// scalar. Stored data hashes depend on these bytes.
    fn canonical_model(value: &Value) -> String {
        match value {
            Value::Object(map) => {
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                let parts: Vec<String> = keys
                    .iter()
                    .map(|k| {
                        format!(
                            "{}:{}",
                            Value::String((*k).clone()),
                            canonical_model(&map[*k])
                        )
                    })
                    .collect();
                format!("{{{}}}", parts.join(","))
            }
            Value::Array(items) => {
                let parts: Vec<String> = items.iter().map(canonical_model).collect();
                format!("[{}]", parts.join(","))
            }
            other => other.to_string(),
        }
    }

    /// JSON values with all the escape classes in text: control
    /// characters, quotes, back slashes, DEL and characters out of ASCII.
    pub(crate) fn any_json() -> impl Strategy<Value = Value> {
        let text = "[\\x00-\\x1f\"\\\\\\x7fa-z\u{e9}\u{2028}\u{1f600}]{0,8}";
        let leaf = prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::Bool),
            any::<i64>().prop_map(Value::from),
            any::<u64>().prop_map(Value::from),
            any::<f64>().prop_map(Value::from),
            text.prop_map(Value::String),
        ];
        leaf.prop_recursive(3, 32, 6, move |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
                prop::collection::vec((text, inner), 0..6)
                    .prop_map(|kv| Value::Object(kv.into_iter().collect())),
            ]
        })
    }

    #[test]
    fn canonical_json_escapes_like_serde_json() {
        let all: String = (0u8..0x80)
            .map(char::from)
            .chain(['\u{e9}', '\u{2028}', '\u{1f600}'])
            .collect();
        let v = json!({ all.clone(): [all, 1.5, -0.0, 1e300, -7, u64::MAX, null, false] });
        assert_eq!(canonical_json(&v), canonical_model(&v));
    }

    proptest! {
        #[test]
        fn record_id_matches_the_text_of_the_connection(c in any::<u128>(), model in "[a-z_]{1,20}", ext in ".{0,40}") {
            let c = Uuid::from_u128(c);
            let name = crate::crypto::aad(&[&c.to_string(), &model, &ext]);
            prop_assert_eq!(record_id(c, &model, &ext), Uuid::new_v5(&RECORD_NAMESPACE, &name));
        }
    }

    proptest! {
        #[test]
        fn canonical_json_matches_the_serde_model(v in any_json()) {
            prop_assert_eq!(canonical_json(&v), canonical_model(&v));
        }

        #[test]
        fn any_cursor_round_trips(us in any::<i64>(), id in any::<u128>()) {
            let c = Cursor { updated_at_us: us, id: Uuid::from_u128(id) };
            prop_assert_eq!(Cursor::decode(&c.encode()).unwrap(), c);
        }
    }
}
