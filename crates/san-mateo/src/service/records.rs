//! Records: batch save, batch delete and cursor reads.

use std::collections::HashMap;
use std::collections::hash_map::Entry;

use chrono::{DateTime, SecondsFormat, Utc};
use serde::Serialize;
use serde::de::{self, Deserializer as _, MapAccess, Visitor};
use serde_json::value::RawValue;
use serde_json::{Value, json};
use uuid::Uuid;

use super::{PruneOutcome, RecordPage, RecordsRequest, SanMateo, invalid};

/// The page size of a prune call with no limit, as in Nango.
const PRUNE_DEFAULT_LIMIT: u32 = 1_000;
use crate::error::Result;
use crate::model::ConnectionKey;
use crate::records::{self, BatchOutcome, Cursor, LastAction, RecordQuery};
use crate::store::{RecordRow, RecordWrite};

fn rfc3339(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::AutoSi, true)
}

pub(super) fn record_aad(connection: Uuid, model: &str, id: Uuid) -> Vec<u8> {
    // The text of each id goes in a stack buffer: no `String` for each record.
    let (mut c, mut i) = (Uuid::encode_buffer(), Uuid::encode_buffer());
    crate::crypto::aad(&[
        "record",
        connection.hyphenated().encode_lower(&mut c),
        model,
        id.hyphenated().encode_lower(&mut i),
    ])
}

pub(super) fn check_model(model: &str) -> Result<()> {
    if model.is_empty() || model.len() > 255 {
        return Err(invalid("the model name must be 1 to 255 chars"));
    }
    crate::store::check_text("the model name", model)
}

/// The key of the record metadata in each record of a page.
const METADATA_KEY: &str = "_nango_metadata";

/// The `_nango_metadata` of a record. The fields are in the order of their
/// names, as in a `serde_json::Map`. Then the JSON text of this struct and
/// the JSON text of its `Value` are the same.
#[derive(Serialize)]
struct Metadata {
    cursor: String,
    deleted_at: Option<String>,
    first_seen_at: String,
    last_action: LastAction,
    last_modified_at: String,
    pruned_at: Option<String>,
}

impl Metadata {
    fn of(row: &RecordRow) -> Self {
        Self {
            cursor: Cursor {
                updated_at_us: row.updated_at.timestamp_micros(),
                id: row.id,
            }
            .encode(),
            deleted_at: row.deleted_at.map(rfc3339),
            first_seen_at: rfc3339(row.created_at),
            last_action: row.last_action(),
            last_modified_at: rfc3339(row.updated_at),
            pruned_at: row.pruned_at.map(rfc3339),
        }
    }
}

/// Writes `n` into `out` as `width` decimal digits, with leading zeros.
/// The digits of `n` past `width` are lost: `n` must have fewer digits.
fn push_digits(out: &mut Vec<u8>, mut n: u32, width: usize) {
    let start = out.len();
    out.resize(start + width, b'0');
    for slot in out.iter_mut().skip(start).rev() {
        *slot = b"0123456789"[(n % 10) as usize];
        n /= 10;
    }
}

/// Writes the text of [`rfc3339`] of `t` into `out`, as JSON text: in
/// quotes. The steps are the steps of `chrono` for
/// `SecondsFormat::AutoSi` and `Z`, with no `fmt` machinery for a year
/// from 0 to 9999.
fn write_rfc3339(t: DateTime<Utc>, out: &mut Vec<u8>) -> std::io::Result<()> {
    use chrono::{Datelike as _, Timelike as _};
    out.push(b'"');
    match u32::try_from(t.year()) {
        Ok(year) if year <= 9999 => push_digits(out, year, 4),
        // ISO 8601 gives the sign of a year out of this range.
        _ => std::io::Write::write_fmt(out, format_args!("{:+05}", t.year()))?,
    }
    let (mut sec, mut nano) = (t.second(), t.nanosecond());
    // A leap second.
    if nano >= 1_000_000_000 {
        sec += 1;
        nano -= 1_000_000_000;
    }
    for (mark, part) in [
        (b'-', t.month()),
        (b'-', t.day()),
        (b'T', t.hour()),
        (b':', t.minute()),
        (b':', sec),
    ] {
        out.push(mark);
        push_digits(out, part, 2);
    }
    let (fraction, width) = if nano == 0 {
        (0, 0)
    } else if nano % 1_000_000 == 0 {
        (nano / 1_000_000, 3)
    } else if nano % 1_000 == 0 {
        (nano / 1_000, 6)
    } else {
        (nano, 9)
    };
    if width > 0 {
        out.push(b'.');
        push_digits(out, fraction, width);
    }
    out.extend_from_slice(b"Z\"");
    Ok(())
}

/// Writes `null`, or the JSON text of [`rfc3339`] of `t`, into `out`.
fn write_rfc3339_or_null(t: Option<DateTime<Utc>>, out: &mut Vec<u8>) -> std::io::Result<()> {
    if let Some(t) = t {
        write_rfc3339(t, out)
    } else {
        out.extend_from_slice(b"null");
        Ok(())
    }
}

/// Writes the JSON text of the `_nango_metadata` of `row` into `out`. The
/// bytes are the bytes of `serde_json::to_vec(&Metadata::of(row))`, but
/// with no `String` for each field. No field has a character that JSON
/// escapes: the cursor is base64url and the times are RFC 3339.
fn write_metadata(row: &RecordRow, out: &mut Vec<u8>) -> std::io::Result<()> {
    out.extend_from_slice(b"{\"cursor\":\"");
    Cursor {
        updated_at_us: row.updated_at.timestamp_micros(),
        id: row.id,
    }
    .write_to(out);
    out.extend_from_slice(b"\",\"deleted_at\":");
    write_rfc3339_or_null(row.deleted_at, out)?;
    out.extend_from_slice(b",\"first_seen_at\":");
    write_rfc3339(row.created_at, out)?;
    out.extend_from_slice(b",\"last_action\":");
    serde_json::to_writer(&mut *out, &row.last_action())?;
    out.extend_from_slice(b",\"last_modified_at\":");
    write_rfc3339(row.updated_at, out)?;
    out.extend_from_slice(b",\"pruned_at\":");
    write_rfc3339_or_null(row.pruned_at, out)?;
    out.push(b'}');
    Ok(())
}

/// A page of records as JSON text, for the REST route.
pub(crate) struct RecordsText {
    /// The JSON array of the records, each with `_nango_metadata`.
    pub(crate) records: Vec<u8>,
    /// The cursor of the next page, if one exists.
    pub(crate) next_cursor: Option<String>,
}

/// Finds where `_nango_metadata` goes in the JSON text of an object.
///
/// Returns the byte range to replace: an empty range to add the key, or the
/// range of the key that is there. Returns `None` when the text is not a
/// compact object (white space at the top level), when a top-level key has
/// an escape, or when the top-level keys are not in order. Then the caller
/// uses the `Value` path.
fn metadata_place(text: &str) -> Option<(usize, usize)> {
    struct Place<'t>(&'t str);

    impl Place<'_> {
        /// The byte offset of `part`, a slice of the text.
        fn offset(&self, part: &str) -> Option<usize> {
            part.as_ptr().addr().checked_sub(self.0.as_ptr().addr())
        }
    }

    impl<'de> Visitor<'de> for Place<'de> {
        type Value = (usize, usize);

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a compact JSON object")
        }

        fn visit_map<M: MapAccess<'de>>(
            self,
            mut map: M,
        ) -> std::result::Result<Self::Value, M::Error> {
            let loose = || de::Error::custom("the object is not compact");
            // `last_end` is the byte after the last value: a `,` or the
            // `}`. Before the first key, it is the `{` at byte 0.
            let mut last_end = 0;
            // `end` is `last_end` for the last key before `_nango_metadata`.
            let mut end = 1;
            let mut found = None;
            let mut last: Option<&'de str> = None;
            // A `&str` key has no escape: serde_json refuses to borrow one.
            while let Some(key) = map.next_key::<&'de str>()? {
                if last.is_some_and(|l| l >= key) {
                    return Err(de::Error::custom("the keys are not in order"));
                }
                last = Some(key);
                let value: &'de RawValue = map.next_value()?;
                let key_start = self.offset(key).ok_or_else(loose)?;
                let value_start = self.offset(value.get()).ok_or_else(loose)?;
                // The compact form: `,"key":value` (or `{"key":value`).
                if key_start != last_end + 2 || value_start != key_start + key.len() + 2 {
                    return Err(loose());
                }
                let value_end = value_start + value.get().len();
                match key.cmp(METADATA_KEY) {
                    std::cmp::Ordering::Less => end = value_end,
                    std::cmp::Ordering::Equal => found = Some((end, value_end)),
                    std::cmp::Ordering::Greater => {}
                }
                last_end = value_end;
            }
            let closed = if last.is_none() {
                self.0 == "{}"
            } else {
                self.0.len() == last_end + 1
            };
            if !closed {
                return Err(loose());
            }
            Ok(found.unwrap_or((end, end)))
        }
    }

    let mut de = serde_json::Deserializer::from_str(text);
    let place = (&mut de).deserialize_map(Place(text)).ok()?;
    de.end().ok()?;
    Some(place)
}

/// Writes the JSON text of a stored record with the metadata that
/// `write_meta` writes as its `_nango_metadata` into `out`. The bytes are
/// the bytes of the `Value` path of [`SanMateo::record_json`] when `text`
/// is the compact text of `serde_json::to_vec` of a `Value`, as
/// `save_records` writes it. Returns `false`, and writes nothing, when
/// `text` is not such an object.
fn write_with_metadata(
    text: &str,
    write_meta: impl FnOnce(&mut Vec<u8>) -> std::io::Result<()>,
    out: &mut Vec<u8>,
) -> bool {
    let Some((head, rest)) = metadata_place(text)
        .and_then(|(start, stop)| Some((text.get(..start)?, text.get(stop..)?)))
    else {
        return false;
    };
    let mark = out.len();
    out.extend_from_slice(head.as_bytes());
    // After a key, the metadata needs a comma.
    if head.len() > 1 {
        out.push(b',');
    }
    out.push(b'"');
    out.extend_from_slice(METADATA_KEY.as_bytes());
    out.extend_from_slice(b"\":");
    if write_meta(out).is_err() {
        out.truncate(mark);
        return false;
    }
    // As the first key, the metadata needs a comma before the next key.
    if head.len() == 1 && rest.starts_with('"') {
        out.push(b',');
    }
    out.extend_from_slice(rest.as_bytes());
    true
}

/// Returns the records with one entry for each external id. A later record
/// replaces an earlier one. The order of first use stays.
///
/// A hash index finds the first use of each id, so the cost is linear in
/// the batch size. A batch with no duplicate ids comes back as it is.
pub(super) fn dedupe(records: Vec<Value>) -> Result<Vec<(String, Value)>> {
    let pairs = records
        .into_iter()
        .map(|r| Ok((records::external_id(&r)?, r)))
        .collect::<Result<Vec<_>>>()?;
    // For each output place, in the order of first use: the index in
    // `pairs` of the last record with that id.
    let mut source: Vec<usize> = Vec::with_capacity(pairs.len());
    let mut place: HashMap<&str, usize> = HashMap::with_capacity(pairs.len());
    for (i, (id, _)) in pairs.iter().enumerate() {
        match place.entry(id.as_str()) {
            Entry::Occupied(e) => source[*e.get()] = i,
            Entry::Vacant(e) => {
                e.insert(source.len());
                source.push(i);
            }
        }
    }
    drop(place);
    if source.len() == pairs.len() {
        return Ok(pairs);
    }
    let mut pairs: Vec<Option<(String, Value)>> = pairs.into_iter().map(Some).collect();
    Ok(source.into_iter().filter_map(|i| pairs[i].take()).collect())
}

impl SanMateo {
    /// Saves records. Each record must have an `id`. A later record with the
    /// same `id` in one batch replaces an earlier one.
    ///
    /// # Errors
    ///
    /// [`crate::Error::UnknownConnection`], [`crate::Error::Invalid`].
    pub async fn save_records(
        &self,
        env: &str,
        key: &ConnectionKey,
        model: &str,
        records: Vec<Value>,
    ) -> Result<BatchOutcome> {
        check_model(model)?;
        let conn = self.connection_row(env, key).await?;
        let mut writes = Vec::new();
        let hasher = records::data_hasher(&self.inner.keys);
        for (external_id, record) in dedupe(records)? {
            let id = records::record_id(conn.id, model, &external_id);
            writes.push(RecordWrite {
                data_hash: records::hash_data(&hasher, &record),
                data: self
                    .inner
                    .keys
                    .seal_json(&record, &record_aad(conn.id, model, id))?,
                id,
                external_id,
            });
        }
        let changes = self
            .inner
            .store
            .upsert_records(conn.id, model, writes, self.now())
            .await?;
        let mut out = BatchOutcome::default();
        for (id, change) in changes {
            out.push(id, change);
        }
        Ok(out)
    }

    /// Marks records as deleted.
    ///
    /// # Errors
    ///
    /// [`crate::Error::UnknownConnection`], [`crate::Error::Invalid`].
    pub async fn delete_records(
        &self,
        env: &str,
        key: &ConnectionKey,
        model: &str,
        records: Vec<Value>,
    ) -> Result<BatchOutcome> {
        check_model(model)?;
        let conn = self.connection_row(env, key).await?;
        let ids = dedupe(records)?
            .into_iter()
            .map(|(external, _)| (records::record_id(conn.id, model, &external), external))
            .collect();
        let changes = self
            .inner
            .store
            .delete_records(conn.id, model, ids, self.now())
            .await?;
        let mut out = BatchOutcome::default();
        for (id, change) in changes {
            out.push(id, change);
        }
        Ok(out)
    }

    fn record_json(&self, connection: Uuid, model: &str, row: &RecordRow) -> Result<Value> {
        // A pruned record keeps only its id and metadata.
        let mut data: Value = if row.pruned_at.is_some() || row.data.is_empty() {
            json!({ "id": row.external_id })
        } else {
            self.inner
                .keys
                .open_json(&row.data, &record_aad(connection, model, row.id))?
        };
        let meta = serde_json::to_value(Metadata::of(row))
            .map_err(|e| crate::Error::Internal(format!("serialize: {e}")))?;
        match &mut data {
            Value::Object(m) => {
                m.insert(METADATA_KEY.to_owned(), meta);
            }
            other => {
                *other = json!({ "id": row.external_id, "value": other.clone(), "_nango_metadata": meta });
            }
        }
        Ok(data)
    }

    /// Empties the data of records up to and with the record of
    /// `until_cursor` (a `_nango_metadata.cursor`), as Nango
    /// `PATCH /records/prune`. The metadata stays. A later save of the same
    /// data puts it back. `limit` is 1 to 10,000, default 1,000. When
    /// `has_more` is `true`, call again with the same cursor.
    ///
    /// # Errors
    ///
    /// [`crate::Error::UnknownConnection`], [`crate::Error::Invalid`].
    pub async fn prune_records(
        &self,
        env: &str,
        key: &ConnectionKey,
        model: &str,
        until_cursor: &str,
        limit: Option<u32>,
    ) -> Result<PruneOutcome> {
        check_model(model)?;
        let limit = records::check_limit(limit.or(Some(PRUNE_DEFAULT_LIMIT)))?;
        let until = Cursor::decode(until_cursor)?;
        let conn = self.connection_row(env, key).await?;
        let (count, has_more) = self
            .inner
            .store
            .prune_records(conn.id, model, until, limit, self.now())
            .await?;
        Ok(PruneOutcome { count, has_more })
    }

    /// Reads a page of records.
    ///
    /// # Errors
    ///
    /// [`crate::Error::UnknownConnection`], [`crate::Error::Invalid`].
    pub async fn list_records(
        &self,
        env: &str,
        key: &ConnectionKey,
        request: RecordsRequest,
    ) -> Result<RecordPage> {
        let (connection, model, rows, next_cursor) = self.record_rows(env, key, request).await?;
        let records = rows
            .iter()
            .map(|r| self.record_json(connection, &model, r))
            .collect::<Result<Vec<_>>>()?;
        Ok(RecordPage {
            records,
            next_cursor,
        })
    }

    /// Reads a page of records as [`SanMateo::list_records`] does, and
    /// writes the records as one JSON array text. The text is the JSON of
    /// [`RecordPage::records`], but the stored JSON of each record goes into
    /// it with no parse. The REST route uses it.
    ///
    /// # Errors
    ///
    /// The errors of [`SanMateo::list_records`].
    pub(crate) async fn list_records_text(
        &self,
        env: &str,
        key: &ConnectionKey,
        request: RecordsRequest,
    ) -> Result<RecordsText> {
        let (connection, model, rows, next_cursor) = self.record_rows(env, key, request).await?;
        let mut records = Vec::with_capacity(rows.iter().map(|r| r.data.len()).sum::<usize>() + 2);
        records.push(b'[');
        for (i, row) in rows.iter().enumerate() {
            if i > 0 {
                records.push(b',');
            }
            self.write_record(connection, &model, row, &mut records)?;
        }
        records.push(b']');
        Ok(RecordsText {
            records,
            next_cursor,
        })
    }

    /// Writes the JSON text of one record of a page into `out`.
    fn write_record(
        &self,
        connection: Uuid,
        model: &str,
        row: &RecordRow,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        if row.pruned_at.is_none() && !row.data.is_empty() {
            let plain = self
                .inner
                .keys
                .open(&row.data, &record_aad(connection, model, row.id))?;
            if let Ok(text) = std::str::from_utf8(&plain)
                && write_with_metadata(text, |o| write_metadata(row, o), out)
            {
                return Ok(());
            }
        }
        // A pruned record, or a value that is not a compact object: the
        // `Value` path gives the same bytes.
        let value = self.record_json(connection, model, row)?;
        serde_json::to_writer(&mut *out, &value)
            .map_err(|e| crate::Error::Internal(format!("serialize: {e}")))
    }

    /// Checks a records request and reads its rows: the connection id, the
    /// model, the rows of the page and the cursor of the next page.
    async fn record_rows(
        &self,
        env: &str,
        key: &ConnectionKey,
        request: RecordsRequest,
    ) -> Result<(Uuid, String, Vec<RecordRow>, Option<String>)> {
        check_model(&request.model)?;
        let limit = records::check_limit(request.limit)?;
        if request.ids.len() > records::MAX_IDS {
            return Err(invalid(format!("at most {} ids", records::MAX_IDS)));
        }
        let cursor = request.cursor.as_deref().map(Cursor::decode).transpose()?;
        let modified_after_us = request
            .modified_after
            .as_deref()
            .map(|s| {
                DateTime::parse_from_rfc3339(s)
                    .map(|t| t.timestamp_micros())
                    .map_err(|_| invalid("modified_after must be an RFC 3339 time"))
            })
            .transpose()?;
        let filter = request
            .filter
            .as_deref()
            .map(records::parse_filter)
            .transpose()?
            .unwrap_or_default();
        let conn = self.connection_row(env, key).await?;
        let query = RecordQuery {
            model: request.model.clone(),
            cursor,
            modified_after_us,
            limit,
            filter,
            external_ids: request.ids,
        };
        let mut rows = self.inner.store.list_records(conn.id, &query).await?;
        let more = rows.len() > limit as usize;
        rows.truncate(limit as usize);
        let next_cursor = more.then(|| rows.last()).flatten().map(|r| {
            Cursor {
                updated_at_us: r.updated_at.timestamp_micros(),
                id: r.id,
            }
            .encode()
        });
        Ok((conn.id, request.model, rows, next_cursor))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn record_aad_matches_the_text_of_the_ids(c in any::<u128>(), id in any::<u128>(), model in "[a-z_]{1,20}") {
            let (c, id) = (Uuid::from_u128(c), Uuid::from_u128(id));
            prop_assert_eq!(
                record_aad(c, &model, id),
                crate::crypto::aad(&["record", &c.to_string(), &model, &id.to_string()])
            );
        }
    }

    fn sample_meta(deleted: bool) -> Metadata {
        Metadata {
            cursor: "Y3Vyc29y".to_owned(),
            deleted_at: deleted.then(|| "2026-12-01T10:00:00Z".to_owned()),
            first_seen_at: "2025-03-14T09:26:53Z".to_owned(),
            last_action: if deleted {
                LastAction::Deleted
            } else {
                LastAction::Updated
            },
            last_modified_at: "2026-12-01T10:00:00.5Z".to_owned(),
            pruned_at: None,
        }
    }

    /// The reference: the `Value` path of `record_json`.
    fn with_metadata_model(value: &Value, meta: &Metadata) -> String {
        let mut value = value.clone();
        if let Value::Object(m) = &mut value {
            m.insert(
                "_nango_metadata".to_owned(),
                serde_json::to_value(meta).unwrap(),
            );
        }
        value.to_string()
    }

    fn spliced(text: &str, meta: &Metadata) -> Option<String> {
        let mut out = Vec::new();
        write_with_metadata(
            text,
            |o| serde_json::to_writer(o, meta).map_err(std::io::Error::other),
            &mut out,
        )
        .then(|| String::from_utf8(out).unwrap())
    }

    fn json_leaf() -> impl Strategy<Value = Value> {
        prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::from),
            any::<i64>().prop_map(Value::from),
            any::<u64>().prop_map(Value::from),
            any::<f64>().prop_map(Value::from),
            any::<String>().prop_map(Value::from),
        ]
    }

    /// Keys near `_nango_metadata` in the order of bytes, and keys with
    /// escapes and non-ASCII text.
    fn json_key() -> impl Strategy<Value = String> {
        prop_oneof![
            Just("_nango_metadata".to_owned()),
            Just("_nango_metadat".to_owned()),
            Just("_nango_metadataz".to_owned()),
            Just(String::new()),
            "[A-Za-z_]{1,6}",
            any::<String>(),
            "[a-z\"\\\n\u{1}é]{1,4}",
        ]
    }

    fn json_value() -> impl Strategy<Value = Value> {
        json_leaf().prop_recursive(3, 24, 6, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
                prop::collection::btree_map(json_key(), inner, 0..6)
                    .prop_map(|m| Value::Object(m.into_iter().collect())),
            ]
        })
    }

    proptest! {
        #[test]
        fn the_spliced_text_is_the_text_of_the_value_path(
            value in json_value(),
            deleted in any::<bool>(),
        ) {
            let meta = sample_meta(deleted);
            let text = serde_json::to_string(&value).unwrap();
            if let Some(got) = spliced(&text, &meta) {
                prop_assert_eq!(got, with_metadata_model(&value, &meta));
            } else {
                // Only a value that is not an object, or an object with an
                // escape in a top-level key, takes the `Value` path.
                let plain_keys = value.as_object().is_some_and(|m| {
                    m.keys().all(|k| serde_json::to_string(k).unwrap().len() == k.len() + 2)
                });
                prop_assert!(!plain_keys, "the fast path refused {}", text);
            }
        }
    }

    #[test]
    fn the_metadata_goes_in_the_order_of_the_keys() {
        let meta = sample_meta(false);
        for value in [
            json!({}),
            json!({"Zeta": 1}),
            json!({"a": 1}),
            json!({"Zeta": 1, "a": [1, {"b": null}]}),
            json!({"_nango_metadata": "old"}),
            json!({"A": 1, "_nango_metadata": {"x": 1}, "z": 2}),
        ] {
            let text = value.to_string();
            assert_eq!(
                spliced(&text, &meta),
                Some(with_metadata_model(&value, &meta))
            );
        }
    }

    #[test]
    fn a_number_comes_back_with_the_digits_it_was_saved_with() {
        // Without the `float_roundtrip` feature, a parse of this text gives
        // a different `f64`: 4.0237858495557197e-28.
        let value = json!({"v": 4.023_785_849_555_72e-28_f64});
        let text = value.to_string();
        assert_eq!(text, r#"{"v":4.02378584955572e-28}"#);
        let got = spliced(&text, &sample_meta(false)).unwrap();
        assert!(got.starts_with(r#"{"_nango_metadata":"#), "{got}");
        assert!(got.ends_with(r#","v":4.02378584955572e-28}"#), "{got}");
    }

    #[test]
    fn a_text_that_is_not_a_compact_object_takes_the_value_path() {
        let meta = sample_meta(false);
        for text in [
            r#"{"a": 1}"#,
            r#" {"a":1}"#,
            r#"{"a":1} "#,
            r#"{ "a":1}"#,
            r#"{"a":1 ,"b":2}"#,
            r#"{"b":1,"a":2}"#,
            r#"{"a":1,"a":2}"#,
            r#"{"\u0061":1}"#,
            r#"{"a":1}x"#,
            "{ }",
            "[1]",
            "\"a\"",
            "7",
            "{",
            "",
        ] {
            assert_eq!(spliced(text, &meta), None, "{text}");
        }
    }

    /// A time in all the range of `DateTime<Utc>`, with nanoseconds that
    /// are often a whole count of milliseconds or microseconds, and with
    /// leap seconds.
    fn any_time() -> impl Strategy<Value = DateTime<Utc>> {
        let (min, max) = (
            DateTime::<Utc>::MIN_UTC.timestamp(),
            DateTime::<Utc>::MAX_UTC.timestamp(),
        );
        let secs = prop_oneof![
            min..=max,
            -62_167_219_200_i64..253_402_300_800,
            Just(-62_167_219_201),
            Just(-62_167_219_200),
            Just(253_402_300_799),
            Just(253_402_300_800),
        ];
        let nanos = prop_oneof![
            Just(0_u32),
            (0_u32..1_000).prop_map(|ms| ms * 1_000_000),
            (0_u32..1_000_000).prop_map(|us| us * 1_000),
            0_u32..1_000_000_000,
        ];
        (secs, nanos, any::<bool>()).prop_filter_map("in range", |(s, n, leap)| {
            // `chrono` takes a leap second only at second 59.
            let (s, n) = if leap {
                (s - s.rem_euclid(60) + 59, n + 1_000_000_000)
            } else {
                (s, n)
            };
            DateTime::from_timestamp(s, n)
        })
    }

    fn any_row() -> impl Strategy<Value = RecordRow> {
        (
            any::<u128>(),
            any_time(),
            prop_oneof![Just(None), any_time().prop_map(Some)],
            prop_oneof![Just(None), any_time().prop_map(Some)],
            prop_oneof![Just(None), any_time().prop_map(Some)],
        )
            .prop_map(
                |(id, created_at, updated_at, deleted_at, pruned_at)| RecordRow {
                    id: Uuid::from_u128(id),
                    external_id: "r1".to_owned(),
                    data: String::new(),
                    data_hash: String::new(),
                    created_at,
                    // `None`: an added record, with the same two times.
                    updated_at: updated_at.unwrap_or(created_at),
                    deleted_at,
                    pruned_at,
                },
            )
    }

    fn written_metadata(row: &RecordRow) -> String {
        let mut out = b"x".to_vec();
        write_metadata(row, &mut out).unwrap();
        String::from_utf8(out.split_off(1)).unwrap()
    }

    proptest! {
        #[test]
        fn the_written_time_is_the_text_of_rfc3339(t in any_time()) {
            let mut out = Vec::new();
            write_rfc3339(t, &mut out).unwrap();
            prop_assert_eq!(String::from_utf8(out).unwrap(), format!("\"{}\"", rfc3339(t)));
        }

        #[test]
        fn the_written_metadata_is_the_json_of_the_metadata(row in any_row()) {
            prop_assert_eq!(
                written_metadata(&row),
                serde_json::to_string(&Metadata::of(&row)).unwrap()
            );
        }
    }

    #[test]
    fn the_written_time_keeps_the_edges_of_rfc3339() {
        for (s, n) in [
            (0, 0),
            (0, 1),
            (0, 1_000),
            (0, 1_000_000),
            (59, 1_500_000_000),
            (-62_167_219_201, 0),
            (-62_167_219_200, 0),
            (253_402_300_799, 999_999_999),
            (253_402_300_800, 0),
        ] {
            let t = DateTime::from_timestamp(s, n).unwrap();
            let mut out = Vec::new();
            write_rfc3339(t, &mut out).unwrap();
            assert_eq!(
                String::from_utf8(out).unwrap(),
                format!("\"{}\"", rfc3339(t))
            );
        }
    }

    proptest! {
        #[test]
        fn the_written_cursor_is_the_encoded_cursor(us in any::<i64>(), id in any::<u128>()) {
            let cursor = Cursor { updated_at_us: us, id: Uuid::from_u128(id) };
            let mut out = b"x".to_vec();
            cursor.write_to(&mut out);
            let want = cursor.encode();
            prop_assert_eq!(&out[1..], want.as_bytes());
        }
    }

    #[test]
    fn the_written_cursor_keeps_the_edges_of_the_time() {
        for us in [i64::MIN, -1, 0, 1, i64::MAX] {
            let cursor = Cursor {
                updated_at_us: us,
                id: Uuid::max(),
            };
            let mut out = Vec::new();
            cursor.write_to(&mut out);
            assert_eq!(out, cursor.encode().into_bytes());
        }
    }

    /// The reference: a linear search for each record.
    fn dedupe_model(records: Vec<Value>) -> Result<Vec<(String, Value)>> {
        let mut out: Vec<(String, Value)> = Vec::new();
        for r in records {
            let id = records::external_id(&r)?;
            match out.iter_mut().find(|(e, _)| *e == id) {
                Some(slot) => slot.1 = r,
                None => out.push((id, r)),
            }
        }
        Ok(out)
    }

    #[test]
    fn a_later_record_replaces_an_earlier_one_in_the_first_place() {
        let out = dedupe(vec![
            json!({"id": "a", "v": 1}),
            json!({"id": "b", "v": 1}),
            json!({"id": 7, "v": 1}),
            json!({"id": "a", "v": 2}),
            json!({"id": "7", "v": 2}),
            json!({"id": "a", "v": 3}),
        ])
        .unwrap();
        assert_eq!(
            out,
            vec![
                ("a".to_owned(), json!({"id": "a", "v": 3})),
                ("b".to_owned(), json!({"id": "b", "v": 1})),
                ("7".to_owned(), json!({"id": "7", "v": 2})),
            ]
        );
    }

    #[test]
    fn a_batch_with_no_duplicates_keeps_its_order() {
        let records: Vec<Value> = (0..50).map(|i| json!({"id": i})).collect();
        let out = dedupe(records.clone()).unwrap();
        assert_eq!(out.len(), 50);
        for (i, (id, r)) in out.iter().enumerate() {
            assert_eq!(id, &i.to_string());
            assert_eq!(r, &records[i]);
        }
    }

    #[test]
    fn a_record_with_no_id_fails_the_batch() {
        assert!(dedupe(vec![json!({"id": "a"}), json!({"name": "x"})]).is_err());
        assert!(dedupe(vec![json!({"id": "a"}), json!({"id": "a"}), json!(5)]).is_err());
        assert!(dedupe(Vec::new()).unwrap().is_empty());
    }

    fn record() -> impl Strategy<Value = Value> {
        prop_oneof![
            8 => (0_u8..12, 0_u8..4).prop_map(|(id, v)| json!({"id": format!("r{id}"), "v": v})),
            2 => (0_u8..12, 0_u8..4).prop_map(|(id, v)| json!({"id": id, "v": v})),
            1 => Just(json!({"v": 0})),
        ]
    }

    proptest! {
        #[test]
        fn dedupe_matches_the_linear_model(records in proptest::collection::vec(record(), 0..40)) {
            let got = dedupe(records.clone()).ok();
            let want = dedupe_model(records).ok();
            prop_assert_eq!(got, want);
        }
    }
}
