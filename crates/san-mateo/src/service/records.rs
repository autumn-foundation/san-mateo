//! Records: batch save, batch delete and cursor reads.

use std::collections::HashMap;
use std::collections::hash_map::Entry;

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{PruneOutcome, RecordPage, RecordsRequest, SanMateo, invalid};

/// The page size of a prune call with no limit, as in Nango.
const PRUNE_DEFAULT_LIMIT: u32 = 1_000;
use crate::error::Result;
use crate::model::ConnectionKey;
use crate::records::{self, BatchOutcome, Cursor, RecordQuery};
use crate::store::{RecordRow, RecordWrite};

fn rfc3339(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::AutoSi, true)
}

fn record_aad(connection: Uuid, model: &str, id: Uuid) -> Vec<u8> {
    // The text of each id goes in a stack buffer: no `String` for each record.
    let (mut c, mut i) = (Uuid::encode_buffer(), Uuid::encode_buffer());
    crate::crypto::aad(&[
        "record",
        connection.hyphenated().encode_lower(&mut c),
        model,
        id.hyphenated().encode_lower(&mut i),
    ])
}

fn check_model(model: &str) -> Result<()> {
    if model.is_empty() || model.len() > 255 {
        return Err(invalid("the model name must be 1 to 255 chars"));
    }
    Ok(())
}

/// Returns the records with one entry for each external id. A later record
/// replaces an earlier one. The order of first use stays.
///
/// A hash index finds the first use of each id, so the cost is linear in
/// the batch size. A batch with no duplicate ids comes back as it is.
fn dedupe(records: Vec<Value>) -> Result<Vec<(String, Value)>> {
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
        let cursor = Cursor {
            updated_at_us: row.updated_at.timestamp_micros(),
            id: row.id,
        };
        let meta = json!({
            "first_seen_at": rfc3339(row.created_at),
            "last_modified_at": rfc3339(row.updated_at),
            "last_action": row.last_action(),
            "deleted_at": row.deleted_at.map(rfc3339),
            "pruned_at": row.pruned_at.map(rfc3339),
            "cursor": cursor.encode(),
        });
        match &mut data {
            Value::Object(m) => {
                m.insert("_nango_metadata".to_owned(), meta);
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
        let records = rows
            .iter()
            .map(|r| self.record_json(conn.id, &request.model, r))
            .collect::<Result<Vec<_>>>()?;
        Ok(RecordPage {
            records,
            next_cursor,
        })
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
