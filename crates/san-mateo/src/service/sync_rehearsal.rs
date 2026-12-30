//! The rehearsal of a sync: what a run would change, with no write
//! (ADR 0061).
//!
//! The function runs with a [`SyncContext`] that sends only read calls to
//! the provider. Saves, deletes and checkpoints stay in memory: the context
//! compares them with the stored records.

use std::collections::{BTreeMap, HashMap};
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use chrono::{DateTime, Utc};
use futures::FutureExt as _;
use serde::Serialize;
use serde_json::Value;
use uuid::Uuid;

use super::functions::{frequency_ms, panic_text};
use super::grant_rules::overrides_method;
use super::records::{check_model, dedupe, record_aad};
use super::{SanMateo, invalid, method_needs_write};
use crate::error::{Error, Result};
use crate::functions::SyncContext;
use crate::model::ConnectionKey;
use crate::policy::{REHEARSE_LIMIT, REHEARSE_SEND, rehearsal_call};
use crate::provider::Provider;
use crate::proxy::ProxyRequest;
use crate::records::{self, BatchOutcome, Change, RecordQuery, RecordState};
use crate::store::RecordRow;

/// The most changes that a [`SyncRehearsal`] lists.
pub const MAX_REHEARSED_CHANGES: usize = 100;
/// The most refused calls that a [`SyncRehearsal`] lists.
pub const MAX_BLOCKED_CALLS: usize = 20;
/// The provider calls of a rehearsal with no limit in the options.
const DEFAULT_CALLS: u32 = 100;
/// The largest limit of provider calls.
const MAX_CALLS: u32 = 1_000;

/// Options of [`SanMateo::rehearse_sync`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SyncRehearsalOptions {
    /// Start with no checkpoint and no last sync date, as a run after
    /// [`SanMateo::reset_sync`]. The records stay.
    pub reset: bool,
    /// The most provider calls, 1 to 1,000. Default 100.
    pub max_calls: Option<u32>,
}

/// What a run of a sync would do.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each flag is one fact of the report, not a state"
)]
pub struct SyncRehearsal {
    /// The sync name.
    pub sync_name: String,
    /// The connection.
    pub connection: ConnectionKey,
    /// `true` when the function gave no error.
    pub success: bool,
    /// The error, when it failed.
    pub error: Option<String>,
    /// `true` when the function ended with no error and the rehearsal
    /// refused no call. Otherwise a run can change more than the rehearsal
    /// tells.
    pub complete: bool,
    /// The last sync date that the function saw.
    pub last_sync_date: Option<DateTime<Utc>>,
    /// The provider calls that the function made. A retry does not count.
    pub calls: u32,
    /// The most provider calls.
    pub max_calls: u32,
    /// `true` when the rehearsal refused a call past `max_calls`.
    pub limit_reached: bool,
    /// The calls that can change something, which the rehearsal did not
    /// send. At most [`MAX_BLOCKED_CALLS`].
    pub blocked: Vec<BlockedCall>,
    /// The counts of each model that the function wrote to.
    pub models: BTreeMap<String, ModelCounts>,
    /// The first changes, in order. At most [`MAX_REHEARSED_CHANGES`].
    pub changes: Vec<RecordChange>,
    /// `true` when the function saved or cleared its checkpoint.
    pub checkpoint_changed: bool,
}

/// A call that a rehearsal did not send.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BlockedCall {
    /// The method. A `GET` is here when a header or a query parameter asks
    /// the provider for another method.
    pub method: String,
    /// The endpoint with no query.
    pub path: String,
}

/// The writes of a rehearsal to one model.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ModelCounts {
    /// New records, and records that came back after a delete.
    pub added: u64,
    /// Records with new content.
    pub updated: u64,
    /// Records with the same content.
    pub unchanged: u64,
    /// Deleted records.
    pub deleted: u64,
}

/// The kind of a [`RecordChange`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RehearsedChange {
    /// The record is new, or it came back after a delete.
    Added,
    /// The content changed.
    Updated,
    /// The record is deleted.
    Deleted,
}

/// One change of a record. It holds no value of the record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecordChange {
    /// The model.
    pub model: String,
    /// The external id.
    pub id: String,
    /// The change.
    pub change: RehearsedChange,
    /// The top-level fields that differ, sorted. Only for an update of a
    /// stored record that has its data: not after a prune, and not for a
    /// second change in the same rehearsal.
    pub fields: Option<Vec<String>>,
}

/// The state of a rehearsal while the function runs.
#[derive(Debug)]
pub(crate) struct Rehearsing {
    max_calls: u32,
    reset: bool,
    /// The catalog entry of the connection.
    provider: Option<Arc<Provider>>,
    seen: Mutex<Seen>,
}

#[derive(Debug, Default)]
struct Seen {
    calls: u32,
    limit_reached: bool,
    blocked: Vec<BlockedCall>,
    any_blocked: bool,
    models: BTreeMap<String, ModelCounts>,
    changes: Vec<RecordChange>,
    /// The records that the function changed, by model and external id.
    written: HashMap<String, HashMap<String, RecordState>>,
    /// The checkpoint, when the function saved or cleared it.
    checkpoint: Checkpoint,
}

/// The checkpoint that the function reads in a rehearsal.
#[derive(Debug, Clone, Default)]
pub(crate) enum Checkpoint {
    /// The stored one.
    #[default]
    Stored,
    /// The one that the function saved, or `None` after a clear.
    Own(Option<Value>),
}

impl Rehearsing {
    fn new(options: SyncRehearsalOptions) -> Result<Self> {
        let max_calls = options.max_calls.unwrap_or(DEFAULT_CALLS);
        if !(1..=MAX_CALLS).contains(&max_calls) {
            return Err(invalid(format!("max_calls must be 1 to {MAX_CALLS}")));
        }
        Ok(Self {
            max_calls,
            reset: options.reset,
            provider: None,
            seen: Mutex::default(),
        })
    }

    fn seen(&self) -> MutexGuard<'_, Seen> {
        self.seen.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Counts a provider call, or refuses it.
    pub(crate) fn admit(&self, request: &ProxyRequest) -> Result<()> {
        let writes = method_needs_write(&request.method)
            || overrides_method(request, self.provider.as_deref());
        let mut seen = self.seen();
        let refusal = match rehearsal_call(writes, seen.calls, self.max_calls) {
            REHEARSE_SEND => {
                seen.calls += 1;
                return Ok(());
            }
            REHEARSE_LIMIT => {
                seen.limit_reached = true;
                format!(
                    "the rehearsal stops after {} provider calls",
                    self.max_calls
                )
            }
            _ => {
                seen.any_blocked = true;
                if seen.blocked.len() < MAX_BLOCKED_CALLS {
                    let path = request.endpoint.split(['?', '#']).next();
                    seen.blocked.push(BlockedCall {
                        method: request.method.clone(),
                        path: path.unwrap_or_default().to_owned(),
                    });
                }
                "a rehearsal does not send a call that can change something".to_owned()
            }
        };
        drop(seen);
        Err(Error::Function(refusal))
    }

    /// The checkpoint that the function reads now.
    pub(crate) fn checkpoint(&self) -> Checkpoint {
        let own = self.seen().checkpoint.clone();
        match own {
            Checkpoint::Stored if self.reset => Checkpoint::Own(None),
            other => other,
        }
    }

    pub(crate) fn set_checkpoint(&self, checkpoint: Option<Value>) {
        self.seen().checkpoint = Checkpoint::Own(checkpoint);
    }
}

impl Seen {
    /// The state of a record: that of an earlier write in this rehearsal,
    /// else the stored one.
    fn state(&self, model: &str, id: &str, stored: Option<&RecordRow>) -> Option<RecordState> {
        self.earlier(model, id).cloned().or_else(|| {
            stored.map(|r| RecordState {
                data_hash: r.data_hash.clone(),
                deleted: r.deleted_at.is_some(),
            })
        })
    }

    fn earlier(&self, model: &str, id: &str) -> Option<&RecordState> {
        self.written.get(model).and_then(|m| m.get(id))
    }

    /// Counts a change and lists it. `fields` runs only for an update that
    /// goes in the list.
    fn note(
        &mut self,
        model: &str,
        id: &str,
        change: Change,
        fields: impl FnOnce() -> Result<Option<Vec<String>>>,
    ) -> Result<()> {
        let counts = self.models.entry(model.to_owned()).or_default();
        let (count, kind) = match change {
            Change::Added => (&mut counts.added, RehearsedChange::Added),
            Change::Updated => (&mut counts.updated, RehearsedChange::Updated),
            Change::Deleted => (&mut counts.deleted, RehearsedChange::Deleted),
            Change::Unchanged => {
                counts.unchanged += 1;
                return Ok(());
            }
            Change::Ignored => return Ok(()),
        };
        *count += 1;
        if self.changes.len() < MAX_REHEARSED_CHANGES {
            let fields = if change == Change::Updated {
                fields()?
            } else {
                None
            };
            self.changes.push(RecordChange {
                model: model.to_owned(),
                id: id.to_owned(),
                change: kind,
                fields,
            });
        }
        Ok(())
    }

    fn write(&mut self, model: &str, id: &str, state: RecordState) {
        self.written
            .entry(model.to_owned())
            .or_default()
            .insert(id.to_owned(), state);
    }
}

/// The top-level fields that differ between two records, sorted.
fn changed_fields(old: &Value, new: &Value) -> Option<Vec<String>> {
    let (old, new) = (old.as_object()?, new.as_object()?);
    let mut fields: Vec<String> = old
        .iter()
        .filter(|(k, v)| new.get(*k) != Some(*v))
        .map(|(k, _)| k)
        .chain(new.keys().filter(|k| !old.contains_key(*k)))
        .cloned()
        .collect();
    fields.sort_unstable();
    Some(fields)
}

impl SanMateo {
    /// Runs a sync function for one connection and tells what the run would
    /// change. It saves no record, checkpoint or sync state, and sends no
    /// `sync` webhook. It sends only read calls to the provider: see
    /// [`SyncRehearsal::blocked`].
    ///
    /// The function is your code. What it writes outside of its context, it
    /// writes in a rehearsal too, unless it asks
    /// [`SyncContext::is_rehearsal`]. A token that expired is refreshed and
    /// stored, as for each provider call. A run of the same sync can go on
    /// at the same time.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownFunction`], [`Error::UnknownConnection`], and
    /// [`Error::Invalid`] for a call limit out of range. An error of the
    /// function is in the reply.
    pub async fn rehearse_sync(
        &self,
        env: &str,
        key: &ConnectionKey,
        sync_name: &str,
        options: SyncRehearsalOptions,
    ) -> Result<SyncRehearsal> {
        let mut rehearsal = Rehearsing::new(options)?;
        let max_calls = rehearsal.max_calls;
        let sync = self.sync_fn(&key.provider_config_key, sync_name)?;
        let conn = self.connection_row(env, key).await?;
        rehearsal.provider = self.catalog().get(&conn.provider);
        let last_sync_date = if options.reset {
            None
        } else {
            self.state_of(conn.id, sync.as_ref()).await?.last_success_at
        };
        let ctx = SyncContext {
            san: self.clone(),
            environment: env.to_owned(),
            key: conn.key(),
            connection: conn.id,
            sync_name: sync.spec().name,
            last_success_at: last_sync_date,
            outcome: Mutex::default(),
            frequency_ms: frequency_ms(sync.as_ref()),
            rehearsal: Some(rehearsal),
        };
        let result = AssertUnwindSafe(sync.run(&ctx))
            .catch_unwind()
            .await
            .unwrap_or_else(|_| Err(panic_text()));
        let seen = ctx
            .rehearsal
            .as_ref()
            .map(|r| std::mem::take(&mut *r.seen()))
            .unwrap_or_default();
        Ok(SyncRehearsal {
            sync_name: ctx.sync_name,
            connection: ctx.key,
            success: result.is_ok(),
            complete: result.is_ok() && !seen.any_blocked && !seen.limit_reached,
            error: result.err().map(|e| e.to_string()),
            last_sync_date,
            calls: seen.calls,
            max_calls,
            limit_reached: seen.limit_reached,
            blocked: seen.blocked,
            models: seen.models,
            changes: seen.changes,
            checkpoint_changed: matches!(seen.checkpoint, Checkpoint::Own(_)),
        })
    }

    /// Reads the stored records with these external ids.
    async fn stored_records(
        &self,
        connection: Uuid,
        model: &str,
        records: &[(String, Value)],
    ) -> Result<HashMap<String, RecordRow>> {
        let mut found = HashMap::with_capacity(records.len());
        for part in records.chunks(records::MAX_IDS) {
            let query = RecordQuery {
                model: model.to_owned(),
                limit: u32::try_from(part.len()).unwrap_or(records::MAX_LIMIT),
                external_ids: part.iter().map(|(id, _)| id.clone()).collect(),
                ..RecordQuery::default()
            };
            let rows = self.inner.store.list_records(connection, &query).await?;
            found.extend(rows.into_iter().map(|r| (r.external_id.clone(), r)));
        }
        Ok(found)
    }

    /// The outcome of [`SanMateo::save_records`], with no write.
    pub(crate) async fn rehearse_save(
        &self,
        rehearsal: &Rehearsing,
        connection: Uuid,
        model: &str,
        records: Vec<Value>,
    ) -> Result<BatchOutcome> {
        check_model(model)?;
        let records = dedupe(records)?;
        let stored = self.stored_records(connection, model, &records).await?;
        let hasher = records::data_hasher(&self.inner.keys);
        let mut out = BatchOutcome::default();
        let mut seen = rehearsal.seen();
        for (id, record) in records {
            let row = stored.get(&id);
            let hash = records::hash_data(&hasher, &record);
            let state = seen.state(model, &id, row);
            let change = records::classify_upsert(state.as_ref(), &hash);
            let first = seen.earlier(model, &id).is_none();
            seen.note(model, &id, change, || {
                let Some(row) = row.filter(|r| first && !r.data.is_empty()) else {
                    return Ok(None);
                };
                let aad = record_aad(connection, model, row.id);
                let old: Value = self.inner.keys.open_json(&row.data, &aad)?;
                Ok(changed_fields(&old, &record))
            })?;
            if change != Change::Unchanged {
                let state = RecordState {
                    data_hash: hash,
                    deleted: false,
                };
                seen.write(model, &id, state);
            }
            out.push(id, change);
        }
        drop(seen);
        Ok(out)
    }

    /// The outcome of [`SanMateo::delete_records`], with no write.
    pub(crate) async fn rehearse_delete(
        &self,
        rehearsal: &Rehearsing,
        connection: Uuid,
        model: &str,
        records: Vec<Value>,
    ) -> Result<BatchOutcome> {
        check_model(model)?;
        let records = dedupe(records)?;
        let stored = self.stored_records(connection, model, &records).await?;
        let mut out = BatchOutcome::default();
        let mut seen = rehearsal.seen();
        for (id, _) in records {
            let state = seen.state(model, &id, stored.get(&id));
            let change = records::classify_delete(state.as_ref());
            seen.note(model, &id, change, || Ok(None))?;
            if let Some(state) = state.filter(|_| change == Change::Deleted) {
                let deleted = true;
                seen.write(model, &id, RecordState { deleted, ..state });
            }
            out.push(id, change);
        }
        drop(seen);
        Ok(out)
    }
}
