//! Sync and action runs, the in-process scheduler and the background loops.
//!
//! In-process runs are not durable. Use `san-mateo-harvest` for durable syncs.
//!
//! A run holds the store lease `sync:<connection uuid>:<sync name>`, so two
//! processes on one store do not run the same sync at the same time.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::FutureExt as _;
use futures::future::{Either, select};
use serde_json::Value;
use uuid::Uuid;

use super::{
    Background, BackgroundSettings, SanMateo, SyncRunReport, SyncStatusEntry, TriggerOptions,
};
use crate::error::{Error, Result};
use crate::functions::{ActionContext, SyncContext, SyncFunction, SyncSpec};
use crate::model::ConnectionKey;
use crate::policy;
use crate::records::BatchOutcome;
use crate::store::{
    ConnectionFilter, ConnectionRow, SyncCounts, SyncStateRow, SyncStatus, replace_nul,
};
use crate::webhook::{ErrorPayload, SyncEvent, WebhookEvent};

/// The life of a sync lease.
const SYNC_LEASE_TTL_MS: u64 = 60_000;
/// The most sync states that a pause or a start writes in one store
/// operation. The limit keeps the statement and the write lock of SQLite
/// small.
const PAUSE_BATCH: usize = 1_000;
/// The time between renewals of a sync lease.
const SYNC_LEASE_RENEW: Duration = Duration::from_secs(20);
/// The longest wait of [`Background::stop`] for the loop task.
const STOP_WAIT: Duration = Duration::from_secs(10);

/// A sync that is due: (environment, connection, sync).
type Due = (String, ConnectionRow, Arc<dyn SyncFunction>);

/// Removes a running sync from the set when the run ends, also on a panic.
struct Running<'a> {
    set: &'a Mutex<std::collections::HashSet<(Uuid, String)>>,
    key: (Uuid, String),
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.set
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.key);
    }
}

fn counts(outcome: &BatchOutcome) -> SyncCounts {
    let n = |v: &Vec<String>| u64::try_from(v.len()).unwrap_or(u64::MAX);
    SyncCounts {
        added: n(&outcome.added),
        updated: n(&outcome.updated),
        deleted: n(&outcome.deleted),
    }
}

pub(super) fn frequency_ms(sync: &dyn SyncFunction) -> u64 {
    spec_frequency_ms(&sync.spec())
}

/// The default frequency of a sync. `SyncFunction::spec` makes a new
/// description on each call, so a loop over connections calls it one time.
fn spec_frequency_ms(spec: &SyncSpec) -> u64 {
    policy::sync_frequency_ms(u64::try_from(spec.frequency.as_millis()).unwrap_or(u64::MAX))
}

/// The frequency for one connection: its own value, else `default_ms`, the
/// value of [`spec_frequency_ms`].
fn effective_frequency_ms(state: &SyncStateRow, default_ms: u64) -> u64 {
    state
        .frequency_override_ms
        .map_or(default_ms, policy::sync_frequency_ms)
}

fn checkpoint_aad(connection: Uuid, sync_name: &str) -> Vec<u8> {
    let mut c = Uuid::encode_buffer();
    crate::crypto::aad(&[
        "sync_checkpoint",
        connection.hyphenated().encode_lower(&mut c),
        sync_name,
    ])
}

pub(super) fn panic_text() -> Error {
    Error::Function("the function panicked".to_owned())
}

impl SanMateo {
    pub(super) fn sync_fn(&self, integration: &str, name: &str) -> Result<Arc<dyn SyncFunction>> {
        self.registry()
            .get_sync(integration, name)
            .ok_or_else(|| Error::UnknownFunction(format!("{integration}/{name}")))
    }

    fn default_state(connection: Uuid, sync: &dyn SyncFunction) -> SyncStateRow {
        Self::spec_state(connection, &sync.spec())
    }

    /// The state of a sync that has not run, from its description.
    fn spec_state(connection: Uuid, spec: &SyncSpec) -> SyncStateRow {
        SyncStateRow {
            connection,
            sync_name: spec.name.clone(),
            status: SyncStatus::Stopped,
            frequency_ms: spec_frequency_ms(spec),
            paused: false,
            last_started_at: None,
            last_finished_at: None,
            last_success_at: None,
            last_error: None,
            last_counts: SyncCounts::default(),
            frequency_override_ms: None,
            checkpoint: None,
        }
    }

    pub(super) async fn state_of(
        &self,
        conn: Uuid,
        sync: &dyn SyncFunction,
    ) -> Result<SyncStateRow> {
        let mut state = self
            .inner
            .store
            .get_sync_state(conn, &sync.spec().name)
            .await?
            .unwrap_or_else(|| Self::default_state(conn, sync));
        // A run writes this state back. An older version stored U+0000 in
        // SQLite, and the store now refuses it.
        state.last_error = state.last_error.map(replace_nul);
        Ok(state)
    }

    /// Returns the state of `sync` for each of `conns`, in the same order.
    /// For more than one connection, it reads the states of the integration
    /// in one store operation, not one for each connection.
    async fn states_of(
        &self,
        env: &str,
        conns: &[Uuid],
        sync: &dyn SyncFunction,
    ) -> Result<Vec<SyncStateRow>> {
        match conns {
            [] => Ok(Vec::new()),
            [one] => Ok(vec![self.state_of(*one, sync).await?]),
            _ => {
                let spec = sync.spec();
                let mut found: HashMap<Uuid, SyncStateRow> = self
                    .inner
                    .store
                    .list_integration_sync_states(env, &spec.integration, &spec.name)
                    .await?
                    .into_iter()
                    .map(|row| (row.connection, row))
                    .collect();
                Ok(conns
                    .iter()
                    .map(|c| {
                        found
                            .remove(c)
                            .unwrap_or_else(|| Self::spec_state(*c, &spec))
                    })
                    .collect())
            }
        }
    }

    /// Starts the webhook handler of `sync` for one connection in the
    /// background. An error or a panic goes to the log only: the provider
    /// has its reply already.
    pub(super) async fn spawn_webhook_handler(
        &self,
        env: &str,
        conn: &ConnectionRow,
        sync: Arc<dyn SyncFunction>,
        payload: Value,
    ) -> Result<()> {
        let state = self.state_of(conn.id, sync.as_ref()).await?;
        let ctx = SyncContext {
            san: self.clone(),
            environment: env.to_owned(),
            key: conn.key(),
            connection: conn.id,
            sync_name: sync.spec().name,
            last_success_at: state.last_success_at,
            outcome: Mutex::new(BatchOutcome::default()),
            frequency_ms: frequency_ms(sync.as_ref()),
            rehearsal: None,
        };
        self.spawn_tracked(async move {
            let result = AssertUnwindSafe(sync.on_webhook(&ctx, payload))
                .catch_unwind()
                .await
                .unwrap_or_else(|_| Err(panic_text()));
            if let Err(e) = result {
                tracing::warn!(
                    code = e.code(),
                    sync = %ctx.sync_name,
                    "a webhook handler failed"
                );
            }
        });
        Ok(())
    }

    /// Runs one sync for one connection now, and waits for the end.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownFunction`], [`Error::UnknownConnection`],
    /// [`Error::Conflict`] when the sync runs already.
    pub async fn run_sync(
        &self,
        env: &str,
        key: &ConnectionKey,
        sync_name: &str,
    ) -> Result<SyncRunReport> {
        let sync = self.sync_fn(&key.provider_config_key, sync_name)?;
        let conn = self.connection_row(env, key).await?;
        self.run_sync_row(env, &conn, sync).await
    }

    async fn run_sync_row(
        &self,
        env: &str,
        conn: &ConnectionRow,
        sync: Arc<dyn SyncFunction>,
    ) -> Result<SyncRunReport> {
        let spec = sync.spec();
        let run_key = (conn.id, spec.name.clone());
        {
            let mut running = self
                .inner
                .running_syncs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !running.insert(run_key.clone()) {
                return Err(Error::Conflict(format!("sync {} runs already", spec.name)));
            }
        }
        let _guard = Running {
            set: &self.inner.running_syncs,
            key: run_key,
        };
        // Other processes: a store lease while the run lasts.
        let lease = format!("sync:{}:{}", conn.id, spec.name);
        if !self
            .inner
            .store
            .try_lease(&lease, &self.inner.owner, self.now(), SYNC_LEASE_TTL_MS)
            .await?
        {
            return Err(Error::Conflict(format!("sync {} runs already", spec.name)));
        }
        let report = self.run_leased(env, conn, sync, &lease).await;
        if let Err(e) = self
            .inner
            .store
            .release_lease(&lease, &self.inner.owner)
            .await
        {
            tracing::warn!(code = e.code(), "the sync lease was not given back");
        }
        report
    }

    async fn run_leased(
        &self,
        env: &str,
        conn: &ConnectionRow,
        sync: Arc<dyn SyncFunction>,
        lease: &str,
    ) -> Result<SyncRunReport> {
        let spec = sync.spec();
        let mut state = self.state_of(conn.id, sync.as_ref()).await?;
        let started = self.now();
        state.status = SyncStatus::Running;
        state.frequency_ms = frequency_ms(sync.as_ref());
        state.last_started_at = Some(started);
        self.inner.store.put_sync_state(state.clone()).await?;

        let ctx = SyncContext {
            san: self.clone(),
            environment: env.to_owned(),
            key: conn.key(),
            connection: conn.id,
            sync_name: spec.name.clone(),
            last_success_at: state.last_success_at,
            outcome: Mutex::new(BatchOutcome::default()),
            frequency_ms: frequency_ms(sync.as_ref()),
            rehearsal: None,
        };
        let result = self.run_with_lease(&ctx, sync.as_ref(), lease).await;
        let run_counts = counts(
            &ctx.outcome
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        let finished = self.now();
        state.status = if result.is_ok() {
            SyncStatus::Success
        } else {
            SyncStatus::Error
        };
        state.last_finished_at = Some(finished);
        if result.is_ok() {
            // The next run reads changes since this start, also changes
            // that came during this run.
            state.last_success_at = Some(started);
        }
        // The text can come from the provider. Without this write, the sync
        // stays `RUNNING`, so the store must not refuse it.
        state.last_error = result.as_ref().err().map(|e| replace_nul(e.to_string()));
        state.last_counts = run_counts;
        let frequency =
            Duration::from_millis(effective_frequency_ms(&state, spec_frequency_ms(&spec)));
        // The store keeps a pause that a caller set during the run.
        self.inner.store.put_sync_state(state).await?;
        self.spawn_webhook(
            env,
            conn.webhook_url_override.clone(),
            WebhookEvent::Sync(SyncEvent {
                connection_id: conn.connection_id.clone(),
                provider_config_key: conn.provider_config_key.clone(),
                sync_name: spec.name.clone(),
                models: spec.models.clone(),
                success: result.is_ok(),
                modified_after: started,
                counts: run_counts,
                error: result.as_ref().err().map(|e| ErrorPayload {
                    kind: e.code().to_owned(),
                    description: e.to_string(),
                }),
            }),
        );
        Ok(SyncRunReport {
            sync_name: spec.name,
            connection: conn.key(),
            success: result.is_ok(),
            counts: run_counts,
            error: result.err().map(|e| e.to_string()),
            frequency,
        })
    }

    /// Runs a sync function. It renews the lease while the run lasts.
    async fn run_with_lease(
        &self,
        ctx: &SyncContext,
        sync: &dyn SyncFunction,
        lease: &str,
    ) -> Result<()> {
        let mut run = std::pin::pin!(AssertUnwindSafe(sync.run(ctx)).catch_unwind());
        loop {
            let renew = self.inner.runtime.sleep(SYNC_LEASE_RENEW);
            match futures::future::select(run.as_mut(), renew).await {
                Either::Left((r, _)) => return r.unwrap_or_else(|_| Err(panic_text())),
                Either::Right(((), _)) => self.renew_sync_lease(lease).await,
            }
        }
    }

    async fn renew_sync_lease(&self, lease: &str) {
        match self
            .inner
            .store
            .try_lease(lease, &self.inner.owner, self.now(), SYNC_LEASE_TTL_MS)
            .await
        {
            Ok(true) => {}
            Ok(false) => tracing::warn!("another process took the sync lease"),
            Err(e) => tracing::warn!(code = e.code(), "the sync lease was not renewed"),
        }
    }

    fn is_running(&self, conn: Uuid, sync_name: &str) -> bool {
        self.inner
            .running_syncs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&(conn, sync_name.to_owned()))
    }

    /// Returns the syncs by name, or all syncs of the integration.
    fn pick_syncs(
        &self,
        integration: &str,
        names: &[String],
    ) -> Result<Vec<Arc<dyn SyncFunction>>> {
        if names.is_empty() || names.iter().any(|n| n == "*") {
            return Ok(self.registry().syncs_for(integration));
        }
        names.iter().map(|n| self.sync_fn(integration, n)).collect()
    }

    async fn pick_connections(
        &self,
        env: &str,
        integration: &str,
        connection_id: Option<&str>,
    ) -> Result<Vec<ConnectionRow>> {
        if let Some(id) = connection_id {
            self.integration_row(env, integration).await?;
            Ok(vec![
                self.connection_row(env, &ConnectionKey::new(integration, id))
                    .await?,
            ])
        } else {
            self.integration_connections(env, integration)
                .await?
                .ok_or_else(|| Error::UnknownIntegration(integration.to_owned()))
        }
    }

    /// Returns the id and the connection id of the connection, or of each
    /// connection of the integration, like [`Self::pick_connections`]. It
    /// reads only the keys of an integration list, not the full rows.
    async fn pick_connection_keys(
        &self,
        env: &str,
        integration: &str,
        connection_id: Option<&str>,
    ) -> Result<Vec<(Uuid, String)>> {
        if let Some(id) = connection_id {
            self.integration_row(env, integration).await?;
            let row = self
                .connection_row(env, &ConnectionKey::new(integration, id))
                .await?;
            Ok(vec![(row.id, row.connection_id)])
        } else {
            self.integration_connection_keys(env, integration)
                .await?
                .ok_or_else(|| Error::UnknownIntegration(integration.to_owned()))
        }
    }

    /// Starts syncs in the background. With no connection id, it starts them
    /// for each connection of the integration.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownFunction`], [`Error::UnknownIntegration`].
    pub async fn trigger_syncs(
        &self,
        env: &str,
        integration: &str,
        connection_id: Option<&str>,
        syncs: &[String],
    ) -> Result<usize> {
        let conns = self
            .pick_connections(env, integration, connection_id)
            .await?;
        let picked = self.pick_syncs(integration, syncs)?;
        let mut started = 0;
        for conn in conns {
            for sync in &picked {
                let san = self.clone();
                let env = env.to_owned();
                let conn = conn.clone();
                let sync = sync.clone();
                self.spawn_tracked(async move {
                    if let Err(e) = san.run_sync_row(&env, &conn, sync).await {
                        tracing::warn!(code = e.code(), "a triggered sync did not run");
                    }
                });
                started += 1;
            }
        }
        Ok(started)
    }

    /// Starts syncs in the background, as [`SanMateo::trigger_syncs`], with
    /// the Nango trigger options. With `reset`, each run starts with no
    /// checkpoint and no last sync date. With `empty_cache` too, the
    /// records of the sync models go first.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for `empty_cache` without `reset`, and the errors
    /// of [`SanMateo::trigger_syncs`].
    pub async fn trigger_syncs_with(
        &self,
        env: &str,
        integration: &str,
        connection_id: Option<&str>,
        syncs: &[String],
        options: TriggerOptions,
    ) -> Result<usize> {
        if options.empty_cache && !options.reset {
            return Err(Error::Invalid("empty_cache needs reset".to_owned()));
        }
        if options.reset {
            let picked = self.pick_syncs(integration, syncs)?;
            for conn in self
                .pick_connections(env, integration, connection_id)
                .await?
            {
                for sync in &picked {
                    self.reset_sync_row(&conn, sync.as_ref(), options.empty_cache)
                        .await?;
                }
            }
        }
        self.trigger_syncs(env, integration, connection_id, syncs)
            .await
    }

    /// Clears the checkpoint and the last sync date of a sync for one
    /// connection. With `empty_cache`, it also removes the records of the
    /// sync models. A run that goes on now keeps its own start values.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownFunction`], [`Error::UnknownConnection`].
    pub async fn reset_sync(
        &self,
        env: &str,
        key: &ConnectionKey,
        sync_name: &str,
        empty_cache: bool,
    ) -> Result<()> {
        let sync = self.sync_fn(&key.provider_config_key, sync_name)?;
        let conn = self.connection_row(env, key).await?;
        self.reset_sync_row(&conn, sync.as_ref(), empty_cache).await
    }

    async fn reset_sync_row(
        &self,
        conn: &ConnectionRow,
        sync: &dyn SyncFunction,
        empty_cache: bool,
    ) -> Result<()> {
        let mut state = self.state_of(conn.id, sync).await?;
        state.last_success_at = None;
        self.inner.store.put_sync_state(state.clone()).await?;
        state.checkpoint = None;
        self.inner.store.set_sync_checkpoint(state).await?;
        if empty_cache {
            for model in sync.spec().models {
                self.inner.store.purge_records(conn.id, &model).await?;
            }
        }
        Ok(())
    }

    /// Sets the frequency of a sync for one connection, as Nango
    /// `PUT /sync/update-connection-frequency`. `None` goes back to the
    /// sync default. Returns the frequency that now applies.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] below 30 s, [`Error::UnknownFunction`],
    /// [`Error::UnknownConnection`].
    pub async fn set_sync_frequency(
        &self,
        env: &str,
        key: &ConnectionKey,
        sync_name: &str,
        frequency: Option<Duration>,
    ) -> Result<Duration> {
        let sync = self.sync_fn(&key.provider_config_key, sync_name)?;
        let ms = frequency
            .map(|f| u64::try_from(f.as_millis()).unwrap_or(u64::MAX))
            .map(|ms| {
                if ms < policy::MIN_SYNC_FREQUENCY_MS {
                    Err(Error::Invalid(
                        "the frequency must be 30 s or more".to_owned(),
                    ))
                } else {
                    Ok(ms)
                }
            })
            .transpose()?;
        let conn = self.connection_row(env, key).await?;
        let mut state = Self::default_state(conn.id, sync.as_ref());
        state.frequency_override_ms = ms;
        // This write changes only the frequency of a stored state.
        self.inner.store.set_sync_frequency(state.clone()).await?;
        Ok(Duration::from_millis(effective_frequency_ms(
            &state,
            state.frequency_ms,
        )))
    }

    /// Reads and opens the checkpoint of a sync.
    pub(crate) async fn sync_checkpoint(
        &self,
        connection: Uuid,
        sync_name: &str,
    ) -> Result<Option<Value>> {
        let Some(state) = self
            .inner
            .store
            .get_sync_state(connection, sync_name)
            .await?
        else {
            return Ok(None);
        };
        state
            .checkpoint
            .map(|sealed| {
                self.inner
                    .keys
                    .open_json(&sealed, &checkpoint_aad(connection, sync_name))
            })
            .transpose()
    }

    /// Seals and writes the checkpoint of a sync, or removes it.
    pub(crate) async fn write_sync_checkpoint(
        &self,
        connection: Uuid,
        sync_name: &str,
        default_frequency_ms: u64,
        checkpoint: Option<&Value>,
    ) -> Result<()> {
        let sealed = checkpoint
            .map(|c| {
                self.inner
                    .keys
                    .seal_json(c, &checkpoint_aad(connection, sync_name))
            })
            .transpose()?;
        let state = SyncStateRow {
            connection,
            sync_name: sync_name.to_owned(),
            status: SyncStatus::Stopped,
            frequency_ms: default_frequency_ms,
            paused: false,
            last_started_at: None,
            last_finished_at: None,
            last_success_at: None,
            last_error: None,
            last_counts: SyncCounts::default(),
            frequency_override_ms: None,
            checkpoint: sealed,
        };
        // This write changes only the checkpoint of a stored state.
        self.inner.store.set_sync_checkpoint(state).await
    }

    /// Pauses or starts the schedule of syncs for connections.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownFunction`], [`Error::UnknownConnection`].
    pub async fn set_sync_paused(
        &self,
        env: &str,
        integration: &str,
        connection_id: Option<&str>,
        syncs: &[String],
        paused: bool,
    ) -> Result<()> {
        let picked = self.pick_syncs(integration, syncs)?;
        let conns = self
            .pick_connection_keys(env, integration, connection_id)
            .await?;
        let states: Vec<SyncStateRow> = conns
            .iter()
            .flat_map(|(conn, _)| {
                picked.iter().map(|sync| SyncStateRow {
                    paused,
                    ..Self::default_state(*conn, sync.as_ref())
                })
            })
            .collect();
        for batch in states.chunks(PAUSE_BATCH) {
            // This write changes only `paused` of a stored state.
            self.inner.store.set_syncs_paused(batch.to_vec()).await?;
        }
        Ok(())
    }

    /// Returns the sync states.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownFunction`], [`Error::UnknownIntegration`].
    pub async fn sync_status(
        &self,
        env: &str,
        integration: &str,
        connection_id: Option<&str>,
        syncs: &[String],
    ) -> Result<Vec<SyncStatusEntry>> {
        let picked = self.pick_syncs(integration, syncs)?;
        let conns = self
            .pick_connection_keys(env, integration, connection_id)
            .await?;
        let ids: Vec<Uuid> = conns.iter().map(|(id, _)| *id).collect();
        let mut states = Vec::with_capacity(picked.len());
        for sync in &picked {
            let spec = sync.spec();
            let column = self.states_of(env, &ids, sync.as_ref()).await?.into_iter();
            states.push((spec.auto_start, spec_frequency_ms(&spec), column));
        }
        let mut out = Vec::new();
        for (_, connection_id) in &conns {
            for (auto_start, default_ms, column) in &mut states {
                let Some(state) = column.next() else {
                    continue;
                };
                let frequency = Duration::from_millis(effective_frequency_ms(&state, *default_ms));
                let next = (*auto_start && !state.paused).then(|| {
                    state.last_started_at.map_or_else(
                        || self.now(),
                        |t| {
                            t + chrono::Duration::from_std(frequency)
                                .unwrap_or(chrono::Duration::zero())
                        },
                    )
                });
                out.push(SyncStatusEntry {
                    name: state.sync_name,
                    connection_id: connection_id.clone(),
                    status: if state.paused {
                        SyncStatus::Paused
                    } else {
                        state.status
                    },
                    frequency,
                    finished_at: state.last_finished_at,
                    next_scheduled_at: next,
                    latest_result: state.last_counts,
                });
            }
        }
        Ok(out)
    }

    /// Runs the auto-start syncs that are due, in all environments, and
    /// waits for them.
    ///
    /// # Errors
    ///
    /// Store errors.
    pub async fn run_due_syncs(&self) -> Result<Vec<SyncRunReport>> {
        let runs = self
            .due_syncs()
            .await?
            .into_iter()
            .map(|(env, conn, sync)| async move { self.run_sync_row(&env, &conn, sync).await });
        Ok(futures::future::join_all(runs)
            .await
            .into_iter()
            .filter_map(Result::ok)
            .collect())
    }

    /// Starts the due syncs as tracked tasks. It does not wait for them.
    async fn start_due_syncs(&self) -> Result<()> {
        for (env, conn, sync) in self.due_syncs().await? {
            let san = self.clone();
            self.spawn_tracked(async move {
                match san.run_sync_row(&env, &conn, sync).await {
                    Ok(_) | Err(Error::Conflict(_)) => {}
                    Err(e) => tracing::warn!(code = e.code(), "a scheduled sync did not run"),
                }
            });
        }
        Ok(())
    }

    /// Returns all connections of an integration, or `None` when the
    /// integration is not in the environment.
    async fn integration_connections(
        &self,
        env: &str,
        integration: &str,
    ) -> Result<Option<Vec<ConnectionRow>>> {
        if self
            .inner
            .store
            .get_integration(env, integration)
            .await?
            .is_none()
        {
            return Ok(None);
        }
        let filter = ConnectionFilter {
            provider_config_key: Some(integration.to_owned()),
            ..ConnectionFilter::default()
        };
        Ok(Some(self.inner.store.list_connections(env, &filter).await?))
    }

    /// Returns the id and the connection id of each connection of an
    /// integration, or `None` when the integration is not in the
    /// environment.
    async fn integration_connection_keys(
        &self,
        env: &str,
        integration: &str,
    ) -> Result<Option<Vec<(Uuid, String)>>> {
        if self
            .inner
            .store
            .get_integration(env, integration)
            .await?
            .is_none()
        {
            return Ok(None);
        }
        Ok(Some(
            self.inner
                .store
                .list_connection_keys(env, integration)
                .await?,
        ))
    }

    /// Returns the auto-start syncs that are due and do not run now.
    async fn due_syncs(&self) -> Result<Vec<Due>> {
        let now_ms = self.now_ms();
        let mut due = Vec::new();
        for env in &self.inner.config.environments {
            // The connection ids of each integration, read one time for all
            // its auto-start syncs. `None`: the integration is not in this
            // environment.
            let mut lists: HashMap<String, Option<Vec<Uuid>>> = HashMap::new();
            // The due (connection, sync) pairs, in the order of the lists.
            let mut found: Vec<(Uuid, Arc<dyn SyncFunction>)> = Vec::new();
            for sync in self.registry().syncs() {
                let spec = sync.spec();
                if !spec.auto_start {
                    continue;
                }
                let list = match lists.entry(spec.integration.clone()) {
                    Entry::Occupied(e) => e.into_mut(),
                    Entry::Vacant(e) => e.insert(
                        self.integration_connection_keys(&env.id, &spec.integration)
                            .await?
                            .map(|keys| keys.into_iter().map(|(id, _)| id).collect()),
                    ),
                };
                let Some(ids) = list.as_ref() else {
                    continue;
                };
                let states = self.states_of(&env.id, ids, sync.as_ref()).await?;
                let default_ms = spec_frequency_ms(&spec);
                for (id, state) in ids.iter().zip(states) {
                    let next = state.last_started_at.map_or(0, |t| {
                        crate::clock::to_ms(t)
                            .saturating_add(effective_frequency_ms(&state, default_ms))
                    });
                    if !state.paused && now_ms >= next && !self.is_running(*id, &spec.name) {
                        found.push((*id, sync.clone()));
                    }
                }
            }
            if found.is_empty() {
                continue;
            }
            // Only the due connections need the full row: one read for all
            // of them. A connection that is gone since the list has no run.
            let mut ids: Vec<Uuid> = found.iter().map(|(id, _)| *id).collect();
            ids.sort_unstable();
            ids.dedup();
            let rows: HashMap<Uuid, ConnectionRow> = self
                .inner
                .store
                .get_connections(&env.id, &ids)
                .await?
                .into_iter()
                .map(|r| (r.id, r))
                .collect();
            for (id, sync) in found {
                if let Some(conn) = rows.get(&id) {
                    due.push((env.id.clone(), conn.clone(), sync));
                }
            }
        }
        Ok(due)
    }

    /// Runs an action and returns its output.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownFunction`], [`Error::UnknownConnection`], and the
    /// errors of the action.
    pub async fn run_action(
        &self,
        env: &str,
        key: &ConnectionKey,
        action: &str,
        input: Value,
    ) -> Result<Value> {
        let f = self
            .registry()
            .get_action(&key.provider_config_key, action)
            .ok_or_else(|| {
                Error::UnknownFunction(format!("{}/{action}", key.provider_config_key))
            })?;
        self.connection_row(env, key).await?;
        let ctx = ActionContext {
            san: self.clone(),
            environment: env.to_owned(),
            key: key.clone(),
        };
        AssertUnwindSafe(f.run(&ctx, input))
            .catch_unwind()
            .await
            .unwrap_or_else(|_| Err(panic_text()))
    }

    /// Calls a tool (an action) for a connection, as `POST
    /// /connections/{id}/tools/{name}/calls` in the Nango API.
    ///
    /// When `provider_config_key` is `None`, the connection id must match
    /// exactly one connection in the environment.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownConnection`] when no connection matches,
    /// [`Error::AmbiguousConnection`] when more than one matches, and the
    /// errors of [`SanMateo::run_action`].
    pub async fn call_tool(
        &self,
        env: &str,
        connection_id: &str,
        provider_config_key: Option<&str>,
        tool: &str,
        input: Value,
    ) -> Result<Value> {
        let key = self
            .resolve_connection_key(env, connection_id, provider_config_key)
            .await?;
        self.run_action(env, &key, tool, input).await
    }

    /// Finds the key of a connection from its id and an optional
    /// integration.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownConnection`] when no connection matches, and
    /// [`Error::AmbiguousConnection`] when more than one matches.
    pub async fn resolve_connection_key(
        &self,
        env: &str,
        connection_id: &str,
        provider_config_key: Option<&str>,
    ) -> Result<ConnectionKey> {
        if let Some(k) = provider_config_key {
            return Ok(ConnectionKey::new(k, connection_id));
        }
        let filter = crate::store::ConnectionFilter {
            connection_id: Some(connection_id.to_owned()),
            ..crate::store::ConnectionFilter::default()
        };
        let rows = self.inner.store.list_connections(env, &filter).await?;
        match rows.as_slice() {
            [] => Err(Error::UnknownConnection(connection_id.to_owned())),
            [one] => Ok(ConnectionKey::new(
                one.provider_config_key.clone(),
                one.connection_id.clone(),
            )),
            _ => Err(Error::AmbiguousConnection(connection_id.to_owned())),
        }
    }

    /// Starts the background loops: refresh sweep, sync scheduler and session
    /// purge. Stop them with [`Background::stop`].
    ///
    /// The first tick runs at once. The next tick runs `tick` after a tick
    /// ends, so a slow tick moves the next one later.
    #[must_use]
    pub fn start_background(&self, settings: BackgroundSettings) -> Background {
        let stop = tokio_util::sync::CancellationToken::new();
        let token = stop.clone();
        let san = self.clone();
        let runtime = self.inner.runtime.clone();
        let (done_tx, done) = futures::channel::oneshot::channel();
        let (task, abort) = futures::future::abortable(async move {
            loop {
                // A stop also ends a tick. Refreshes and syncs that started
                // go on as tracked tasks.
                let tick = std::pin::pin!(san.background_tick(settings));
                if let Either::Left(_) = select(std::pin::pin!(token.cancelled()), tick).await {
                    break;
                }
                let wait = san.inner.runtime.sleep(settings.tick);
                if let Either::Left(_) = select(std::pin::pin!(token.cancelled()), wait).await {
                    break;
                }
            }
        });
        runtime.spawn(Box::pin(async move {
            let _ = task.await;
            // The handle can be gone. Then nobody waits for the end.
            let _ = done_tx.send(());
        }));
        Background {
            stop,
            abort,
            done: Some(done),
            runtime,
        }
    }

    /// Runs one tick of the background loops: the refresh sweep, the sync
    /// scheduler and the session purge. Errors go to the log. Syncs run as
    /// tracked tasks, so a slow sync does not stop the next tick.
    ///
    /// [`Self::start_background`] calls it in a loop. A host with no long
    /// task calls it from a timer, such as the alarm of a Durable Object
    /// (ADR 0029).
    pub async fn background_tick(&self, settings: BackgroundSettings) {
        if let Err(e) = self
            .refresh_due(settings.refresh_within, settings.refresh_batch)
            .await
        {
            tracing::warn!(code = e.code(), "the refresh sweep failed");
        }
        if settings.run_syncs
            && let Err(e) = self.start_due_syncs().await
        {
            tracing::warn!(code = e.code(), "the sync scheduler failed");
        }
        if let Err(e) = self.inner.store.purge_expired(self.now()).await {
            tracing::warn!(code = e.code(), "the session purge failed");
        }
    }
}

impl Background {
    /// Stops the loops. A tick that runs now stops too. Refreshes and syncs
    /// that started go on: [`SanMateo::flush_within`] waits for them.
    pub async fn stop(mut self) {
        self.stop.cancel();
        if let Some(done) = self.done.take()
            && crate::runtime::timeout(self.runtime.as_ref(), STOP_WAIT, done)
                .await
                .is_err()
        {
            self.abort.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn checkpoint_aad_matches_the_text_of_the_connection(c in any::<u128>(), name in ".{0,40}") {
            let c = Uuid::from_u128(c);
            prop_assert_eq!(
                checkpoint_aad(c, &name),
                crate::crypto::aad(&["sync_checkpoint", &c.to_string(), &name])
            );
        }
    }
}
