//! A store in memory. Data is lost at exit. Use it for tests and local
//! development.

// Each operation holds the lock from start to end, so each operation is atomic.
#![allow(clippy::significant_drop_tightening)]

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::{
    ApiKeyRow, ApprovalState, ConnectSessionRow, ConnectionFilter, ConnectionRow,
    EnvironmentStateRow, GrantApprovalRow, GrantCallRow, GrantCharge, GrantRow, GrantWindowRow,
    IntegrationRow, McpAuthDecision, McpAuthRequestRow, McpRefreshFamilyRow, McpRefreshRotation,
    OAuthSessionRow, RecordRow, RecordWrite, SealedChange, SealedColumn, SealedValue, Store,
    SyncStateRow, Upserted, charge_window, check_records, unknown_grant_call,
};
use crate::error::{Error, Result};
use crate::records::{
    Change, Cursor, RecordQuery, RecordState, classify_delete, classify_upsert, next_write_time,
};

#[derive(Debug, Default)]
struct Inner {
    integrations: BTreeMap<(String, String), IntegrationRow>,
    connections: BTreeMap<Uuid, ConnectionRow>,
    by_key: BTreeMap<(String, String, String), Uuid>,
    // Name to owner and end (epoch ms).
    leases: BTreeMap<String, (String, u64)>,
    connect_sessions: BTreeMap<Uuid, ConnectSessionRow>,
    oauth_sessions: BTreeMap<String, OAuthSessionRow>,
    records: BTreeMap<(Uuid, String, Uuid), RecordRow>,
    sync_states: BTreeMap<(Uuid, String), SyncStateRow>,
    api_keys: BTreeMap<Uuid, ApiKeyRow>,
    grants: BTreeMap<Uuid, GrantRow>,
    grant_calls: Vec<GrantCallRow>,
    grant_windows: BTreeMap<(Uuid, String), GrantWindowRow>,
    grant_approvals: BTreeMap<Uuid, GrantApprovalRow>,
    mcp_auth_requests: BTreeMap<Uuid, McpAuthRequestRow>,
    mcp_refresh_families: BTreeMap<Uuid, McpRefreshFamilyRow>,
    // Token hash to family and use time.
    mcp_refresh_tokens: BTreeMap<String, (Uuid, Option<DateTime<Utc>>)>,
    assertion_uses: BTreeMap<String, DateTime<Utc>>,
    environment_states: BTreeMap<String, EnvironmentStateRow>,
}

fn key_of(row: &ConnectionRow) -> (String, String, String) {
    (
        row.environment.clone(),
        row.provider_config_key.clone(),
        row.connection_id.clone(),
    )
}

impl Inner {
    /// Fails when the connection does not exist. Records and sync states
    /// need a connection, as with a foreign key.
    fn require_connection(&self, id: Uuid) -> Result<()> {
        if self.connections.contains_key(&id) {
            Ok(())
        } else {
            Err(Error::UnknownConnection(id.to_string()))
        }
    }

    /// Returns the write time of a record batch. See [`next_write_time`].
    fn write_time(&self, connection: Uuid, model: &str, now: DateTime<Utc>) -> DateTime<Utc> {
        let lo = (connection, model.to_owned(), Uuid::nil());
        let hi = (connection, model.to_owned(), Uuid::max());
        let newest = self.records.range(lo..=hi).map(|(_, r)| r.updated_at).max();
        next_write_time(now, newest)
    }

    fn remove_connection(&mut self, id: Uuid) -> Option<ConnectionRow> {
        let row = self.connections.remove(&id)?;
        self.by_key.remove(&key_of(&row));
        self.records.retain(|(c, _, _), _| *c != id);
        self.sync_states.retain(|(c, _), _| *c != id);
        Some(row)
    }
}

impl Inner {
    /// Gives each value of `column` that is not empty to `f`, with its row
    /// key, in the order of the row key.
    fn each_sealed(&mut self, column: SealedColumn, mut f: impl FnMut(Vec<String>, &mut String)) {
        let mut give = |row: Vec<String>, value: Option<&mut String>| {
            if let Some(v) = value.filter(|v| !v.is_empty()) {
                f(row, v);
            }
        };
        match column {
            SealedColumn::ClientSecret => {
                for ((env, key), r) in &mut self.integrations {
                    give(vec![env.clone(), key.clone()], r.client_secret.as_mut());
                }
            }
            SealedColumn::InboundWebhookSecret => {
                for ((env, key), r) in &mut self.integrations {
                    give(vec![env.clone(), key.clone()], r.webhook_secret.as_mut());
                }
            }
            SealedColumn::WebhookSigningKey => {
                for (env, r) in &mut self.environment_states {
                    give(vec![env.clone()], r.webhook_signing_key.as_mut());
                }
            }
            SealedColumn::Credentials => {
                for ((env, key, id), conn) in &self.by_key {
                    let value = self.connections.get_mut(conn).map(|r| &mut r.credentials);
                    give(vec![env.clone(), key.clone(), id.clone()], value);
                }
            }
            SealedColumn::Checkpoint => {
                for ((conn, name), r) in &mut self.sync_states {
                    give(vec![conn.to_string(), name.clone()], r.checkpoint.as_mut());
                }
            }
            SealedColumn::Record => {
                for ((conn, model, id), r) in &mut self.records {
                    let row = vec![conn.to_string(), model.clone(), id.to_string()];
                    give(row, Some(&mut r.data));
                }
            }
            SealedColumn::PkceVerifier => {
                for (hash, r) in &mut self.oauth_sessions {
                    give(vec![hash.clone()], r.code_verifier.as_mut());
                }
            }
        }
    }
}

/// A store in memory.
#[derive(Debug, Default)]
pub struct MemoryStore {
    inner: Mutex<Inner>,
}

impl MemoryStore {
    /// Makes an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

fn record_matches(row: &RecordRow, query: &RecordQuery) -> bool {
    if let Some(c) = &query.cursor
        && (row.updated_at.timestamp_micros(), row.id) <= (c.updated_at_us, c.id)
    {
        return false;
    }
    if let Some(after) = query.modified_after_us
        && row.updated_at.timestamp_micros() < after
    {
        return false;
    }
    if !query.filter.is_empty() && !query.filter.contains(&row.last_action()) {
        return false;
    }
    query.external_ids.is_empty() || query.external_ids.contains(&row.external_id)
}

#[async_trait]
impl Store for MemoryStore {
    async fn insert_integration(&self, row: IntegrationRow) -> Result<()> {
        row.check_text()?;
        let mut g = self.lock();
        let key = (row.environment.clone(), row.unique_key.clone());
        if g.integrations.contains_key(&key) {
            return Err(Error::Conflict(format!(
                "integration {} exists",
                row.unique_key
            )));
        }
        g.integrations.insert(key, row);
        Ok(())
    }

    async fn update_integration(&self, row: IntegrationRow) -> Result<bool> {
        row.check_text()?;
        let mut g = self.lock();
        let key = (row.environment.clone(), row.unique_key.clone());
        Ok(g.integrations.get_mut(&key).is_some_and(|slot| {
            *slot = row;
            true
        }))
    }

    async fn get_integration(&self, env: &str, key: &str) -> Result<Option<IntegrationRow>> {
        Ok(self
            .lock()
            .integrations
            .get(&(env.to_owned(), key.to_owned()))
            .cloned())
    }

    async fn list_integrations(&self, env: &str) -> Result<Vec<IntegrationRow>> {
        Ok(self
            .lock()
            .integrations
            .values()
            .filter(|i| i.environment == env)
            .cloned()
            .collect())
    }

    async fn delete_integration(&self, env: &str, key: &str) -> Result<bool> {
        let mut g = self.lock();
        if g.integrations
            .remove(&(env.to_owned(), key.to_owned()))
            .is_none()
        {
            return Ok(false);
        }
        let ids: Vec<Uuid> = g
            .connections
            .values()
            .filter(|c| c.environment == env && c.provider_config_key == key)
            .map(|c| c.id)
            .collect();
        for id in ids {
            g.remove_connection(id);
        }
        Ok(true)
    }

    async fn upsert_connection(&self, mut row: ConnectionRow) -> Result<Upserted> {
        row.check_text()?;
        let mut g = self.lock();
        let key = key_of(&row);
        let existing = g
            .by_key
            .get(&key)
            .and_then(|id| g.connections.get(id))
            .cloned();
        let created = existing.is_none();
        if let Some(old) = existing {
            row.id = old.id;
            row.created_at = old.created_at;
            row.last_fetched_at = old.last_fetched_at;
            row.version = old.version + 1;
        }
        g.by_key.insert(key, row.id);
        g.connections.insert(row.id, row.clone());
        Ok(Upserted { row, created })
    }

    async fn get_connection(
        &self,
        env: &str,
        key: &str,
        connection_id: &str,
    ) -> Result<Option<ConnectionRow>> {
        let g = self.lock();
        let k = (env.to_owned(), key.to_owned(), connection_id.to_owned());
        Ok(g.by_key
            .get(&k)
            .and_then(|id| g.connections.get(id))
            .cloned())
    }

    async fn list_connections(
        &self,
        env: &str,
        filter: &ConnectionFilter,
    ) -> Result<Vec<ConnectionRow>> {
        let g = self.lock();
        let mut rows: Vec<ConnectionRow> =
            g.connections
                .values()
                .filter(|c| c.environment == env)
                .filter(|c| {
                    filter
                        .provider_config_key
                        .as_ref()
                        .is_none_or(|k| &c.provider_config_key == k)
                })
                .filter(|c| {
                    filter
                        .connection_id
                        .as_ref()
                        .is_none_or(|k| &c.connection_id == k)
                })
                .filter(|c| {
                    filter
                        .end_user_id
                        .as_ref()
                        .is_none_or(|u| c.end_user.as_ref().is_some_and(|e| &e.id == u))
                })
                .filter(|c| {
                    filter.connection_config.as_ref().is_none_or(|(k, v)| {
                        super::config_value_matches(&c.connection_config, k, v)
                    })
                })
                .cloned()
                .collect();
        rows.sort_by_key(|a| (a.created_at, a.id));
        Ok(rows)
    }

    async fn update_connection(&self, row: &ConnectionRow) -> Result<Option<ConnectionRow>> {
        row.check_text()?;
        let mut g = self.lock();
        let Some(stored) = g.connections.get(&row.id) else {
            return Ok(None);
        };
        if stored.version != row.version {
            return Ok(None);
        }
        let old_key = key_of(stored);
        let mut next = row.clone();
        next.last_fetched_at = stored.last_fetched_at;
        next.version = row.version + 1;
        g.by_key.remove(&old_key);
        g.by_key.insert(key_of(&next), next.id);
        g.connections.insert(next.id, next.clone());
        Ok(Some(next))
    }

    async fn touch_connection(&self, id: Uuid, at: DateTime<Utc>) -> Result<()> {
        if let Some(c) = self.lock().connections.get_mut(&id) {
            c.last_fetched_at = Some(at);
        }
        Ok(())
    }

    async fn delete_connection(
        &self,
        env: &str,
        key: &str,
        connection_id: &str,
    ) -> Result<Option<ConnectionRow>> {
        let mut g = self.lock();
        let k = (env.to_owned(), key.to_owned(), connection_id.to_owned());
        let Some(id) = g.by_key.get(&k).copied() else {
            return Ok(None);
        };
        Ok(g.remove_connection(id))
    }

    async fn connections_expiring_before(
        &self,
        before: DateTime<Utc>,
        after: Option<(DateTime<Utc>, Uuid)>,
        limit: usize,
    ) -> Result<Vec<ConnectionRow>> {
        let g = self.lock();
        let mut rows: Vec<ConnectionRow> = g
            .connections
            .values()
            .filter(|c| {
                c.refreshable
                    && !c.refresh_exhausted
                    && c.credentials_expires_at
                        .is_some_and(|t| t < before && after.is_none_or(|a| (t, c.id) > a))
            })
            .cloned()
            .collect();
        rows.sort_by_key(|c| (c.credentials_expires_at, c.id));
        rows.truncate(limit);
        Ok(rows)
    }

    async fn try_lease(
        &self,
        name: &str,
        owner: &str,
        now: DateTime<Utc>,
        ttl_ms: u64,
    ) -> Result<bool> {
        let mut g = self.lock();
        let now_ms = crate::clock::to_ms(now);
        let free = g.leases.get(name).is_none_or(|(holder, until)| {
            crate::policy::lease_free(true, holder == owner, *until, now_ms)
        });
        if !free {
            return Ok(false);
        }
        let until = crate::policy::lease_until_ms(now_ms, ttl_ms);
        g.leases.insert(name.to_owned(), (owner.to_owned(), until));
        Ok(true)
    }

    async fn release_lease(&self, name: &str, owner: &str) -> Result<()> {
        let mut g = self.lock();
        if g.leases
            .get(name)
            .is_some_and(|(holder, _)| holder == owner)
        {
            g.leases.remove(name);
        }
        Ok(())
    }

    async fn insert_connect_session(&self, row: ConnectSessionRow) -> Result<()> {
        row.check_text()?;
        self.lock().connect_sessions.insert(row.id, row);
        Ok(())
    }

    async fn get_connect_session(&self, token_hash: &str) -> Result<Option<ConnectSessionRow>> {
        Ok(self
            .lock()
            .connect_sessions
            .values()
            .find(|s| s.token_hash == token_hash)
            .cloned())
    }

    async fn get_connect_session_by_id(&self, id: Uuid) -> Result<Option<ConnectSessionRow>> {
        Ok(self.lock().connect_sessions.get(&id).cloned())
    }

    async fn delete_connect_session(&self, id: Uuid) -> Result<bool> {
        Ok(self.lock().connect_sessions.remove(&id).is_some())
    }

    async fn insert_oauth_session(&self, row: OAuthSessionRow) -> Result<()> {
        row.check_text()?;
        self.lock()
            .oauth_sessions
            .insert(row.state_hash.clone(), row);
        Ok(())
    }

    async fn take_oauth_session(&self, state_hash: &str) -> Result<Option<OAuthSessionRow>> {
        Ok(self.lock().oauth_sessions.remove(state_hash))
    }

    async fn insert_mcp_auth_request(&self, row: McpAuthRequestRow) -> Result<()> {
        row.check_text()?;
        let mut g = self.lock();
        if g.mcp_auth_requests.contains_key(&row.id) {
            return Err(Error::Conflict(format!("sign-in {} exists", row.id)));
        }
        g.mcp_auth_requests.insert(row.id, row);
        Ok(())
    }

    async fn get_mcp_auth_request(&self, env: &str, id: Uuid) -> Result<Option<McpAuthRequestRow>> {
        Ok(self
            .lock()
            .mcp_auth_requests
            .get(&id)
            .filter(|r| r.environment == env)
            .cloned())
    }

    async fn decide_mcp_auth_request(
        &self,
        env: &str,
        id: Uuid,
        decision: McpAuthDecision,
        at: DateTime<Utc>,
    ) -> Result<bool> {
        decision.check_text()?;
        let mut g = self.lock();
        match g
            .mcp_auth_requests
            .get_mut(&id)
            .filter(|r| r.environment == env && r.decided_at.is_none() && r.expires_at > at)
        {
            Some(r) => {
                r.decided_at = Some(at);
                r.approval = decision.approval;
                r.code_hash = decision.code_hash;
                r.code_expires_at = decision.code_expires_at;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    async fn take_mcp_auth_code(
        &self,
        code_hash: &str,
        at: DateTime<Utc>,
    ) -> Result<Option<McpAuthRequestRow>> {
        let mut g = self.lock();
        let found = g.mcp_auth_requests.values_mut().find(|r| {
            r.code_hash.as_deref() == Some(code_hash)
                && r.code_used_at.is_none()
                && r.code_expires_at.is_some_and(|c| c > at)
        });
        Ok(found.map(|r| {
            r.code_used_at = Some(at);
            r.clone()
        }))
    }

    async fn insert_mcp_refresh_family(
        &self,
        row: McpRefreshFamilyRow,
        token_hash: &str,
    ) -> Result<()> {
        row.check_text()?;
        let mut g = self.lock();
        if g.mcp_refresh_families.contains_key(&row.id)
            || g.mcp_refresh_tokens.contains_key(token_hash)
        {
            return Err(Error::Conflict(
                "the refresh token family exists".to_owned(),
            ));
        }
        g.mcp_refresh_tokens
            .insert(token_hash.to_owned(), (row.id, None));
        g.mcp_refresh_families.insert(row.id, row);
        Ok(())
    }

    async fn rotate_mcp_refresh_token(
        &self,
        env: &str,
        old_hash: &str,
        new_hash: &str,
        at: DateTime<Utc>,
    ) -> Result<McpRefreshRotation> {
        let mut g = self.lock();
        let Some((family, used)) = g.mcp_refresh_tokens.get(old_hash).copied() else {
            return Ok(McpRefreshRotation::Unknown);
        };
        let Some(f) = g
            .mcp_refresh_families
            .get_mut(&family)
            .filter(|f| f.environment == env)
        else {
            return Ok(McpRefreshRotation::Unknown);
        };
        // Clone class "MCP refresh rotation" (ADR 0018). The same decision is in
        // `MemoryStore`, `PgStore` and `SqliteStore`: a used token revokes its
        // family first, then a revoked or expired family gives `Unknown`, then a
        // current token rotates. Change all three together. The conformance case
        // `mcp_refresh_rotation_checks_reuse_first` fails if they drift.
        if used.is_some() {
            f.revoked_at.get_or_insert(at);
            return Ok(McpRefreshRotation::Reused(f.clone()));
        }
        if f.revoked_at.is_some() || f.expires_at <= at {
            return Ok(McpRefreshRotation::Unknown);
        }
        let row = f.clone();
        if g.mcp_refresh_tokens.contains_key(new_hash) {
            return Err(Error::Conflict("the refresh token exists".to_owned()));
        }
        g.mcp_refresh_tokens
            .insert(old_hash.to_owned(), (family, Some(at)));
        g.mcp_refresh_tokens
            .insert(new_hash.to_owned(), (family, None));
        Ok(McpRefreshRotation::Rotated(row))
    }

    async fn set_mcp_refresh_access(&self, family: Uuid, access_id: Uuid) -> Result<()> {
        if let Some(f) = self.lock().mcp_refresh_families.get_mut(&family) {
            f.access_id = Some(access_id);
        }
        Ok(())
    }

    async fn revoke_mcp_refresh_family(
        &self,
        env: &str,
        token_hash: &str,
        at: DateTime<Utc>,
    ) -> Result<Option<McpRefreshFamilyRow>> {
        let mut g = self.lock();
        let Some((family, _)) = g.mcp_refresh_tokens.get(token_hash).copied() else {
            return Ok(None);
        };
        Ok(g.mcp_refresh_families
            .get_mut(&family)
            .filter(|f| f.environment == env && f.revoked_at.is_none())
            .map(|f| {
                f.revoked_at = Some(at);
                f.clone()
            }))
    }

    async fn use_assertion(
        &self,
        key_hash: &str,
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<bool> {
        let mut g = self.lock();
        if g.assertion_uses
            .get(key_hash)
            .is_some_and(|kept| *kept > now)
        {
            return Ok(false);
        }
        g.assertion_uses.insert(key_hash.to_owned(), expires_at);
        Ok(true)
    }

    async fn purge_expired(&self, now: DateTime<Utc>) -> Result<u64> {
        let mut g = self.lock();
        g.assertion_uses.retain(|_, kept| *kept > now);
        let count = |g: &Inner| {
            g.connect_sessions.len()
                + g.oauth_sessions.len()
                + g.mcp_auth_requests.len()
                + g.mcp_refresh_families.len()
        };
        let before = count(&g);
        g.connect_sessions.retain(|_, s| s.expires_at > now);
        g.oauth_sessions.retain(|_, s| s.expires_at > now);
        g.mcp_auth_requests
            .retain(|_, r| r.expires_at > now || r.code_expires_at.is_some_and(|c| c > now));
        g.mcp_refresh_families.retain(|_, f| f.expires_at > now);
        let inner = &mut *g;
        let families = &inner.mcp_refresh_families;
        inner
            .mcp_refresh_tokens
            .retain(|_, (f, _)| families.contains_key(f));
        let now_ms = crate::clock::to_ms(now);
        g.leases.retain(|_, (_, until)| *until > now_ms);
        let after = count(&g);
        Ok(u64::try_from(before - after).unwrap_or(u64::MAX))
    }

    async fn upsert_records(
        &self,
        connection: Uuid,
        model: &str,
        rows: Vec<RecordWrite>,
        now: DateTime<Utc>,
    ) -> Result<Vec<(String, Change)>> {
        check_records(model, &rows)?;
        let mut g = self.lock();
        g.require_connection(connection)?;
        let now = g.write_time(connection, model, now);
        let mut out = Vec::with_capacity(rows.len());
        for w in rows {
            let key = (connection, model.to_owned(), w.id);
            let state = g.records.get(&key).map(|r| RecordState {
                data_hash: r.data_hash.clone(),
                deleted: r.deleted_at.is_some(),
            });
            let change = classify_upsert(state.as_ref(), &w.data_hash);
            match change {
                Change::Added => {
                    g.records.insert(
                        key,
                        RecordRow {
                            id: w.id,
                            external_id: w.external_id.clone(),
                            data: w.data,
                            data_hash: w.data_hash,
                            created_at: now,
                            updated_at: now,
                            deleted_at: None,
                            pruned_at: None,
                        },
                    );
                }
                Change::Updated => {
                    if let Some(r) = g.records.get_mut(&key) {
                        r.data = w.data;
                        r.data_hash = w.data_hash;
                        r.updated_at = now;
                        r.pruned_at = None;
                    }
                }
                Change::Unchanged => {
                    // Pruned data comes back. The time does not change.
                    if let Some(r) = g.records.get_mut(&key)
                        && r.data.is_empty()
                    {
                        r.data = w.data;
                        r.pruned_at = None;
                    }
                }
                Change::Deleted | Change::Ignored => {}
            }
            out.push((w.external_id, change));
        }
        Ok(out)
    }

    async fn delete_records(
        &self,
        connection: Uuid,
        model: &str,
        ids: Vec<(Uuid, String)>,
        now: DateTime<Utc>,
    ) -> Result<Vec<(String, Change)>> {
        let mut g = self.lock();
        g.require_connection(connection)?;
        let now = g.write_time(connection, model, now);
        let mut out = Vec::with_capacity(ids.len());
        for (id, external) in ids {
            let key = (connection, model.to_owned(), id);
            let state = g.records.get(&key).map(|r| RecordState {
                data_hash: r.data_hash.clone(),
                deleted: r.deleted_at.is_some(),
            });
            let change = classify_delete(state.as_ref());
            if change == Change::Deleted
                && let Some(r) = g.records.get_mut(&key)
            {
                r.deleted_at = Some(now);
                r.updated_at = now;
            }
            out.push((external, change));
        }
        Ok(out)
    }

    async fn prune_records(
        &self,
        connection: Uuid,
        model: &str,
        until: Cursor,
        limit: u32,
        now: DateTime<Utc>,
    ) -> Result<(u64, bool)> {
        let mut g = self.lock();
        g.require_connection(connection)?;
        let mut due: Vec<&mut RecordRow> = g
            .records
            .iter_mut()
            .filter(|((c, m, _), r)| {
                *c == connection
                    && m == model
                    && !r.data.is_empty()
                    && (r.updated_at.timestamp_micros(), r.id) <= (until.updated_at_us, until.id)
            })
            .map(|(_, r)| r)
            .collect();
        due.sort_by_key(|r| (r.updated_at.timestamp_micros(), r.id));
        let limit = limit as usize;
        let more = due.len() > limit;
        let mut n = 0_u64;
        for r in due.into_iter().take(limit) {
            r.data.clear();
            r.pruned_at = Some(now);
            n += 1;
        }
        Ok((n, more))
    }

    async fn purge_records(&self, connection: Uuid, model: &str) -> Result<u64> {
        let mut g = self.lock();
        g.require_connection(connection)?;
        let before = g.records.len();
        g.records
            .retain(|(c, m, _), _| !(*c == connection && m == model));
        Ok(u64::try_from(before - g.records.len()).unwrap_or(u64::MAX))
    }

    async fn list_records(&self, connection: Uuid, query: &RecordQuery) -> Result<Vec<RecordRow>> {
        let g = self.lock();
        let mut rows: Vec<RecordRow> = g
            .records
            .iter()
            .filter(|((c, m, _), _)| *c == connection && *m == query.model)
            .map(|(_, r)| r)
            .filter(|r| record_matches(r, query))
            .cloned()
            .collect();
        rows.sort_by_key(|r| (r.updated_at.timestamp_micros(), r.id));
        rows.truncate(query.limit as usize + 1);
        Ok(rows)
    }

    async fn put_sync_state(&self, mut row: SyncStateRow) -> Result<()> {
        row.check_text()?;
        let mut g = self.lock();
        g.require_connection(row.connection)?;
        let key = (row.connection, row.sync_name.clone());
        if let Some(old) = g.sync_states.get(&key) {
            row.paused = old.paused;
            row.frequency_override_ms = old.frequency_override_ms;
            row.checkpoint.clone_from(&old.checkpoint);
        }
        g.sync_states.insert(key, row);
        Ok(())
    }

    async fn set_sync_paused(&self, row: SyncStateRow) -> Result<()> {
        row.check_text()?;
        let mut g = self.lock();
        g.require_connection(row.connection)?;
        let paused = row.paused;
        g.sync_states
            .entry((row.connection, row.sync_name.clone()))
            .and_modify(|s| s.paused = paused)
            .or_insert(row);
        Ok(())
    }

    async fn set_syncs_paused(&self, rows: Vec<SyncStateRow>) -> Result<()> {
        let mut g = self.lock();
        for row in &rows {
            row.check_text()?;
            g.require_connection(row.connection)?;
        }
        for row in rows {
            let paused = row.paused;
            g.sync_states
                .entry((row.connection, row.sync_name.clone()))
                .and_modify(|s| s.paused = paused)
                .or_insert(row);
        }
        Ok(())
    }

    async fn set_sync_frequency(&self, row: SyncStateRow) -> Result<()> {
        row.check_text()?;
        let mut g = self.lock();
        g.require_connection(row.connection)?;
        let f = row.frequency_override_ms;
        g.sync_states
            .entry((row.connection, row.sync_name.clone()))
            .and_modify(|s| s.frequency_override_ms = f)
            .or_insert(row);
        Ok(())
    }

    async fn set_sync_checkpoint(&self, row: SyncStateRow) -> Result<()> {
        row.check_text()?;
        let mut g = self.lock();
        g.require_connection(row.connection)?;
        let cp = row.checkpoint.clone();
        g.sync_states
            .entry((row.connection, row.sync_name.clone()))
            .and_modify(|s| s.checkpoint = cp)
            .or_insert(row);
        Ok(())
    }

    async fn get_sync_state(
        &self,
        connection: Uuid,
        sync_name: &str,
    ) -> Result<Option<SyncStateRow>> {
        Ok(self
            .lock()
            .sync_states
            .get(&(connection, sync_name.to_owned()))
            .cloned())
    }

    async fn list_sync_states(&self, connection: Uuid) -> Result<Vec<SyncStateRow>> {
        Ok(self
            .lock()
            .sync_states
            .iter()
            .filter(|((c, _), _)| *c == connection)
            .map(|(_, r)| r.clone())
            .collect())
    }

    async fn list_integration_sync_states(
        &self,
        env: &str,
        integration: &str,
        sync_name: &str,
    ) -> Result<Vec<SyncStateRow>> {
        let g = self.lock();
        Ok(g.connections
            .values()
            .filter(|c| c.environment == env && c.provider_config_key == integration)
            .filter_map(|c| g.sync_states.get(&(c.id, sync_name.to_owned())).cloned())
            .collect())
    }

    async fn insert_api_key(&self, row: ApiKeyRow) -> Result<()> {
        row.check_text()?;
        let mut g = self.lock();
        if g.api_keys.values().any(|k| {
            k.key_hash == row.key_hash
                || (k.environment == row.environment && k.display_name == row.display_name)
        }) {
            return Err(Error::Conflict(format!(
                "API key {} exists",
                row.display_name
            )));
        }
        g.api_keys.insert(row.id, row);
        Ok(())
    }

    async fn list_api_keys(&self, env: &str) -> Result<Vec<ApiKeyRow>> {
        let mut rows: Vec<ApiKeyRow> = self
            .lock()
            .api_keys
            .values()
            .filter(|k| k.environment == env)
            .cloned()
            .collect();
        rows.sort_by_key(|k| (k.created_at, k.id));
        Ok(rows)
    }

    async fn get_api_key_by_hash(&self, key_hash: &str) -> Result<Option<ApiKeyRow>> {
        Ok(self
            .lock()
            .api_keys
            .values()
            .find(|k| k.key_hash == key_hash)
            .cloned())
    }

    async fn delete_api_key(&self, env: &str, id: Uuid) -> Result<bool> {
        let mut g = self.lock();
        if g.api_keys.get(&id).is_some_and(|k| k.environment == env) {
            g.api_keys.remove(&id);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn touch_api_key(&self, id: Uuid, at: DateTime<Utc>) -> Result<()> {
        if let Some(k) = self.lock().api_keys.get_mut(&id) {
            k.last_used_at = Some(at);
        }
        Ok(())
    }

    async fn insert_grant(&self, row: GrantRow) -> Result<()> {
        row.check_text()?;
        let mut g = self.lock();
        if g.grants.values().any(|k| k.token_hash == row.token_hash) {
            return Err(Error::Conflict(format!("grant {} exists", row.id)));
        }
        if let Some(parent) = row.parent_id
            && g.grants
                .get(&parent)
                .is_none_or(|p| p.environment != row.environment)
        {
            return Err(Error::UnknownGrant(parent.to_string()));
        }
        g.grants.insert(row.id, row);
        Ok(())
    }

    async fn get_grant(&self, env: &str, id: Uuid) -> Result<Option<GrantRow>> {
        Ok(self
            .lock()
            .grants
            .get(&id)
            .filter(|k| k.environment == env)
            .cloned())
    }

    async fn get_grant_by_hash(&self, token_hash: &str) -> Result<Option<GrantRow>> {
        Ok(self
            .lock()
            .grants
            .values()
            .find(|k| k.token_hash == token_hash)
            .cloned())
    }

    async fn list_grants(&self, env: &str) -> Result<Vec<GrantRow>> {
        let mut rows: Vec<GrantRow> = self
            .lock()
            .grants
            .values()
            .filter(|k| k.environment == env)
            .cloned()
            .collect();
        rows.sort_by_key(|k| (k.created_at, k.id));
        Ok(rows)
    }

    async fn revoke_grant(&self, env: &str, id: Uuid, at: DateTime<Utc>) -> Result<bool> {
        let mut g = self.lock();
        match g.grants.get_mut(&id).filter(|k| k.environment == env) {
            Some(k) => {
                k.revoked_at.get_or_insert(at);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    async fn bind_grant_key(&self, env: &str, id: Uuid, jkt: &str) -> Result<bool> {
        let mut g = self.lock();
        match g
            .grants
            .get_mut(&id)
            .filter(|k| k.environment == env && k.require_dpop && k.dpop_jkt.is_none())
        {
            Some(k) => {
                k.dpop_jkt = Some(jkt.to_owned());
                Ok(true)
            }
            None => Ok(false),
        }
    }

    async fn charge_grants(&self, charges: &[GrantCharge], at: DateTime<Utc>) -> Result<bool> {
        let mut g = self.lock();
        let mut windows = Vec::new();
        for c in charges {
            let chargeable = g.grants.get(&c.id).is_some_and(|k| {
                k.revoked_at.is_none() && k.max_uses.is_none_or(|max| k.uses < max)
            });
            if !chargeable {
                return Ok(false);
            }
            if let Some(rate) = &c.rate {
                let key = (c.id, rate.integration.clone());
                let Some((start, uses)) = charge_window(g.grant_windows.get(&key), rate.window, at)
                else {
                    return Ok(false);
                };
                windows.push(GrantWindowRow {
                    grant_id: c.id,
                    integration: rate.integration.clone(),
                    window_start: start,
                    uses,
                });
            }
        }
        for c in charges {
            if let Some(k) = g.grants.get_mut(&c.id) {
                k.uses = k.uses.saturating_add(1);
                k.last_used_at = Some(at);
            }
        }
        for w in windows {
            g.grant_windows
                .insert((w.grant_id, w.integration.clone()), w);
        }
        Ok(true)
    }

    async fn list_grant_windows(&self, ids: &[Uuid]) -> Result<Vec<GrantWindowRow>> {
        Ok(self
            .lock()
            .grant_windows
            .values()
            .filter(|w| ids.contains(&w.grant_id))
            .cloned()
            .collect())
    }

    async fn park_grant_approval(&self, row: GrantApprovalRow) -> Result<GrantApprovalRow> {
        row.check_text()?;
        let mut g = self.lock();
        if g.grants
            .get(&row.grant_id)
            .is_none_or(|p| p.environment != row.environment)
        {
            return Err(Error::UnknownGrant(row.grant_id.to_string()));
        }
        let live = g
            .grant_approvals
            .values()
            .filter(|a| {
                a.environment == row.environment
                    && a.grant_id == row.grant_id
                    && a.call_hash == row.call_hash
                    && a.used_at.is_none()
                    && a.expires_at > row.created_at
            })
            .max_by_key(|a| (a.created_at, a.id));
        if let Some(live) = live {
            return Ok(live.clone());
        }
        if g.grant_approvals.contains_key(&row.id) {
            return Err(Error::Conflict(format!("approval {} exists", row.id)));
        }
        g.grant_approvals.insert(row.id, row.clone());
        Ok(row)
    }

    async fn get_grant_approval(&self, env: &str, id: Uuid) -> Result<Option<GrantApprovalRow>> {
        Ok(self
            .lock()
            .grant_approvals
            .get(&id)
            .filter(|a| a.environment == env)
            .cloned())
    }

    async fn find_grant_approval(
        &self,
        env: &str,
        grant_id: Uuid,
        call_hash: &str,
    ) -> Result<Option<GrantApprovalRow>> {
        Ok(self
            .lock()
            .grant_approvals
            .values()
            .filter(|a| a.environment == env && a.grant_id == grant_id && a.call_hash == call_hash)
            .max_by_key(|a| (a.created_at, a.id))
            .cloned())
    }

    async fn list_grant_approvals(
        &self,
        env: &str,
        state: Option<ApprovalState>,
        since: Option<DateTime<Utc>>,
        limit: u32,
    ) -> Result<Vec<GrantApprovalRow>> {
        let mut rows: Vec<GrantApprovalRow> = self
            .lock()
            .grant_approvals
            .values()
            .filter(|a| {
                a.environment == env
                    && state.is_none_or(|s| a.state == s)
                    && since.is_none_or(|t| a.created_at >= t)
            })
            .cloned()
            .collect();
        rows.sort_by_key(|a| std::cmp::Reverse((a.created_at, a.id)));
        rows.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        Ok(rows)
    }

    async fn decide_grant_approval(
        &self,
        env: &str,
        id: Uuid,
        state: ApprovalState,
        at: DateTime<Utc>,
        until: DateTime<Utc>,
    ) -> Result<bool> {
        let mut g = self.lock();
        match g.grant_approvals.get_mut(&id).filter(|a| {
            a.environment == env && a.state == ApprovalState::Pending && a.expires_at > at
        }) {
            Some(a) => {
                a.state = state;
                a.decided_at = Some(at);
                a.expires_at = until;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    async fn use_grant_approval(&self, env: &str, id: Uuid, at: DateTime<Utc>) -> Result<bool> {
        let mut g = self.lock();
        match g.grant_approvals.get_mut(&id).filter(|a| {
            a.environment == env
                && a.state == ApprovalState::Approved
                && a.used_at.is_none()
                && a.expires_at > at
        }) {
            Some(a) => {
                a.used_at = Some(at);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    async fn insert_grant_call(&self, row: GrantCallRow) -> Result<()> {
        row.check_text()?;
        self.lock().grant_calls.push(row);
        Ok(())
    }

    async fn list_grant_calls(
        &self,
        env: &str,
        grant_id: Uuid,
        limit: u32,
    ) -> Result<Vec<GrantCallRow>> {
        let mut rows: Vec<GrantCallRow> = self
            .lock()
            .grant_calls
            .iter()
            .filter(|c| c.environment == env && c.grant_id == grant_id)
            .cloned()
            .collect();
        rows.sort_by_key(|a| std::cmp::Reverse((a.at, a.id)));
        rows.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        Ok(rows)
    }

    async fn list_environment_grant_calls(
        &self,
        env: &str,
        after: Option<Uuid>,
        limit: u32,
    ) -> Result<Vec<GrantCallRow>> {
        let data = self.lock();
        let mut rows = data.grant_calls.iter().filter(|c| c.environment == env);
        if let Some(id) = after {
            rows.find(|c| c.id == id).ok_or_else(unknown_grant_call)?;
        }
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        Ok(rows.take(limit).cloned().collect())
    }

    async fn list_newest_environment_grant_calls(
        &self,
        env: &str,
        limit: u32,
    ) -> Result<Vec<GrantCallRow>> {
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        Ok(self
            .lock()
            .grant_calls
            .iter()
            .rev()
            .filter(|c| c.environment == env)
            .take(limit)
            .cloned()
            .collect())
    }

    async fn get_environment_state(&self, env: &str) -> Result<Option<EnvironmentStateRow>> {
        Ok(self.lock().environment_states.get(env).cloned())
    }

    async fn put_environment_state(&self, row: EnvironmentStateRow) -> Result<()> {
        self.lock()
            .environment_states
            .insert(row.environment.clone(), row);
        Ok(())
    }

    async fn count_sealed(&self, column: SealedColumn) -> Result<Vec<(String, u64)>> {
        let mut counts: BTreeMap<String, u64> = BTreeMap::new();
        self.lock().each_sealed(column, |_, v| {
            let id = crate::crypto::sealed_key_id(v).unwrap_or_default();
            *counts.entry(id.to_owned()).or_insert(0) += 1;
        });
        Ok(counts.into_iter().collect())
    }

    async fn list_sealed(
        &self,
        column: SealedColumn,
        skip: &str,
        after: Option<&[String]>,
        limit: u32,
    ) -> Result<Vec<SealedValue>> {
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        let mut out = Vec::new();
        self.lock().each_sealed(column, |row, v| {
            if out.len() < limit && !v.starts_with(skip) && after.is_none_or(|a| row.as_slice() > a)
            {
                out.push(SealedValue {
                    row,
                    sealed: v.clone(),
                });
            }
        });
        Ok(out)
    }

    async fn replace_sealed(
        &self,
        column: SealedColumn,
        changes: Vec<SealedChange>,
    ) -> Result<u64> {
        let changes: BTreeMap<_, _> = changes
            .into_iter()
            .map(|c| (c.row, (c.from, c.to)))
            .collect();
        let mut n = 0;
        self.lock().each_sealed(column, |row, v| {
            if let Some((from, to)) = changes.get(&row)
                && v == from
            {
                v.clone_from(to);
                n += 1;
            }
        });
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::store::conformance;

    #[tokio::test]
    async fn memory_store_passes_the_conformance_suite() {
        conformance::run_all(|| async { Arc::new(MemoryStore::new()) as Arc<dyn Store> }).await;
    }
}
