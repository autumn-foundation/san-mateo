//! Concurrency. Token refresh: leases, fences, lost callers, store errors,
//! the sweep, 401 storms and short tokens. Approvals: equal held calls. The
//! call log: a caller that goes away during the write of its entry.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use common::*;
use san_mateo::caller::{GrantCaller, ProviderCaller};
use san_mateo::clock::{ManualClock, OsEntropy, SeqEntropy};
use san_mateo::credentials::OAuth2Credentials;
use san_mateo::records::{Change, RecordQuery};
use san_mateo::service::{GrantCall, GrantSpec, SignalStream, SignalTransmitter};
use san_mateo::store::{
    ApiKeyRow, ApprovalMode, ApprovalState, ConnectSessionRow, ConnectionFilter, ConnectionRow,
    EnvironmentStateRow, GrantApprovalRow, GrantCallRow, GrantCharge, GrantIntegration, GrantRow,
    GrantWindowRow, IntegrationRow, McpAuthDecision, McpAuthRequestRow, McpRefreshFamilyRow,
    McpRefreshRotation, OAuthSessionRow, RecordRow, RecordWrite, SealedChange, SealedColumn,
    SealedValue, SyncStateRow, Upserted,
};
use san_mateo::transport::{HttpRequest, HttpResponse, TransportError};
use san_mateo::{
    CallPurpose, Catalog, Credentials, EnvironmentConfig, Error, GetOptions, HttpTransport,
    ImportConnection, MemoryStore, MemoryTransport, ProxyRequest, ProxyResponse, Registry, Result,
    SanMateo, Secret, Store, policy,
};
use serde_json::json;
use tokio::sync::{Notify, Semaphore};
use uuid::Uuid;

const TOKEN_URL: &str = "https://auth.crm.example.com/token";
const API: &str = "https://api.crm.example.com";

/// The shared state of [`Net`].
struct NetState {
    /// Hold refresh calls until the test adds permits to `open`.
    gate: AtomicBool,
    entered: Notify,
    open: Semaphore,
    refresh_calls: AtomicUsize,
    /// The API gives 401 for this access token.
    stale: Mutex<Option<String>>,
    /// The token URL gives 400 for these refresh tokens.
    rejected: Mutex<Vec<String>>,
}

/// A transport on top of [`MemoryTransport`] with a gate for refresh calls.
#[derive(Clone)]
struct Net {
    http: MemoryTransport,
    state: Arc<NetState>,
}

impl Net {
    fn new(http: MemoryTransport) -> Self {
        Self {
            http,
            state: Arc::new(NetState {
                gate: AtomicBool::new(false),
                entered: Notify::new(),
                open: Semaphore::new(0),
                refresh_calls: AtomicUsize::new(0),
                stale: Mutex::new(None),
                rejected: Mutex::new(Vec::new()),
            }),
        }
    }

    fn hold_refreshes(&self) {
        self.state.gate.store(true, Ordering::SeqCst);
    }

    fn let_go(&self, n: usize) {
        self.state.open.add_permits(n);
    }

    async fn entered(&self) {
        self.state.entered.notified().await;
    }

    fn refresh_calls(&self) -> usize {
        self.state.refresh_calls.load(Ordering::SeqCst)
    }

    fn reject_access_token(&self, token: &str) {
        *self.state.stale.lock().unwrap() = Some(token.to_owned());
    }

    fn reject_refresh_token(&self, token: &str) {
        self.state.rejected.lock().unwrap().push(token.to_owned());
    }
}

#[async_trait]
impl HttpTransport for Net {
    async fn send(
        &self,
        request: HttpRequest,
    ) -> std::result::Result<HttpResponse, TransportError> {
        let form: BTreeMap<String, String> = url::form_urlencoded::parse(&request.body)
            .into_owned()
            .collect();
        let refresh = request.url == TOKEN_URL
            && form.get("grant_type").map(String::as_str) == Some("refresh_token");
        if refresh {
            self.state.refresh_calls.fetch_add(1, Ordering::SeqCst);
            if self.state.gate.load(Ordering::SeqCst) {
                self.state.entered.notify_one();
                self.state.open.acquire().await.unwrap().forget();
            }
            let token = form.get("refresh_token").cloned().unwrap_or_default();
            if self.state.rejected.lock().unwrap().contains(&token) {
                return Ok(HttpResponse::json(400, &json!({"error": "invalid_grant"})));
            }
        }
        let stale = self.state.stale.lock().unwrap().clone();
        if let Some(stale) = stale
            && request.url.starts_with(API)
            && request.header_value("authorization") == Some(format!("Bearer {stale}").as_str())
        {
            return Ok(HttpResponse::new(401, "expired"));
        }
        self.http.send(request).await
    }
}

/// A store that fails some connection writes and holds some approval
/// lookups.
struct Flaky {
    inner: Arc<MemoryStore>,
    fail_updates: AtomicUsize,
    /// The reads of one connection by its key.
    connection_reads: AtomicUsize,
    /// Another writer stores this row just before the next lease.
    write_at_lease: Mutex<Option<ConnectionRow>>,
    /// The number of the next approval lookups to hold after their read.
    hold_lookups: AtomicUsize,
    /// Hold each new call log entry before its write.
    hold_entries: AtomicBool,
    /// Hold each charge after its write.
    hold_charges: AtomicBool,
    held: Semaphore,
    go: Semaphore,
    /// Each read gives metadata with U+0000, as a row that an older
    /// version wrote.
    old_nul: AtomicBool,
}

impl Flaky {
    fn new(inner: Arc<MemoryStore>) -> Self {
        Self {
            inner,
            fail_updates: AtomicUsize::new(0),
            connection_reads: AtomicUsize::new(0),
            write_at_lease: Mutex::new(None),
            hold_lookups: AtomicUsize::new(0),
            hold_entries: AtomicBool::new(false),
            hold_charges: AtomicBool::new(false),
            held: Semaphore::new(0),
            go: Semaphore::new(0),
            old_nul: AtomicBool::new(false),
        }
    }

    fn hold_next_lookups(&self, n: usize) {
        self.hold_lookups.store(n, Ordering::SeqCst);
    }

    /// Waits until `n` lookups, charges or entries are held.
    async fn holds(&self, n: u32) {
        self.held.acquire_many(n).await.unwrap().forget();
    }

    fn fail_next_updates(&self, n: usize) {
        self.fail_updates.store(n, Ordering::SeqCst);
    }
}

#[async_trait]
impl Store for Flaky {
    async fn insert_integration(&self, row: IntegrationRow) -> Result<()> {
        self.inner.insert_integration(row).await
    }
    async fn update_integration(&self, row: IntegrationRow) -> Result<bool> {
        self.inner.update_integration(row).await
    }
    async fn get_integration(&self, env: &str, key: &str) -> Result<Option<IntegrationRow>> {
        self.inner.get_integration(env, key).await
    }
    async fn list_integrations(&self, env: &str) -> Result<Vec<IntegrationRow>> {
        self.inner.list_integrations(env).await
    }
    async fn delete_integration(&self, env: &str, key: &str) -> Result<bool> {
        self.inner.delete_integration(env, key).await
    }
    async fn upsert_connection(&self, row: ConnectionRow) -> Result<Upserted> {
        self.inner.upsert_connection(row).await
    }
    async fn get_connection(
        &self,
        env: &str,
        key: &str,
        connection_id: &str,
    ) -> Result<Option<ConnectionRow>> {
        self.connection_reads.fetch_add(1, Ordering::SeqCst);
        let mut row = self.inner.get_connection(env, key, connection_id).await?;
        if let Some(row) = row.as_mut().filter(|_| self.old_nul.load(Ordering::SeqCst)) {
            row.metadata = json!({"note": "a\u{0}"});
        }
        Ok(row)
    }
    async fn list_connections(
        &self,
        env: &str,
        filter: &ConnectionFilter,
    ) -> Result<Vec<ConnectionRow>> {
        self.inner.list_connections(env, filter).await
    }
    async fn update_connection(&self, row: &ConnectionRow) -> Result<Option<ConnectionRow>> {
        let left = self.fail_updates.load(Ordering::SeqCst);
        if left > 0 {
            self.fail_updates.store(left - 1, Ordering::SeqCst);
            return Err(Error::Store("the database is gone for a moment".into()));
        }
        self.inner.update_connection(row).await
    }
    async fn touch_connection(&self, id: Uuid, at: DateTime<Utc>) -> Result<()> {
        self.inner.touch_connection(id, at).await
    }
    async fn delete_connection(
        &self,
        env: &str,
        key: &str,
        connection_id: &str,
    ) -> Result<Option<ConnectionRow>> {
        self.inner.delete_connection(env, key, connection_id).await
    }
    async fn connections_expiring_before(
        &self,
        before: DateTime<Utc>,
        after: Option<(DateTime<Utc>, Uuid)>,
        limit: usize,
    ) -> Result<Vec<ConnectionRow>> {
        self.inner
            .connections_expiring_before(before, after, limit)
            .await
    }
    async fn try_lease(
        &self,
        name: &str,
        owner: &str,
        now: DateTime<Utc>,
        ttl_ms: u64,
    ) -> Result<bool> {
        let row = self.write_at_lease.lock().unwrap().take();
        if let Some(row) = row {
            self.inner.upsert_connection(row).await?;
        }
        self.inner.try_lease(name, owner, now, ttl_ms).await
    }
    async fn release_lease(&self, name: &str, owner: &str) -> Result<()> {
        self.inner.release_lease(name, owner).await
    }
    async fn insert_connect_session(&self, row: ConnectSessionRow) -> Result<()> {
        self.inner.insert_connect_session(row).await
    }
    async fn get_connect_session(&self, token_hash: &str) -> Result<Option<ConnectSessionRow>> {
        self.inner.get_connect_session(token_hash).await
    }
    async fn get_connect_session_by_id(&self, id: Uuid) -> Result<Option<ConnectSessionRow>> {
        self.inner.get_connect_session_by_id(id).await
    }
    async fn delete_connect_session(&self, id: Uuid) -> Result<bool> {
        self.inner.delete_connect_session(id).await
    }
    async fn insert_oauth_session(&self, row: OAuthSessionRow) -> Result<()> {
        self.inner.insert_oauth_session(row).await
    }
    async fn take_oauth_session(&self, state_hash: &str) -> Result<Option<OAuthSessionRow>> {
        self.inner.take_oauth_session(state_hash).await
    }
    async fn insert_mcp_auth_request(&self, row: McpAuthRequestRow) -> Result<()> {
        self.inner.insert_mcp_auth_request(row).await
    }
    async fn get_mcp_auth_request(
        &self,
        env: &str,
        id: uuid::Uuid,
    ) -> Result<Option<McpAuthRequestRow>> {
        self.inner.get_mcp_auth_request(env, id).await
    }
    async fn decide_mcp_auth_request(
        &self,
        env: &str,
        id: uuid::Uuid,
        decision: McpAuthDecision,
        at: DateTime<Utc>,
    ) -> Result<bool> {
        self.inner
            .decide_mcp_auth_request(env, id, decision, at)
            .await
    }
    async fn take_mcp_auth_code(
        &self,
        code_hash: &str,
        at: DateTime<Utc>,
    ) -> Result<Option<McpAuthRequestRow>> {
        self.inner.take_mcp_auth_code(code_hash, at).await
    }
    async fn insert_mcp_refresh_family(
        &self,
        row: McpRefreshFamilyRow,
        token_hash: &str,
    ) -> Result<()> {
        self.inner.insert_mcp_refresh_family(row, token_hash).await
    }
    async fn rotate_mcp_refresh_token(
        &self,
        env: &str,
        old_hash: &str,
        new_hash: &str,
        at: DateTime<Utc>,
    ) -> Result<McpRefreshRotation> {
        self.inner
            .rotate_mcp_refresh_token(env, old_hash, new_hash, at)
            .await
    }
    async fn set_mcp_refresh_access(
        &self,
        family: uuid::Uuid,
        access_id: uuid::Uuid,
    ) -> Result<()> {
        self.inner.set_mcp_refresh_access(family, access_id).await
    }
    async fn revoke_mcp_refresh_family(
        &self,
        env: &str,
        token_hash: &str,
        at: DateTime<Utc>,
    ) -> Result<Option<McpRefreshFamilyRow>> {
        self.inner
            .revoke_mcp_refresh_family(env, token_hash, at)
            .await
    }
    async fn use_assertion(
        &self,
        key_hash: &str,
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<bool> {
        self.inner.use_assertion(key_hash, expires_at, now).await
    }
    async fn list_environment_grant_calls(
        &self,
        env: &str,
        after: Option<Uuid>,
        limit: u32,
    ) -> Result<Vec<GrantCallRow>> {
        self.inner
            .list_environment_grant_calls(env, after, limit)
            .await
    }
    async fn purge_expired(&self, now: DateTime<Utc>) -> Result<u64> {
        self.inner.purge_expired(now).await
    }
    async fn upsert_records(
        &self,
        connection: Uuid,
        model: &str,
        rows: Vec<RecordWrite>,
        now: DateTime<Utc>,
    ) -> Result<Vec<(String, Change)>> {
        self.inner
            .upsert_records(connection, model, rows, now)
            .await
    }
    async fn delete_records(
        &self,
        connection: Uuid,
        model: &str,
        ids: Vec<(Uuid, String)>,
        now: DateTime<Utc>,
    ) -> Result<Vec<(String, Change)>> {
        self.inner.delete_records(connection, model, ids, now).await
    }
    async fn list_records(&self, connection: Uuid, query: &RecordQuery) -> Result<Vec<RecordRow>> {
        self.inner.list_records(connection, query).await
    }
    async fn put_sync_state(&self, row: SyncStateRow) -> Result<()> {
        self.inner.put_sync_state(row).await
    }
    async fn set_sync_paused(&self, row: SyncStateRow) -> Result<()> {
        self.inner.set_sync_paused(row).await
    }
    async fn set_sync_frequency(&self, row: SyncStateRow) -> Result<()> {
        self.inner.set_sync_frequency(row).await
    }
    async fn set_sync_checkpoint(&self, row: SyncStateRow) -> Result<()> {
        self.inner.set_sync_checkpoint(row).await
    }
    async fn prune_records(
        &self,
        connection: Uuid,
        model: &str,
        until: san_mateo::records::Cursor,
        limit: u32,
        now: DateTime<Utc>,
    ) -> Result<(u64, bool)> {
        self.inner
            .prune_records(connection, model, until, limit, now)
            .await
    }
    async fn purge_records(&self, connection: Uuid, model: &str) -> Result<u64> {
        self.inner.purge_records(connection, model).await
    }
    async fn get_sync_state(
        &self,
        connection: Uuid,
        sync_name: &str,
    ) -> Result<Option<SyncStateRow>> {
        self.inner.get_sync_state(connection, sync_name).await
    }
    async fn list_sync_states(&self, connection: Uuid) -> Result<Vec<SyncStateRow>> {
        self.inner.list_sync_states(connection).await
    }
    async fn insert_api_key(&self, row: ApiKeyRow) -> Result<()> {
        self.inner.insert_api_key(row).await
    }
    async fn list_api_keys(&self, env: &str) -> Result<Vec<ApiKeyRow>> {
        self.inner.list_api_keys(env).await
    }
    async fn get_api_key_by_hash(&self, key_hash: &str) -> Result<Option<ApiKeyRow>> {
        self.inner.get_api_key_by_hash(key_hash).await
    }
    async fn delete_api_key(&self, env: &str, id: Uuid) -> Result<bool> {
        self.inner.delete_api_key(env, id).await
    }
    async fn touch_api_key(&self, id: Uuid, at: DateTime<Utc>) -> Result<()> {
        self.inner.touch_api_key(id, at).await
    }
    async fn insert_grant(&self, row: GrantRow) -> Result<()> {
        self.inner.insert_grant(row).await
    }
    async fn get_grant(&self, env: &str, id: Uuid) -> Result<Option<GrantRow>> {
        self.inner.get_grant(env, id).await
    }
    async fn get_grant_by_hash(&self, token_hash: &str) -> Result<Option<GrantRow>> {
        self.inner.get_grant_by_hash(token_hash).await
    }
    async fn list_grants(&self, env: &str) -> Result<Vec<GrantRow>> {
        self.inner.list_grants(env).await
    }
    async fn revoke_grant(&self, env: &str, id: Uuid, at: DateTime<Utc>) -> Result<bool> {
        self.inner.revoke_grant(env, id, at).await
    }
    async fn bind_grant_key(&self, env: &str, id: Uuid, jkt: &str) -> Result<bool> {
        self.inner.bind_grant_key(env, id, jkt).await
    }
    async fn charge_grants(&self, charges: &[GrantCharge], at: DateTime<Utc>) -> Result<bool> {
        let done = self.inner.charge_grants(charges, at).await;
        if self.hold_charges.load(Ordering::SeqCst) {
            self.held.add_permits(1);
            self.go.acquire().await.unwrap().forget();
        }
        done
    }
    async fn list_grant_windows(&self, ids: &[Uuid]) -> Result<Vec<GrantWindowRow>> {
        self.inner.list_grant_windows(ids).await
    }
    async fn park_grant_approval(&self, row: GrantApprovalRow) -> Result<GrantApprovalRow> {
        self.inner.park_grant_approval(row).await
    }
    async fn get_grant_approval(&self, env: &str, id: Uuid) -> Result<Option<GrantApprovalRow>> {
        self.inner.get_grant_approval(env, id).await
    }
    async fn find_grant_approval(
        &self,
        env: &str,
        grant_id: Uuid,
        call_hash: &str,
    ) -> Result<Option<GrantApprovalRow>> {
        let found = self
            .inner
            .find_grant_approval(env, grant_id, call_hash)
            .await;
        let left = self.hold_lookups.load(Ordering::SeqCst);
        if left > 0 {
            self.hold_lookups.store(left - 1, Ordering::SeqCst);
            self.held.add_permits(1);
            self.go.acquire().await.unwrap().forget();
        }
        found
    }
    async fn list_grant_approvals(
        &self,
        env: &str,
        state: Option<ApprovalState>,
        since: Option<DateTime<Utc>>,
        limit: u32,
    ) -> Result<Vec<GrantApprovalRow>> {
        self.inner
            .list_grant_approvals(env, state, since, limit)
            .await
    }
    async fn decide_grant_approval(
        &self,
        env: &str,
        id: Uuid,
        state: ApprovalState,
        at: DateTime<Utc>,
        until: DateTime<Utc>,
    ) -> Result<bool> {
        self.inner
            .decide_grant_approval(env, id, state, at, until)
            .await
    }
    async fn use_grant_approval(&self, env: &str, id: Uuid, at: DateTime<Utc>) -> Result<bool> {
        self.inner.use_grant_approval(env, id, at).await
    }
    async fn insert_grant_call(&self, row: GrantCallRow) -> Result<()> {
        if self.hold_entries.load(Ordering::SeqCst) {
            self.held.add_permits(1);
            self.go.acquire().await.unwrap().forget();
        }
        self.inner.insert_grant_call(row).await
    }
    async fn list_grant_calls(
        &self,
        env: &str,
        grant_id: Uuid,
        limit: u32,
    ) -> Result<Vec<GrantCallRow>> {
        self.inner.list_grant_calls(env, grant_id, limit).await
    }
    async fn get_environment_state(&self, env: &str) -> Result<Option<EnvironmentStateRow>> {
        self.inner.get_environment_state(env).await
    }
    async fn put_environment_state(&self, row: EnvironmentStateRow) -> Result<()> {
        self.inner.put_environment_state(row).await
    }
    async fn count_sealed(&self, column: SealedColumn) -> Result<Vec<(String, u64)>> {
        self.inner.count_sealed(column).await
    }
    async fn list_sealed(
        &self,
        column: SealedColumn,
        skip: &str,
        after: Option<&[String]>,
        limit: u32,
    ) -> Result<Vec<SealedValue>> {
        self.inner.list_sealed(column, skip, after, limit).await
    }
    async fn replace_sealed(
        &self,
        column: SealedColumn,
        changes: Vec<SealedChange>,
    ) -> Result<u64> {
        self.inner.replace_sealed(column, changes).await
    }
}

/// A harness that sends through a [`Net`].
async fn net_harness() -> (Harness, Net) {
    let mut net = None;
    let h = harness_on(
        Registry::new(),
        |http| {
            let n = Net::new(http);
            net = Some(n.clone());
            Arc::new(n) as Arc<dyn HttpTransport>
        },
        |memory| memory as Arc<dyn Store>,
    );
    add_integrations(&h).await;
    (h, net.unwrap())
}

/// A second process on the same store, clock and network.
fn other_process(h: &Harness, net: &Net) -> SanMateo {
    builder(
        h.store.clone(),
        Arc::new(net.clone()),
        h.clock.clone(),
        Registry::new(),
    )
    .entropy(Arc::new(OsEntropy))
    .build()
    .unwrap()
}

/// Returns the stored row and credentials of a `crm` connection.
async fn stored(h: &Harness, id: &str) -> (ConnectionRow, Credentials) {
    let row = h
        .store
        .get_connection("dev", "crm", id)
        .await
        .unwrap()
        .unwrap();
    let creds = h
        .keys
        .open_json(
            &row.credentials,
            &san_mateo::crypto::aad(&["connection", "dev", "crm", id]),
        )
        .unwrap();
    (row, creds)
}

fn new_token(h: &Harness) {
    h.http.reply(
        "POST",
        TOKEN_URL,
        token_reply("at-2", Some("rt-2"), Some(3_600)),
    );
}

fn failed_refresh_hooks(h: &Harness) -> usize {
    webhooks_sent(h)
        .into_iter()
        .filter(|w| w["operation"] == "refresh" && w["success"] == false)
        .count()
}

// ------------------------------------------------------------ H1: lease life

#[tokio::test(start_paused = true)]
async fn a_slow_token_call_keeps_the_lease_from_other_processes() {
    let (h, net) = net_harness().await;
    let conn = connect_crm(&h, "at-1", Some("rt-1"), Some(60)).await;
    h.clock.advance(chrono::Duration::minutes(5));
    new_token(&h);
    net.hold_refreshes();
    let a = {
        let san = h.san.clone();
        let key = conn.key();
        tokio::spawn(async move { san.get_connection("dev", &key, GetOptions::default()).await })
    };
    net.entered().await;
    // The token call is slow: 30 seconds pass. A process that takes the
    // lease now sends the old refresh token a second time.
    h.clock.advance(chrono::Duration::seconds(30));
    let b = other_process(&h, &net);
    let other = tokio::time::timeout(
        Duration::from_secs(60),
        b.get_connection("dev", &conn.key(), GetOptions::default()),
    )
    .await;
    assert_eq!(net.refresh_calls(), 1, "one refresh call with rt-1");
    assert!(
        matches!(other, Ok(Err(Error::RefreshCooldown))),
        "the other process waits, then gives up: {other:?}"
    );
    net.let_go(10);
    let got = a.await.unwrap().unwrap();
    assert_eq!(got.credentials.refresh_token(), Some("rt-2"));
}

#[tokio::test(start_paused = true)]
async fn the_token_call_ends_before_the_lease_ends() {
    let (h, net) = net_harness().await;
    let conn = connect_crm(&h, "at-1", Some("rt-1"), Some(60)).await;
    h.clock.advance(chrono::Duration::minutes(5));
    net.hold_refreshes();
    let ttl = h.san.config().refresh_lease_ttl;
    assert!(
        ttl > Duration::from_secs(70),
        "the lease must outlive the transport timeouts (60 s + 10 s connect)"
    );
    let got = tokio::time::timeout(
        ttl,
        h.san
            .get_connection("dev", &conn.key(), GetOptions::default()),
    )
    .await;
    assert!(
        matches!(
            got,
            Ok(Err(Error::Provider {
                code: "refresh_failed",
                ..
            }))
        ),
        "{got:?}"
    );
}

// ------------------------------------------------------ H2: fence on creds

fn import(h: &Harness, id: &str) -> ImportConnection {
    ImportConnection {
        connection_id: Some(id.to_owned()),
        provider_config_key: "crm".into(),
        credentials: Credentials::OAuth2(OAuth2Credentials {
            access_token: "at-new".into(),
            refresh_token: Some("rt-new".into()),
            expires_at: Some(now(h) + chrono::Duration::hours(1)),
            raw: json!({}),
        }),
        connection_config: serde_json::Map::new(),
        metadata: serde_json::Map::new(),
        tags: BTreeMap::new(),
        end_user: None,
        webhook_url_override: None,
    }
}

#[tokio::test]
async fn a_reconnect_during_a_refresh_keeps_the_new_credentials() {
    let (h, net) = net_harness().await;
    let conn = connect_crm(&h, "at-1", Some("rt-1"), Some(60)).await;
    h.clock.advance(chrono::Duration::minutes(5));
    new_token(&h);
    net.hold_refreshes();
    let a = {
        let san = h.san.clone();
        let key = conn.key();
        tokio::spawn(async move { san.get_connection("dev", &key, GetOptions::default()).await })
    };
    net.entered().await;
    h.san
        .import_connection("dev", import(&h, &conn.connection_id))
        .await
        .unwrap();
    net.let_go(1);
    let got = a.await.unwrap().unwrap();
    let (_, creds) = stored(&h, &conn.connection_id).await;
    assert_eq!(creds.bearer_token(), Some("at-new"), "the import wins");
    assert_eq!(creds.refresh_token(), Some("rt-new"));
    assert_eq!(got.credentials.bearer_token(), Some("at-new"));
}

#[tokio::test]
async fn a_failed_refresh_after_a_reconnect_records_no_failure() {
    let (h, net) = net_harness().await;
    let conn = connect_crm(&h, "at-1", Some("rt-1"), Some(60)).await;
    h.clock.advance(chrono::Duration::minutes(5));
    net.reject_refresh_token("rt-1");
    net.hold_refreshes();
    let a = {
        let san = h.san.clone();
        let key = conn.key();
        tokio::spawn(async move { san.get_connection("dev", &key, GetOptions::default()).await })
    };
    net.entered().await;
    h.san
        .import_connection("dev", import(&h, &conn.connection_id))
        .await
        .unwrap();
    net.let_go(1);
    let got = a.await.unwrap();
    let (row, creds) = stored(&h, &conn.connection_id).await;
    assert_eq!(creds.bearer_token(), Some("at-new"));
    assert_eq!(row.last_refresh_failure, None);
    assert_eq!(row.refresh_attempts, 0);
    assert_eq!(
        got.unwrap().credentials.bearer_token(),
        Some("at-new"),
        "the new credentials are valid"
    );
    h.san.flush().await;
    assert_eq!(failed_refresh_hooks(&h), 0);
}

/// The write of the new token compares the version that the refresh read
/// before the token call. A change of another field during the call must
/// stay, and the new token must not get lost.
#[tokio::test]
async fn a_metadata_change_during_a_refresh_keeps_both_writes() {
    let (h, net) = net_harness().await;
    let conn = connect_crm(&h, "at-1", Some("rt-1"), Some(60)).await;
    h.clock.advance(chrono::Duration::minutes(5));
    new_token(&h);
    net.hold_refreshes();
    let a = {
        let san = h.san.clone();
        let key = conn.key();
        tokio::spawn(async move { san.get_connection("dev", &key, GetOptions::default()).await })
    };
    net.entered().await;
    let mut metadata = serde_json::Map::new();
    metadata.insert("plan".to_owned(), json!("pro"));
    h.san
        .set_metadata("dev", &conn.key(), metadata, true)
        .await
        .unwrap();
    net.let_go(1);
    let got = a.await.unwrap().unwrap();
    assert_eq!(got.credentials.refresh_token(), Some("rt-2"));
    let (row, creds) = stored(&h, &conn.connection_id).await;
    assert_eq!(creds.refresh_token(), Some("rt-2"));
    assert_eq!(row.metadata["plan"], "pro");
    assert_eq!(net.refresh_calls(), 1);
}

#[tokio::test]
async fn a_delete_during_a_refresh_stays_deleted() {
    let (h, net) = net_harness().await;
    let conn = connect_crm(&h, "at-1", Some("rt-1"), Some(60)).await;
    h.clock.advance(chrono::Duration::minutes(5));
    new_token(&h);
    net.hold_refreshes();
    let a = {
        let san = h.san.clone();
        let key = conn.key();
        tokio::spawn(async move { san.get_connection("dev", &key, GetOptions::default()).await })
    };
    net.entered().await;
    h.san.delete_connection("dev", &conn.key()).await.unwrap();
    net.let_go(1);
    let got = a.await.unwrap();
    assert!(matches!(got, Err(Error::UnknownConnection(_))));
    let row = h
        .store
        .get_connection("dev", "crm", &conn.connection_id)
        .await
        .unwrap();
    assert!(row.is_none());
}

// ------------------------------------------- H3: lost callers, writes, reads

#[tokio::test]
async fn a_caller_that_goes_away_does_not_lose_rotated_tokens() {
    let (h, net) = net_harness().await;
    let conn = connect_crm(&h, "at-1", Some("rt-1"), Some(60)).await;
    h.clock.advance(chrono::Duration::minutes(5));
    new_token(&h);
    net.hold_refreshes();
    let key = conn.key();
    let mut call = Box::pin(h.san.get_connection("dev", &key, GetOptions::default()));
    tokio::select! {
        r = &mut call => panic!("the call must wait at the gate: {r:?}"),
        () = net.entered() => {}
    }
    // The client goes away while the provider rotates the refresh token.
    drop(call);
    net.let_go(1);
    h.san.flush().await;
    let (_, creds) = stored(&h, &conn.connection_id).await;
    assert_eq!(
        creds.refresh_token(),
        Some("rt-2"),
        "the new tokens are kept"
    );
    assert_eq!(creds.bearer_token(), Some("at-2"));
}

#[tokio::test]
async fn reads_do_not_change_the_row_version() {
    let h = ready().await;
    let conn = connect_crm(&h, "at-1", Some("rt-1"), Some(3_600)).await;
    let before = h
        .store
        .get_connection("dev", "crm", &conn.connection_id)
        .await
        .unwrap()
        .unwrap();
    h.http.reply(
        "GET",
        &format!("{API}/v3/deals"),
        HttpResponse::new(200, "[]"),
    );
    let first = now(&h) + chrono::Duration::seconds(1);
    for _ in 0..3 {
        h.clock.advance(chrono::Duration::seconds(1));
        h.san
            .get_connection("dev", &conn.key(), GetOptions::default())
            .await
            .unwrap();
        h.san
            .proxy("dev", &conn.key(), ProxyRequest::get("/v3/deals"))
            .await
            .unwrap();
    }
    let after = h
        .store
        .get_connection("dev", "crm", &conn.connection_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.version, before.version, "a read is not a CAS write");
    // The first read wrote the read time. The next reads come in the same
    // minute, so they do not write it (`policy::READ_TIME_INTERVAL_MS`).
    assert_eq!(after.last_fetched_at, Some(first));
}

#[tokio::test(start_paused = true)]
async fn a_refresh_write_survives_store_errors() {
    let mut flaky = None;
    let h = harness_on(
        Registry::new(),
        |http| Arc::new(http) as Arc<dyn HttpTransport>,
        |memory| {
            let f = Arc::new(Flaky::new(memory));
            flaky = Some(f.clone());
            f as Arc<dyn Store>
        },
    );
    let flaky = flaky.unwrap();
    add_integrations(&h).await;
    let conn = connect_crm(&h, "at-1", Some("rt-1"), Some(60)).await;
    h.clock.advance(chrono::Duration::minutes(5));
    new_token(&h);
    flaky.fail_next_updates(2);
    let got = h
        .san
        .get_connection("dev", &conn.key(), GetOptions::default())
        .await
        .unwrap();
    assert_eq!(got.credentials.refresh_token(), Some("rt-2"));
    let (_, creds) = stored(&h, &conn.connection_id).await;
    assert_eq!(creds.refresh_token(), Some("rt-2"));
}

/// A refresh reads the row before the lease and again under the lease. The
/// write uses the second read, on a success and on a failure.
#[tokio::test]
async fn a_refresh_reads_the_connection_two_times() {
    let mut flaky = None;
    let h = harness_on(
        Registry::new(),
        |http| Arc::new(http) as Arc<dyn HttpTransport>,
        |memory| {
            let f = Arc::new(Flaky::new(memory));
            flaky = Some(f.clone());
            f as Arc<dyn Store>
        },
    );
    let flaky = flaky.unwrap();
    add_integrations(&h).await;
    connect_crm(&h, "at-1", Some("rt-1"), Some(60)).await;
    h.clock.advance(chrono::Duration::minutes(5));
    let within = Duration::from_secs(60);

    h.http.reply(
        "POST",
        TOKEN_URL,
        HttpResponse::json(400, &json!({"error": "invalid_grant"})),
    );
    flaky.connection_reads.store(0, Ordering::SeqCst);
    let report = h.san.refresh_due(within, 10).await.unwrap();
    assert_eq!((report.failed, report.refreshed), (1, 0));
    assert_eq!(flaky.connection_reads.load(Ordering::SeqCst), 2, "failure");

    h.clock.advance(chrono::Duration::minutes(5));
    new_token(&h);
    flaky.connection_reads.store(0, Ordering::SeqCst);
    let report = h.san.refresh_due(within, 10).await.unwrap();
    assert_eq!((report.failed, report.refreshed), (0, 1));
    assert_eq!(flaky.connection_reads.load(Ordering::SeqCst), 2, "success");
}

/// The refresh tokens that the token URL got.
fn refresh_tokens_sent(h: &Harness) -> Vec<String> {
    h.http
        .requests()
        .into_iter()
        .filter(|r| r.url == TOKEN_URL)
        .filter_map(|r| {
            url::form_urlencoded::parse(&r.body)
                .find(|(k, _)| k == "refresh_token")
                .map(|(_, v)| v.into_owned())
        })
        .collect()
}

/// The sweep opens the credentials of a page of rows. A reconnect can write
/// new ones before the turn of a row. The refresh must send the new token.
#[tokio::test]
async fn a_reconnect_after_the_sweep_read_gives_its_token_to_the_refresh() {
    let (h, net) = net_harness().await;
    connect_crm(&h, "at-a", Some("rt-a"), Some(60)).await;
    let b = connect_crm(&h, "at-b", Some("rt-b"), Some(120)).await;
    h.clock.advance(chrono::Duration::minutes(5));
    new_token(&h);
    net.hold_refreshes();
    let sweep = {
        let san = h.san.clone();
        tokio::spawn(async move { san.refresh_due(Duration::from_secs(60), 10).await })
    };
    net.entered().await;
    let mut input = import(&h, &b.connection_id);
    if let Credentials::OAuth2(c) = &mut input.credentials {
        c.expires_at = Some(now(&h) - chrono::Duration::minutes(1));
    }
    h.san.import_connection("dev", input).await.unwrap();
    net.let_go(2);
    let report = sweep.await.unwrap().unwrap();
    assert_eq!((report.refreshed, report.failed), (2, 0), "{report:?}");
    assert_eq!(refresh_tokens_sent(&h), ["rt-a", "rt-new"]);
}

/// The refresh reads the row, takes the lease and reads the row again. It
/// must not use the credentials of the first read for a new sealed text.
#[tokio::test]
async fn a_write_before_the_lease_gives_its_token_to_the_refresh() {
    let mut flaky = None;
    let h = harness_on(
        Registry::new(),
        |http| Arc::new(http) as Arc<dyn HttpTransport>,
        |memory| {
            let f = Arc::new(Flaky::new(memory));
            flaky = Some(f.clone());
            f as Arc<dyn Store>
        },
    );
    let flaky = flaky.unwrap();
    add_integrations(&h).await;
    let conn = connect_crm(&h, "at-1", Some("rt-1"), Some(60)).await;
    h.clock.advance(chrono::Duration::minutes(5));
    new_token(&h);
    let (mut row, mut creds) = stored(&h, &conn.connection_id).await;
    if let Credentials::OAuth2(c) = &mut creds {
        c.refresh_token = Some("rt-new".into());
    }
    let aad = san_mateo::crypto::aad(&["connection", "dev", "crm", &conn.connection_id]);
    row.credentials = h.keys.seal_json(&creds, &aad).unwrap();
    *flaky.write_at_lease.lock().unwrap() = Some(row);
    let report = h
        .san
        .refresh_due(Duration::from_secs(60), 10)
        .await
        .unwrap();
    assert_eq!((report.refreshed, report.failed), (1, 0), "{report:?}");
    assert_eq!(refresh_tokens_sent(&h), ["rt-new"]);
}

/// `SqliteStore` took U+0000 before issue 222. The provider has used the
/// old refresh token, so the write of the new one must not be refused.
#[tokio::test]
async fn a_refresh_of_an_old_row_with_nul_keeps_the_new_token() {
    let mut flaky = None;
    let h = harness_on(
        Registry::new(),
        |http| Arc::new(http) as Arc<dyn HttpTransport>,
        |memory| {
            let f = Arc::new(Flaky::new(memory));
            flaky = Some(f.clone());
            f as Arc<dyn Store>
        },
    );
    let flaky = flaky.unwrap();
    add_integrations(&h).await;
    let conn = connect_crm(&h, "at-1", Some("rt-1"), Some(60)).await;
    h.clock.advance(chrono::Duration::minutes(5));
    new_token(&h);
    flaky.old_nul.store(true, Ordering::SeqCst);
    h.san
        .get_connection("dev", &conn.key(), GetOptions::default())
        .await
        .unwrap();
    let (row, creds) = stored(&h, &conn.connection_id).await;
    assert_eq!(creds.refresh_token(), Some("rt-2"));
    assert_eq!(row.metadata, json!({"note": "a\u{fffd}"}));
}

// ----------------------------------------------------- M4: sweep starvation

#[tokio::test]
async fn the_sweep_reaches_due_rows_after_skipped_ones() {
    let h = ready().await;
    // Two tokens with no refresh token expire first.
    let a = connect_crm(&h, "at-a", None, Some(60)).await;
    let b = connect_crm(&h, "at-b", None, Some(120)).await;
    as_old_row(&h, &a.connection_id).await;
    as_old_row(&h, &b.connection_id).await;
    let c = connect_crm(&h, "at-c", Some("rt-c"), Some(600)).await;
    new_token(&h);
    let report = h
        .san
        .refresh_due(Duration::from_secs(30 * 60), 1)
        .await
        .unwrap();
    assert_eq!((report.refreshed, report.skipped), (1, 2), "{report:?}");
    let (_, creds) = stored(&h, &c.connection_id).await;
    assert_eq!(creds.bearer_token(), Some("at-2"));
}

/// Makes a row as the migration leaves it: `refreshable` is `true`, also
/// for a token with no refresh token.
async fn as_old_row(h: &Harness, connection_id: &str) {
    let (mut row, _) = stored(h, connection_id).await;
    row.refreshable = true;
    h.store.update_connection(&row).await.unwrap().unwrap();
}

/// The connections in the range of the sweep, now and later.
async fn in_sweep(h: &Harness) -> Vec<String> {
    h.store
        .connections_expiring_before(now(h) + chrono::Duration::days(365), None, 1_000)
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.connection_id)
        .collect()
}

#[tokio::test]
async fn the_sweep_reads_only_tokens_that_a_refresh_can_renew() {
    let h = ready().await;
    let dead = connect_crm(&h, "at-a", None, Some(60)).await;
    let live = connect_crm(&h, "at-b", Some("rt-b"), Some(600)).await;
    assert_eq!(in_sweep(&h).await, vec![live.connection_id.clone()]);
    new_token(&h);
    let report = h
        .san
        .refresh_due(Duration::from_secs(30 * 60), 100)
        .await
        .unwrap();
    assert_eq!((report.refreshed, report.skipped), (1, 0), "{report:?}");
    // The refreshed token stays in the range.
    assert_eq!(in_sweep(&h).await, vec![live.connection_id.clone()]);

    // A reconnect that gives a refresh token puts the connection back, and
    // one that gives none takes it out.
    for (refresh_token, want) in [(Some("rt-a"), true), (None, false)] {
        h.san
            .import_connection(
                "dev",
                ImportConnection {
                    connection_id: Some(dead.connection_id.clone()),
                    provider_config_key: "crm".into(),
                    credentials: Credentials::OAuth2(OAuth2Credentials {
                        access_token: Secret::new("at-c"),
                        refresh_token: refresh_token.map(Secret::new),
                        expires_at: Some(now(&h) + chrono::Duration::seconds(60)),
                        raw: json!({}),
                    }),
                    connection_config: serde_json::Map::new(),
                    metadata: serde_json::Map::new(),
                    tags: BTreeMap::new(),
                    end_user: None,
                    webhook_url_override: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(in_sweep(&h).await.contains(&dead.connection_id), want);
    }
}

#[tokio::test]
async fn the_sweep_marks_old_rows_one_time_and_at_most_100_a_tick() {
    let h = ready().await;
    for n in 0..101 {
        let c = connect_crm(&h, &format!("at-{n}"), None, Some(60 + n)).await;
        as_old_row(&h, &c.connection_id).await;
    }
    // An old row with credentials that do not open stays as it is.
    let sealed = connect_crm(&h, "at-x", None, Some(600)).await;
    as_old_row(&h, &sealed.connection_id).await;
    let (mut row, _) = stored(&h, &sealed.connection_id).await;
    row.credentials = "sm1.gone.x.y".to_owned();
    let row = h.store.update_connection(&row).await.unwrap().unwrap();

    let mut left = Vec::new();
    for _ in 0..3 {
        let report = h
            .san
            .refresh_due(Duration::from_secs(30 * 60), 100)
            .await
            .unwrap();
        assert_eq!((report.refreshed, report.failed), (0, 0), "{report:?}");
        left.push((report.skipped, in_sweep(&h).await.len()));
    }
    assert_eq!(left, vec![(102, 2), (2, 1), (1, 1)]);
    let now = h
        .store
        .get_connection("dev", "crm", &sealed.connection_id)
        .await
        .unwrap();
    assert_eq!(now, Some(row));
}

#[tokio::test]
async fn failing_rows_do_not_starve_the_sweep() {
    let (h, net) = net_harness().await;
    connect_crm(&h, "at-f1", Some("rt-f1"), Some(60)).await;
    connect_crm(&h, "at-f2", Some("rt-f2"), Some(120)).await;
    let good = connect_crm(&h, "at-g", Some("rt-g"), Some(600)).await;
    net.reject_refresh_token("rt-f1");
    net.reject_refresh_token("rt-f2");
    new_token(&h);
    for _ in 0..3 {
        h.san
            .refresh_due(Duration::from_secs(30 * 60), 1)
            .await
            .unwrap();
        // Each tick is after the cooldown of the last failure.
        h.clock.advance(chrono::Duration::seconds(31));
    }
    let (_, creds) = stored(&h, &good.connection_id).await;
    assert_eq!(
        creds.bearer_token(),
        Some("at-2"),
        "the good row is reached"
    );
}

// --------------------------------------------------- M5: short-lived tokens

#[tokio::test]
async fn a_short_token_is_not_refreshed_on_every_tick() {
    let (h, net) = net_harness().await;
    let conn = connect_crm(&h, "at-1", Some("rt-1"), Some(300)).await;
    h.http.reply(
        "POST",
        TOKEN_URL,
        token_reply("at-n", Some("rt-n"), Some(300)),
    );
    for tick in 0..10 {
        h.san
            .refresh_due(Duration::from_secs(30 * 60), 100)
            .await
            .unwrap();
        let (row, _) = stored(&h, &conn.connection_id).await;
        assert!(
            row.credentials_expires_at.unwrap() > now(&h),
            "always valid"
        );
        if tick == 1 {
            // A read does not refresh a token in the first half of its life.
            h.san
                .get_connection("dev", &conn.key(), GetOptions::default())
                .await
                .unwrap();
        }
        h.clock.advance(chrono::Duration::seconds(30));
    }
    // Ticks at 0 s to 270 s: a refresh at 0 s and one at half life (150 s).
    assert_eq!(net.refresh_calls(), 2);
}

// ------------------------------------------------ M6: forced refresh storms

#[tokio::test]
async fn concurrent_401s_share_one_refresh() {
    let (h, net) = net_harness().await;
    let key = connect_crm(&h, "at-1", Some("rt-1"), Some(3_600))
        .await
        .key();
    net.reject_access_token("at-1");
    new_token(&h);
    h.http.reply(
        "GET",
        &format!("{API}/v3/deals"),
        HttpResponse::new(200, "[]"),
    );
    net.hold_refreshes();
    let calls = {
        let san = h.san.clone();
        tokio::spawn(async move {
            let calls = (0..20).map(|_| san.proxy("dev", &key, ProxyRequest::get("/v3/deals")));
            futures::future::join_all(calls).await
        })
    };
    // All calls get a 401 while the first refresh waits at the gate.
    net.entered().await;
    net.let_go(20);
    let results = calls.await.unwrap();
    assert!(results.iter().all(|r| r.as_ref().unwrap().status == 200));
    assert_eq!(net.refresh_calls(), 1);
}

#[tokio::test]
async fn concurrent_forced_refreshes_share_one_refresh() {
    let (h, net) = net_harness().await;
    let key = connect_crm(&h, "at-1", Some("rt-1"), Some(3_600))
        .await
        .key();
    new_token(&h);
    let force = GetOptions {
        force_refresh: true,
        ..GetOptions::default()
    };
    let calls = (0..10).map(|_| h.san.get_connection("dev", &key, force));
    let results = futures::future::join_all(calls).await;
    assert!(
        results
            .iter()
            .all(|r| r.as_ref().unwrap().credentials.bearer_token() == Some("at-2"))
    );
    assert_eq!(net.refresh_calls(), 1);
}

#[tokio::test]
async fn a_401_respects_cooldown_and_exhaustion() {
    let (h, net) = net_harness().await;
    let conn = connect_crm(&h, "at-1", Some("rt-1"), Some(3_600)).await;
    let key = conn.key();
    net.reject_access_token("at-1");
    net.reject_refresh_token("rt-1");
    let deals = || h.san.proxy("dev", &key, ProxyRequest::get("/v3/deals"));
    assert_eq!(deals().await.unwrap().status, 401);
    assert_eq!(net.refresh_calls(), 1);
    // In the cooldown, a 401 does not call the provider.
    assert_eq!(deals().await.unwrap().status, 401);
    assert_eq!(net.refresh_calls(), 1);
    // An exhausted connection does not refresh on a 401.
    let (mut row, _) = stored(&h, &conn.connection_id).await;
    row.refresh_exhausted = true;
    h.store.update_connection(&row).await.unwrap().unwrap();
    h.clock.advance(chrono::Duration::minutes(5));
    assert_eq!(deals().await.unwrap().status, 401);
    assert_eq!(net.refresh_calls(), 1);
    h.san.flush().await;
    assert_eq!(failed_refresh_hooks(&h), 1);
}

// ---------------------------------------- L12: a valid token survives errors

#[tokio::test]
async fn a_failed_refresh_keeps_a_token_that_is_still_valid() {
    let h = ready().await;
    let conn = connect_crm(&h, "at-1", Some("rt-1"), Some(3_600)).await;
    let key = conn.key();
    // 10 minutes remain: inside the 15 minute buffer.
    h.clock.advance(chrono::Duration::minutes(50));
    h.http.reply("POST", TOKEN_URL, HttpResponse::new(503, ""));
    let got = h
        .san
        .get_connection("dev", &key, GetOptions::default())
        .await
        .unwrap();
    assert_eq!(got.credentials.bearer_token(), Some("at-1"));
    let (row, _) = stored(&h, &conn.connection_id).await;
    assert_eq!(
        row.last_refresh_failure,
        Some(now(&h)),
        "the failure counts"
    );
    // In the cooldown, the valid token comes back with no provider call.
    let calls = h.http.requests_to(TOKEN_URL).len();
    let got = h
        .san
        .get_connection("dev", &key, GetOptions::default())
        .await
        .unwrap();
    assert_eq!(got.credentials.bearer_token(), Some("at-1"));
    assert_eq!(h.http.requests_to(TOKEN_URL).len(), calls);
    // A forced refresh and the sweep report the failure.
    let forced = h
        .san
        .get_connection(
            "dev",
            &key,
            GetOptions {
                force_refresh: true,
                ..GetOptions::default()
            },
        )
        .await;
    assert!(matches!(forced, Err(Error::Provider { .. })), "{forced:?}");
    h.clock.advance(chrono::Duration::seconds(31));
    let report = h
        .san
        .refresh_due(Duration::from_secs(30 * 60), 100)
        .await
        .unwrap();
    assert_eq!(report.failed, 1);
    // An expired token gives the error.
    h.clock.advance(chrono::Duration::minutes(11));
    assert!(
        h.san
            .get_connection("dev", &key, GetOptions::default())
            .await
            .is_err()
    );
}

// ------------------------------------------------ equal held calls (#157)

const NOTES: &str = "https://api.crm.example.com/v3/notes";

/// A harness on a [`Flaky`] store, and the token of a grant that holds
/// each write.
async fn approval_harness() -> (Harness, Arc<Flaky>, Secret) {
    flaky_harness(ApprovalMode::Writes).await
}

/// A harness on a [`Flaky`] store, and the token of a write grant.
async fn flaky_harness(approval: ApprovalMode) -> (Harness, Arc<Flaky>, Secret) {
    let mut flaky = None;
    let h = harness_on(
        Registry::new(),
        |http| Arc::new(http) as Arc<dyn HttpTransport>,
        |memory| {
            let f = Arc::new(Flaky::new(memory));
            flaky = Some(f.clone());
            f as Arc<dyn Store>
        },
    );
    add_integrations(&h).await;
    connect_crm(&h, "at-1", None, None).await;
    h.http
        .reply("POST", NOTES, HttpResponse::json(201, &json!({"id": 1})));
    let created = h
        .san
        .create_grant("dev", write_grant(approval))
        .await
        .unwrap();
    (h, flaky.unwrap(), created.token)
}

/// The rights of a write grant for one day.
fn write_grant(approval: ApprovalMode) -> GrantSpec {
    GrantSpec {
        display_name: "agent".to_owned(),
        end_user_id: "user-1".to_owned(),
        integrations: vec![GrantIntegration::new("crm", true)],
        expires_in_ms: 86_400_000,
        max_uses: None,
        require_purpose: false,
        approval,
        require_dpop: false,
        dpop_jkt: None,
    }
}

/// Starts one write through the grant. Each call of it is the same call.
fn send_note(h: &Harness, token: &Secret) -> tokio::task::JoinHandle<Result<ProxyResponse>> {
    let caller = GrantCaller::new(h.san.clone(), token.clone());
    tokio::spawn(async move {
        caller
            .call("crm", ProxyRequest::new("POST", "/v3/notes"))
            .await
    })
}

fn pending_id(result: Result<ProxyResponse>) -> Uuid {
    match result {
        Err(Error::ApprovalPending(ticket)) => ticket.id,
        other => panic!("not held: {other:?}"),
    }
}

#[tokio::test]
async fn equal_held_calls_at_once_share_one_approval() {
    let (h, flaky, token) = approval_harness().await;
    flaky.hold_next_lookups(2);
    let (a, b) = (send_note(&h, &token), send_note(&h, &token));
    // Both calls read that no request exists. Then both go on.
    flaky.holds(2).await;
    flaky.go.add_permits(2);
    let (a, b) = (pending_id(a.await.unwrap()), pending_id(b.await.unwrap()));
    assert_eq!(a, b, "one person sees one request");
    let listed = h.san.list_grant_approvals("dev", None, 10).await.unwrap();
    assert_eq!(listed.len(), 1);

    // The approval lets the call through, once.
    h.san.decide_grant_approval("dev", a, true).await.unwrap();
    assert_eq!(send_note(&h, &token).await.unwrap().unwrap().status, 201);
    assert_ne!(pending_id(send_note(&h, &token).await.unwrap()), a);
    assert_eq!(h.http.requests_to(NOTES).len(), 1);
}

#[tokio::test]
async fn a_late_call_obeys_the_decision_on_its_equal_call() {
    for approve in [true, false] {
        let (h, flaky, token) = approval_harness().await;
        flaky.hold_next_lookups(1);
        let late = send_note(&h, &token);
        flaky.holds(1).await;
        // A person decides the equal call before the late call goes on.
        let id = pending_id(send_note(&h, &token).await.unwrap());
        h.san
            .decide_grant_approval("dev", id, approve)
            .await
            .unwrap();
        flaky.go.add_permits(1);
        let got = late.await.unwrap();
        if approve {
            assert_eq!(got.unwrap().status, 201);
        } else {
            assert!(
                matches!(got, Err(Error::GrantRefused(policy::GRANT_APPROVAL_DENIED))),
                "{got:?}"
            );
        }
        let listed = h.san.list_grant_approvals("dev", None, 10).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(h.http.requests_to(NOTES).len(), usize::from(approve));
    }
}

#[tokio::test]
async fn equal_calls_that_race_for_one_approval_send_one_call() {
    let (h, flaky, token) = approval_harness().await;
    let id = pending_id(send_note(&h, &token).await.unwrap());
    h.san.decide_grant_approval("dev", id, true).await.unwrap();
    flaky.hold_next_lookups(3);
    let calls = [(); 3].map(|()| send_note(&h, &token));
    flaky.holds(3).await;
    flaky.go.add_permits(3);
    let mut sent = 0;
    let mut waiting = Vec::new();
    for call in calls {
        match call.await.unwrap() {
            Ok(_) => sent += 1,
            held => waiting.push(pending_id(held)),
        }
    }
    assert_eq!(sent, 1);
    assert_eq!(waiting.len(), 2);
    assert_eq!(waiting[0], waiting[1], "the losers share the new request");
    assert_ne!(waiting[0], id);
    assert_eq!(h.http.requests_to(NOTES).len(), 1);
}

// ---------------------------------- a hang-up during the log write (#190)

/// The caller goes away while the store writes the entry of its call. The
/// log has one entry, with the facts of the call. A second write of the
/// entry would give two rows here, and a false warning on a database.
#[tokio::test]
async fn a_caller_that_goes_away_during_the_log_write_leaves_one_entry() {
    let sent = ProxyRequest::new("POST", "/v3/notes");
    let refused = ProxyRequest::new("POST", "/v3/../notes");
    let mut bad = sent.clone();
    bad.purpose.goal = Some("a\u{7}".to_owned());
    for (request, status, verdict) in [
        (sent, Some(201), policy::GRANT_ALLOW),
        (refused, None, policy::GRANT_PATH),
        (bad, None, policy::GRANT_INVALID_REQUEST),
    ] {
        let (h, flaky, token) = flaky_harness(ApprovalMode::None).await;
        flaky.hold_entries.store(true, Ordering::SeqCst);
        let caller = GrantCaller::new(h.san.clone(), token.clone());
        tokio::select! {
            r = caller.call("crm", request) => panic!("the call did not wait for its entry: {r:?}"),
            () = flaky.holds(1) => {}
        }
        flaky.go.add_permits(10);
        h.san.flush().await;

        let grant = h.san.grant_by_token(token.expose()).await.unwrap();
        let calls = h.san.grant_calls("dev", grant.id, 10).await.unwrap();
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!((calls[0].status, calls[0].verdict), (status, verdict));
    }
}

/// The caller goes away just after a retry used the last call of the grant.
/// The receivers of the revocation signals still learn that the grant ended.
#[tokio::test]
async fn a_caller_that_goes_away_during_the_charge_of_a_retry_keeps_the_signal() {
    const RP: &str = "https://rp.example.com/ssf/push";
    let pem = include_str!("data/test-only-rsa-pkcs8.pem");
    let mut dev = EnvironmentConfig::new("dev", SECRET);
    let mut signals = SignalTransmitter::new(pem, "ssf-1");
    signals.streams = vec![SignalStream::new(RP)];
    dev.signal_transmitter = Some(signals);
    let http = MemoryTransport::new();
    http.reply("POST", RP, HttpResponse::new(202, ""));
    http.reply("GET", NOTES, HttpResponse::new(429, ""));
    let (clock, store) = (
        Arc::new(ManualClock::new(start())),
        Arc::new(MemoryStore::new()),
    );
    let flaky = Arc::new(Flaky::new(store.clone()));
    let san = SanMateo::builder()
        .server_url(SERVER)
        .environment(dev)
        .catalog(Catalog::from_yaml_str(CATALOG).unwrap())
        .store(flaky.clone())
        .key_ring(keys())
        .transport(Arc::new(http.clone()))
        .clock(clock.clone())
        .entropy(Arc::new(SeqEntropy::default()))
        .build()
        .unwrap();
    let h = Harness {
        san,
        http,
        clock,
        store,
        keys: keys(),
    };
    add_integrations(&h).await;
    connect_crm(&h, "at-1", None, None).await;
    let spec = GrantSpec {
        max_uses: Some(2),
        ..write_grant(ApprovalMode::None)
    };
    let token = h.san.create_grant("dev", spec).await.unwrap().token;

    flaky.hold_charges.store(true, Ordering::SeqCst);
    let mut request = ProxyRequest::get("/v3/notes");
    request.retries = 3;
    tokio::select! {
        r = h.san.grant_proxy(token.expose(), "crm", request) => panic!("no retry: {r:?}"),
        () = async {
            // The charge of the first send, then the one of the retry.
            flaky.holds(1).await;
            flaky.go.add_permits(1);
            flaky.holds(1).await;
        } => {}
    }
    assert!(h.http.requests_to(RP).is_empty(), "the retry is still held");
    flaky.go.add_permits(1);
    h.san.flush().await;

    assert_eq!(h.http.requests_to(RP).len(), 1);
    assert_eq!(h.http.requests_to(NOTES).len(), 1, "no retry goes out");
}

/// A caller that goes away does not hide a call that the REST route cannot
/// read.
#[tokio::test]
async fn a_caller_that_goes_away_leaves_the_entry_of_a_call_that_nobody_can_read() {
    let (h, flaky, token) = flaky_harness(ApprovalMode::None).await;
    flaky.hold_entries.store(true, Ordering::SeqCst);
    let call = GrantCall::Tool { name: "write-note" };
    let purpose = CallPurpose::default();
    tokio::select! {
        r = h.san.log_invalid_grant_call(token.expose(), "crm", &call, purpose) => {
            panic!("no wait for the entry: {r:?}")
        }
        () = flaky.holds(1) => {}
    }
    flaky.go.add_permits(10);
    h.san.flush().await;

    let grant = h.san.grant_by_token(token.expose()).await.unwrap();
    let calls = h.san.grant_calls("dev", grant.id, 10).await.unwrap();
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert_eq!(calls[0].verdict, policy::GRANT_INVALID_REQUEST);
}
