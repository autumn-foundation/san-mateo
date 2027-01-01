//! A test suite that each [`Store`] must pass.
//!
//! Each test uses a new environment id and new UUIDs, so tests can share
//! one database. Times are whole seconds, so a store can keep microseconds.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::missing_panics_doc,
    clippy::many_single_char_names,
    clippy::too_many_lines,
    missing_docs
)]

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::Arc;

use chrono::{DateTime, Duration, TimeZone, Utc};
use serde_json::json;
use uuid::Uuid;

use super::{
    ApiKeyRow, ApprovalMode, ApprovalState, ConnectSessionRow, ConnectionFilter, ConnectionRow,
    EnvironmentStateRow, GrantActor, GrantApprovalRow, GrantCallRow, GrantCharge, GrantIntegration,
    GrantRow, IntegrationRow, McpAuthDecision, McpAuthRequestRow, McpRefreshFamilyRow,
    McpRefreshRotation, OAuthSessionRow, RateCharge, RateWindow, RecordWrite, SealedChange,
    SealedColumn, SealedValue, Store, SyncCounts, SyncStateRow, SyncStatus,
};
use crate::error::Error;
use crate::model::{ConnectionKey, EndUser, IntegrationDefaults, Organization};
use crate::records::{Change, Cursor, LastAction, RecordQuery};

/// Runs every test. `make` gives a store for each test.
pub async fn run_all<F, Fut>(make: F)
where
    F: Fn() -> Fut,
    Fut: Future<Output = Arc<dyn Store>>,
{
    integrations_crud(make().await).await;
    integration_conflict(make().await).await;
    connection_upsert_and_get(make().await).await;
    connection_compare_and_set(make().await).await;
    connection_touch_keeps_the_version(make().await).await;
    connection_writes_keep_the_read_time(make().await).await;
    connection_list_filters(make().await).await;
    connection_list_of_an_environment_orders_ties_by_id(make().await).await;
    connection_list_of_an_end_user_orders_ties_by_id(make().await).await;
    connection_keys_match_the_list(make().await).await;
    connections_by_id(make().await).await;
    connection_list_by_config_value(make().await).await;
    connection_list_by_config_value_edges(make().await).await;
    connection_delete_cascades(make().await).await;
    integration_delete_cascades(make().await).await;
    expiring_connections(make().await).await;
    expiring_connections_page_with_a_cursor(make().await).await;
    expiring_connections_match_a_check_of_each_row(make().await).await;
    leases(make().await).await;
    connect_sessions(make().await).await;
    oauth_sessions_are_single_use(make().await).await;
    purge_expired(make().await).await;
    record_upsert_classes(make().await).await;
    record_deletes(make().await).await;
    record_batch_mixes_all_classes(make().await).await;
    record_batch_repeats_an_id(make().await).await;
    record_listing(make().await).await;
    record_pages_start_after_the_cursor(make().await).await;
    record_filters_stay_in_the_connection(make().await).await;
    record_times_only_go_up(make().await).await;
    writes_for_an_unknown_connection_fail(make().await).await;
    sync_states(make().await).await;
    integration_sync_states(make().await).await;
    sync_pause_is_its_own_write(make().await).await;
    sync_pause_of_many_states(make().await).await;
    sync_frequency_and_checkpoint_are_their_own_writes(make().await).await;
    record_prune_keeps_metadata_and_a_save_restores_data(make().await).await;
    record_prune_tells_if_more_remain(make().await).await;
    api_keys(make().await).await;
    api_key_expiry(make().await).await;
    mcp_auth_requests(make().await).await;
    mcp_auth_codes_are_single_use(make().await).await;
    mcp_auth_purge(make().await).await;
    mcp_refresh_rotation(make().await).await;
    mcp_refresh_reuse_revokes_the_family(make().await).await;
    mcp_refresh_rotation_checks_reuse_first(make().await).await;
    mcp_refresh_revoke_and_purge(make().await).await;
    assertion_uses(make().await).await;
    grants(make().await).await;
    grants_by_id(make().await).await;
    end_user_grants_are_a_part_of_the_list(make().await).await;
    grant_charges_are_all_or_nothing(make().await).await;
    grant_rate_windows(make().await).await;
    grant_calls(make().await).await;
    environment_grant_calls_page_in_order(make().await).await;
    grant_purpose_round_trips(make().await).await;
    grant_dpop_binds_once(make().await).await;
    a_grant_with_no_integration_round_trips(make().await).await;
    dpop_keys_round_trip(make().await).await;
    grant_actor_round_trips(make().await).await;
    grant_approval_mode_round_trips(make().await).await;
    grant_approvals(make().await).await;
    grant_approval_park_reads_the_decision(make().await).await;
    grant_approval_equal_calls_share_one_request(make().await).await;
    environment_state(make().await).await;
    record_purge_removes_one_model(make().await).await;
    environments_are_isolated(make().await).await;
    sealed_values(make().await).await;
    writes_refuse_nul_text(make().await).await;
    a_lookup_with_nul_finds_nothing(make().await).await;
}

fn env() -> String {
    format!("env-{}", Uuid::new_v4().simple())
}

/// Returns a far-future instant in a window of 100,000 seconds that is
/// almost always new for each call.
///
/// A test that reads rows of all environments in a time range uses it. The
/// rows of earlier runs on the same database are then not in its range.
/// The maximum is below 2^53 microseconds: a store can keep the instant as
/// microseconds in a 2^53 integer.
fn far_window() -> DateTime<Utc> {
    let slot = i64::try_from(Uuid::new_v4().as_u128() % 40_000).unwrap();
    Utc.timestamp_opt(4_200_000_000 + slot * 100_000, 0)
        .unwrap()
}

fn t(secs: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(1_700_000_000 + secs, 0).unwrap()
}

fn integration(env: &str, key: &str) -> IntegrationRow {
    IntegrationRow {
        environment: env.to_owned(),
        unique_key: key.to_owned(),
        provider: "github".to_owned(),
        display_name: Some("GitHub".to_owned()),
        client_id: Some("cid".to_owned()),
        client_secret: Some("sm1.k.sealed".to_owned()),
        scopes: vec!["repo".to_owned(), "user".to_owned()],
        custom: BTreeMap::from([("a".to_owned(), "b".to_owned())]),
        webhook_secret: Some("sm1.k.wh".to_owned()),
        allow_unverified_webhooks: false,
        created_at: t(0),
        updated_at: t(0),
    }
}

fn connection(env: &str, key: &str, id: &str) -> ConnectionRow {
    ConnectionRow {
        id: Uuid::new_v4(),
        environment: env.to_owned(),
        provider_config_key: key.to_owned(),
        connection_id: id.to_owned(),
        provider: "github".to_owned(),
        credentials: "sm1.k.creds".to_owned(),
        credentials_expires_at: Some(t(3_600)),
        connection_config: json!({"subdomain": "acme"}),
        metadata: json!({}),
        tags: BTreeMap::from([("team".to_owned(), "a".to_owned())]),
        end_user: Some(EndUser {
            id: "u1".to_owned(),
            email: Some("u1@example.com".to_owned()),
            display_name: None,
            tags: BTreeMap::new(),
            organization: Some(Organization {
                id: "o1".to_owned(),
                display_name: None,
            }),
        }),
        webhook_url_override: None,
        created_at: t(0),
        updated_at: t(0),
        last_fetched_at: None,
        last_refresh_success: None,
        last_refresh_failure: None,
        refresh_attempts: 0,
        refresh_exhausted: false,
        version: 0,
        refreshable: true,
    }
}

pub async fn integrations_crud(s: Arc<dyn Store>) {
    let e = env();
    assert_eq!(s.get_integration(&e, "gh").await.unwrap(), None);
    s.insert_integration(integration(&e, "gh")).await.unwrap();
    s.insert_integration(integration(&e, "a-first"))
        .await
        .unwrap();
    assert_eq!(
        s.get_integration(&e, "gh").await.unwrap(),
        Some(integration(&e, "gh"))
    );
    let keys: Vec<String> = s
        .list_integrations(&e)
        .await
        .unwrap()
        .into_iter()
        .map(|i| i.unique_key)
        .collect();
    assert_eq!(keys, vec!["a-first", "gh"]);
    let mut changed = integration(&e, "gh");
    changed.scopes = vec!["read".to_owned()];
    changed.client_secret = None;
    changed.webhook_secret = None;
    changed.allow_unverified_webhooks = true;
    changed.updated_at = t(5);
    assert!(s.update_integration(changed.clone()).await.unwrap());
    assert_eq!(s.get_integration(&e, "gh").await.unwrap(), Some(changed));
    assert!(!s.update_integration(integration(&e, "nope")).await.unwrap());
    assert!(s.delete_integration(&e, "gh").await.unwrap());
    assert!(!s.delete_integration(&e, "gh").await.unwrap());
    assert_eq!(s.get_integration(&e, "gh").await.unwrap(), None);
}

pub async fn integration_conflict(s: Arc<dyn Store>) {
    let e = env();
    s.insert_integration(integration(&e, "gh")).await.unwrap();
    let err = s
        .insert_integration(integration(&e, "gh"))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Conflict(_)), "{err:?}");
}

pub async fn connection_upsert_and_get(s: Arc<dyn Store>) {
    let e = env();
    let first = connection(&e, "gh", "c1");
    let up = s.upsert_connection(first.clone()).await.unwrap();
    assert!(up.created);
    assert_eq!(up.row, first);
    assert_eq!(
        s.get_connection(&e, "gh", "c1").await.unwrap(),
        Some(first.clone())
    );
    assert_eq!(s.get_connection(&e, "gh", "c2").await.unwrap(), None);
    assert_eq!(s.get_connection(&e, "other", "c1").await.unwrap(), None);

    let mut again = connection(&e, "gh", "c1");
    "sm1.k.new".clone_into(&mut again.credentials);
    again.created_at = t(100);
    again.updated_at = t(100);
    let up = s.upsert_connection(again).await.unwrap();
    assert!(!up.created);
    assert_eq!(up.row.id, first.id);
    assert_eq!(up.row.created_at, first.created_at);
    assert_eq!(up.row.updated_at, t(100));
    assert_eq!(up.row.credentials, "sm1.k.new");
    assert_eq!(up.row.version, 1);
    assert_eq!(
        s.get_connection(&e, "gh", "c1").await.unwrap(),
        Some(up.row)
    );
}

pub async fn connection_compare_and_set(s: Arc<dyn Store>) {
    let e = env();
    let row = s
        .upsert_connection(connection(&e, "gh", "c1"))
        .await
        .unwrap()
        .row;
    let mut w1 = row.clone();
    "sm1.k.w1".clone_into(&mut w1.credentials);
    w1.refresh_attempts = 2;
    w1.last_refresh_failure = Some(t(9));
    let stored = s.update_connection(&w1).await.unwrap().unwrap();
    assert_eq!(stored.version, row.version + 1);
    assert_eq!(stored.credentials, "sm1.k.w1");
    // A second writer with the old version loses.
    let mut w2 = row.clone();
    "sm1.k.w2".clone_into(&mut w2.credentials);
    assert_eq!(s.update_connection(&w2).await.unwrap(), None);
    let now = s.get_connection(&e, "gh", "c1").await.unwrap().unwrap();
    assert_eq!(now.credentials, "sm1.k.w1");
    assert_eq!(now.refresh_attempts, 2);
    assert_eq!(now.last_refresh_failure, Some(t(9)));
    // A write to a missing row gives `None`.
    let mut gone = connection(&e, "gh", "zz");
    gone.version = 0;
    assert_eq!(s.update_connection(&gone).await.unwrap(), None);
}

pub async fn connection_touch_keeps_the_version(s: Arc<dyn Store>) {
    let e = env();
    let row = s
        .upsert_connection(connection(&e, "gh", "c1"))
        .await
        .unwrap()
        .row;
    s.touch_connection(row.id, t(50)).await.unwrap();
    let touched = s.get_connection(&e, "gh", "c1").await.unwrap().unwrap();
    assert_eq!(touched.last_fetched_at, Some(t(50)));
    assert_eq!(touched.version, row.version);
    // A writer that read the row before the touch still wins.
    let mut w = row.clone();
    "sm1.k.w".clone_into(&mut w.credentials);
    assert!(s.update_connection(&w).await.unwrap().is_some());
    // A touch of a missing row is not an error.
    s.touch_connection(Uuid::new_v4(), t(51)).await.unwrap();
}

/// Only a touch changes the read time of a stored connection. A replace (a
/// reconnect) and a write from an older read keep it.
pub async fn connection_writes_keep_the_read_time(s: Arc<dyn Store>) {
    let e = env();
    let before = s
        .upsert_connection(connection(&e, "gh", "c1"))
        .await
        .unwrap()
        .row;
    s.touch_connection(before.id, t(50)).await.unwrap();

    let up = s
        .upsert_connection(connection(&e, "gh", "c1"))
        .await
        .unwrap();
    assert!(!up.created);
    assert_eq!(up.row.last_fetched_at, Some(t(50)));

    // `up.row` holds the read time 50. A read at 60 comes before its write.
    s.touch_connection(before.id, t(60)).await.unwrap();
    let written = s.update_connection(&up.row).await.unwrap().unwrap();
    assert_eq!(written.last_fetched_at, Some(t(60)));
    let stored = s.get_connection(&e, "gh", "c1").await.unwrap().unwrap();
    assert_eq!(stored.last_fetched_at, Some(t(60)));
}

pub async fn connection_list_filters(s: Arc<dyn Store>) {
    let e = env();
    let mut a = connection(&e, "gh", "c1");
    a.created_at = t(1);
    let mut b = connection(&e, "gh", "c2");
    b.created_at = t(2);
    b.end_user = None;
    let mut c = connection(&e, "slack", "c3");
    c.created_at = t(3);
    for r in [c.clone(), a.clone(), b.clone()] {
        s.upsert_connection(r).await.unwrap();
    }
    let ids = |rows: Vec<ConnectionRow>| {
        rows.into_iter()
            .map(|r| r.connection_id)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        ids(s
            .list_connections(&e, &ConnectionFilter::default())
            .await
            .unwrap()),
        vec!["c1", "c2", "c3"]
    );
    let by_key = ConnectionFilter {
        provider_config_key: Some("gh".to_owned()),
        ..ConnectionFilter::default()
    };
    assert_eq!(
        ids(s.list_connections(&e, &by_key).await.unwrap()),
        vec!["c1", "c2"]
    );
    let by_user = ConnectionFilter {
        end_user_id: Some("u1".to_owned()),
        ..ConnectionFilter::default()
    };
    assert_eq!(
        ids(s.list_connections(&e, &by_user).await.unwrap()),
        vec!["c1", "c3"]
    );
    let by_id = ConnectionFilter {
        connection_id: Some("c2".to_owned()),
        ..ConnectionFilter::default()
    };
    assert_eq!(
        ids(s.list_connections(&e, &by_id).await.unwrap()),
        vec!["c2"]
    );
}

/// The list of an end user comes in the order (`created_at`, `id`).
///
/// With and without an integration, it has only the rows of that end user
/// in that environment. Rows with the same time come in id order. A row
/// with no end user or with another end user is not in the list.
pub async fn connection_list_of_an_end_user_orders_ties_by_id(s: Arc<dyn Store>) {
    let e = env();
    let other = env();
    let user = |id: &str| EndUser {
        id: id.to_owned(),
        ..EndUser::default()
    };
    let mut all = Vec::new();
    for (n, key) in ["gh", "slack", "gh", "jira", "gh", "slack", "gh", "gh"]
        .iter()
        .enumerate()
    {
        let mut r = connection(&e, key, &format!("c{n}"));
        // Rows at t(5) and at t(9), in a mixed order.
        r.created_at = if n % 3 == 0 { t(9) } else { t(5) };
        r.end_user = match n {
            3 => None,
            5 => Some(user("u2")),
            _ => Some(user("u1")),
        };
        all.push(r);
    }
    let mut x = connection(&other, "gh", "c0");
    x.created_at = t(5);
    x.end_user = Some(user("u1"));
    all.push(x);
    for r in all.iter().rev() {
        s.upsert_connection(r.clone()).await.unwrap();
    }
    for key in [None, Some("gh"), Some("slack"), Some("none")] {
        let mut want: Vec<_> = all
            .iter()
            .filter(|r| r.environment == e)
            .filter(|r| r.end_user.as_ref().is_some_and(|u| u.id == "u1"))
            .filter(|r| key.is_none_or(|k| r.provider_config_key == k))
            .map(|r| (r.created_at, r.id))
            .collect();
        want.sort();
        let filter = ConnectionFilter {
            provider_config_key: key.map(str::to_owned),
            end_user_id: Some("u1".to_owned()),
            ..ConnectionFilter::default()
        };
        let got: Vec<_> = s
            .list_connections(&e, &filter)
            .await
            .unwrap()
            .into_iter()
            .map(|r| (r.created_at, r.id))
            .collect();
        assert_eq!(got, want, "{key:?}");
    }
    // An end user with no connection: an empty list.
    let filter = ConnectionFilter {
        end_user_id: Some("nobody".to_owned()),
        ..ConnectionFilter::default()
    };
    assert!(s.list_connections(&e, &filter).await.unwrap().is_empty());
}

/// The list of an environment with no filter comes in the order
/// (`created_at`, `id`). Rows with the same time come in id order, for
/// each integration, and the list has no row of another environment.
pub async fn connection_list_of_an_environment_orders_ties_by_id(s: Arc<dyn Store>) {
    let e = env();
    let other = env();
    let mut want = Vec::new();
    for (n, key) in ["gh", "slack", "gh", "jira", "slack", "gh"]
        .iter()
        .enumerate()
    {
        let mut r = connection(&e, key, &format!("c{n}"));
        // Three rows at t(5) and three at t(9).
        r.created_at = if n % 2 == 0 { t(5) } else { t(9) };
        if n == 3 {
            r.end_user = None;
        }
        want.push((r.created_at, r.id));
        s.upsert_connection(r).await.unwrap();
    }
    let mut x = connection(&other, "gh", "c0");
    x.created_at = t(5);
    s.upsert_connection(x).await.unwrap();
    want.sort();
    let got: Vec<_> = s
        .list_connections(&e, &ConnectionFilter::default())
        .await
        .unwrap()
        .into_iter()
        .map(|r| (r.created_at, r.id))
        .collect();
    assert_eq!(got, want);
    // No rows: an empty list.
    assert!(
        s.list_connections(&env(), &ConnectionFilter::default())
            .await
            .unwrap()
            .is_empty()
    );
}

/// `list_connection_keys` gives the id and the connection id of each row
/// of `list_connections` for the integration, in the same order. Ties of
/// the creation time sort by id.
pub async fn connection_keys_match_the_list(s: Arc<dyn Store>) {
    let e = env();
    let other = env();
    for (n, key) in ["gh", "slack", "gh", "gh", "slack", "gh", "gh"]
        .iter()
        .enumerate()
    {
        let mut r = connection(&e, key, &format!("c{n}"));
        // Rows at t(5) and at t(9), so that some creation times are equal.
        r.created_at = if n % 3 == 0 { t(9) } else { t(5) };
        if n == 2 {
            r.end_user = None;
        }
        s.upsert_connection(r).await.unwrap();
    }
    let mut x = connection(&other, "gh", "c0");
    x.created_at = t(5);
    s.upsert_connection(x).await.unwrap();
    let list = async |env: &str, key: &str| -> Vec<(Uuid, String)> {
        let filter = ConnectionFilter {
            provider_config_key: Some(key.to_owned()),
            ..ConnectionFilter::default()
        };
        s.list_connections(env, &filter)
            .await
            .unwrap()
            .into_iter()
            .map(|r| (r.id, r.connection_id))
            .collect()
    };
    for (env, key, count) in [(&e, "gh", 5), (&e, "slack", 2), (&other, "gh", 1)] {
        let got = s.list_connection_keys(env, key).await.unwrap();
        assert_eq!(got.len(), count, "{key}");
        assert_eq!(got, list(env, key).await, "{key}");
    }
    // A replace keeps the id and the place in the list.
    let mut r = connection(&e, "gh", "c3");
    r.created_at = t(1);
    s.upsert_connection(r).await.unwrap();
    assert_eq!(
        s.list_connection_keys(&e, "gh").await.unwrap(),
        list(&e, "gh").await
    );
    // A deleted connection is not in the list.
    assert!(s.delete_connection(&e, "gh", "c2").await.unwrap().is_some());
    let got = s.list_connection_keys(&e, "gh").await.unwrap();
    assert_eq!(got.len(), 4);
    assert!(got.iter().all(|(_, cid)| cid != "c2"));
    assert_eq!(got, list(&e, "gh").await);
    // No match gives an empty list.
    assert!(s.list_connection_keys(&e, "nope").await.unwrap().is_empty());
    assert!(
        s.list_connection_keys(&env(), "gh")
            .await
            .unwrap()
            .is_empty()
    );
}

/// `get_connections` gives the full row of each id in the environment, as
/// `get_connection` does, and no row for an id of another environment or an
/// unknown id.
pub async fn connections_by_id(s: Arc<dyn Store>) {
    let e = env();
    let other = env();
    let a = s
        .upsert_connection(connection(&e, "gh", "c1"))
        .await
        .unwrap()
        .row;
    let mut b = connection(&e, "slack", "c2");
    b.end_user = None;
    let b = s.upsert_connection(b).await.unwrap().row;
    let c = s
        .upsert_connection(connection(&e, "gh", "c3"))
        .await
        .unwrap()
        .row;
    let x = s
        .upsert_connection(connection(&other, "gh", "c1"))
        .await
        .unwrap()
        .row;
    let sorted = |mut rows: Vec<ConnectionRow>| {
        rows.sort_by_key(|r| r.id);
        rows
    };
    // Each row is the row of `get_connection`.
    let got = sorted(s.get_connections(&e, &[c.id, a.id, b.id]).await.unwrap());
    let mut want = Vec::new();
    for r in [&a, &b, &c] {
        want.push(
            s.get_connection(&e, &r.provider_config_key, &r.connection_id)
                .await
                .unwrap()
                .unwrap(),
        );
    }
    assert_eq!(got, sorted(want));
    // Another environment, an unknown id: no row. A repeated id: one row.
    let got = s
        .get_connections(&e, &[a.id, x.id, Uuid::new_v4(), a.id])
        .await
        .unwrap();
    assert_eq!(got.iter().map(|r| r.id).collect::<Vec<_>>(), vec![a.id]);
    let got = s.get_connections(&other, &[a.id, x.id]).await.unwrap();
    assert_eq!(got.iter().map(|r| r.id).collect::<Vec<_>>(), vec![x.id]);
    // No ids: no rows.
    assert!(s.get_connections(&e, &[]).await.unwrap().is_empty());
    // A deleted connection has no row.
    assert!(s.delete_connection(&e, "gh", "c3").await.unwrap().is_some());
    let got = sorted(s.get_connections(&e, &[a.id, c.id]).await.unwrap());
    assert_eq!(got.iter().map(|r| r.id).collect::<Vec<_>>(), vec![a.id]);
}

pub async fn connection_list_by_config_value(s: Arc<dyn Store>) {
    let e = env();
    let mut a = connection(&e, "slack", "c1");
    a.created_at = t(1);
    a.connection_config = json!({"team.id": "T1", "installation_id": 42, "x": {"y": "T1"}});
    let mut b = connection(&e, "slack", "c2");
    b.created_at = t(2);
    b.connection_config = json!({"team.id": "T2", "installation_id": "42"});
    let mut c = connection(&e, "other", "c3");
    c.created_at = t(3);
    c.connection_config = json!({"team.id": "T1"});
    for r in [a, b, c] {
        s.upsert_connection(r).await.unwrap();
    }
    let ids = |rows: Vec<ConnectionRow>| {
        rows.into_iter()
            .map(|r| r.connection_id)
            .collect::<Vec<_>>()
    };
    let by = |key: &str, value: &str, integration: Option<&str>| ConnectionFilter {
        provider_config_key: integration.map(str::to_owned),
        connection_config: Some((key.to_owned(), value.to_owned())),
        ..ConnectionFilter::default()
    };
    // A key with a dot is one key, not a path.
    assert_eq!(
        ids(s
            .list_connections(&e, &by("team.id", "T1", None))
            .await
            .unwrap()),
        vec!["c1", "c3"]
    );
    assert_eq!(
        ids(s
            .list_connections(&e, &by("team.id", "T1", Some("slack")))
            .await
            .unwrap()),
        vec!["c1"]
    );
    // A number matches its text.
    assert_eq!(
        ids(s
            .list_connections(&e, &by("installation_id", "42", None))
            .await
            .unwrap()),
        vec!["c1", "c2"]
    );
    assert!(
        s.list_connections(&e, &by("team.id", "T3", None))
            .await
            .unwrap()
            .is_empty()
    );
    // An object value never matches.
    assert!(
        s.list_connections(&e, &by("x", "T1", None))
            .await
            .unwrap()
            .is_empty()
    );
    // Quotes and SQL text in the key or the value are only data.
    assert!(
        s.list_connections(&e, &by("a'\") OR 1=1 --", "T1' OR '1'='1", None))
            .await
            .unwrap()
            .is_empty()
    );
}

/// The edge cases of the connection config lookup of webhook routing.
///
/// The value types that match and do not match, text that must be escaped,
/// and a value that an update, a replace or a delete changes. All stores
/// give the same answer. Decimal and very large numbers are not here: their
/// text is not the same in each store.
pub async fn connection_list_by_config_value_edges(s: Arc<dyn Store>) {
    let e = env();
    let odd = "a\"b\\c ü \u{1f600}";
    let configs = [
        ("c1", json!({"k": -7})),
        ("c2", json!({"k": 0})),
        ("c3", json!({"k": "042"})),
        ("c4", json!({"k": true})),
        ("c5", json!({"k": null})),
        ("c6", json!({"k": ""})),
        ("c7", json!({ "k": odd })),
        ("c8", json!({"k": [42]})),
        ("c9", json!({"other": 42})),
        ("c10", json!({"k": 42, "j": "42"})),
        ("c11", json!({})),
    ];
    let mut rows = Vec::new();
    for (n, (id, config)) in configs.into_iter().enumerate() {
        let mut r = connection(&e, "hooks", id);
        r.created_at = t(i64::try_from(n).unwrap());
        r.connection_config = config;
        rows.push(s.upsert_connection(r).await.unwrap().row);
    }
    let find = async |key: &str, value: &str| {
        let filter = ConnectionFilter {
            provider_config_key: Some("hooks".to_owned()),
            connection_config: Some((key.to_owned(), value.to_owned())),
            ..ConnectionFilter::default()
        };
        s.list_connections(&e, &filter)
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.connection_id)
            .collect::<Vec<_>>()
    };
    assert_eq!(find("k", "-7").await, vec!["c1"]);
    assert_eq!(find("k", "0").await, vec!["c2"]);
    // A string matches only the same text: "042" is not the number 42.
    assert_eq!(find("k", "042").await, vec!["c3"]);
    assert!(find("k", "42.0").await.is_empty());
    assert!(find("k", " 42").await.is_empty());
    assert_eq!(find("k", "42").await, vec!["c10"]);
    assert_eq!(find("j", "42").await, vec!["c10"]);
    // A boolean, a null and an array never match.
    assert!(find("k", "true").await.is_empty());
    assert!(find("k", "null").await.is_empty());
    assert!(find("k", "[42]").await.is_empty());
    assert_eq!(find("k", "").await, vec!["c6"]);
    assert_eq!(find("k", odd).await, vec!["c7"]);
    assert!(find("missing", "42").await.is_empty());
    // An update changes the value that matches.
    let mut changed = rows[9].clone();
    changed.connection_config = json!({"k": 43});
    s.update_connection(&changed).await.unwrap().unwrap();
    assert!(find("k", "42").await.is_empty());
    assert_eq!(find("k", "43").await, vec!["c10"]);
    // A replace by upsert changes it too.
    let mut replaced = connection(&e, "hooks", "c2");
    replaced.connection_config = json!({"k": "zero"});
    s.upsert_connection(replaced).await.unwrap();
    assert!(find("k", "0").await.is_empty());
    assert_eq!(find("k", "zero").await, vec!["c2"]);
    // A deleted connection does not match.
    assert!(
        s.delete_connection(&e, "hooks", "c1")
            .await
            .unwrap()
            .is_some()
    );
    assert!(find("k", "-7").await.is_empty());
}

/// Adds a connection in a new environment and returns its id. Records and
/// sync states need a connection.
async fn new_connection(s: &Arc<dyn Store>) -> Uuid {
    s.upsert_connection(connection(&env(), "gh", "c1"))
        .await
        .unwrap()
        .row
        .id
}

fn write(conn: Uuid, external: &str, hash: &str) -> RecordWrite {
    RecordWrite {
        id: crate::records::record_id(conn, "m", external),
        external_id: external.to_owned(),
        data: format!("sm1.k.{external}.{hash}"),
        data_hash: hash.to_owned(),
    }
}

fn sync_state(conn: Uuid, name: &str) -> SyncStateRow {
    SyncStateRow {
        connection: conn,
        sync_name: name.to_owned(),
        status: SyncStatus::Success,
        frequency_ms: 60_000,
        paused: false,
        last_started_at: Some(t(1)),
        last_finished_at: Some(t(2)),
        last_success_at: Some(t(2)),
        last_error: None,
        last_counts: SyncCounts {
            added: 1,
            updated: 2,
            deleted: 3,
        },
        frequency_override_ms: None,
        checkpoint: None,
    }
}

pub async fn connection_delete_cascades(s: Arc<dyn Store>) {
    let e = env();
    let row = s
        .upsert_connection(connection(&e, "gh", "c1"))
        .await
        .unwrap()
        .row;
    s.upsert_records(row.id, "m", vec![write(row.id, "1", "h")], t(1))
        .await
        .unwrap();
    s.put_sync_state(sync_state(row.id, "s")).await.unwrap();
    let deleted = s.delete_connection(&e, "gh", "c1").await.unwrap().unwrap();
    assert_eq!(deleted.id, row.id);
    assert_eq!(s.delete_connection(&e, "gh", "c1").await.unwrap(), None);
    assert_eq!(s.get_connection(&e, "gh", "c1").await.unwrap(), None);
    let q = RecordQuery {
        model: "m".to_owned(),
        limit: 10,
        ..RecordQuery::default()
    };
    assert!(s.list_records(row.id, &q).await.unwrap().is_empty());
    assert_eq!(s.get_sync_state(row.id, "s").await.unwrap(), None);
}

pub async fn integration_delete_cascades(s: Arc<dyn Store>) {
    let e = env();
    s.insert_integration(integration(&e, "gh")).await.unwrap();
    let row = s
        .upsert_connection(connection(&e, "gh", "c1"))
        .await
        .unwrap()
        .row;
    s.upsert_records(row.id, "m", vec![write(row.id, "1", "h")], t(1))
        .await
        .unwrap();
    s.upsert_connection(connection(&e, "other", "c1"))
        .await
        .unwrap();
    assert!(s.delete_integration(&e, "gh").await.unwrap());
    assert_eq!(s.get_connection(&e, "gh", "c1").await.unwrap(), None);
    assert!(s.get_connection(&e, "other", "c1").await.unwrap().is_some());
    let q = RecordQuery {
        model: "m".to_owned(),
        limit: 10,
        ..RecordQuery::default()
    };
    assert!(s.list_records(row.id, &q).await.unwrap().is_empty());
}

pub async fn expiring_connections(s: Arc<dyn Store>) {
    let e = env();
    // A far-future window of this run only, so rows of other tests and of
    // earlier runs do not interfere.
    let base = far_window();
    let mut soon = connection(&e, "gh", "soon");
    soon.credentials_expires_at = Some(base + Duration::seconds(10));
    let mut sooner = connection(&e, "gh", "sooner");
    sooner.credentials_expires_at = Some(base + Duration::seconds(5));
    let mut late = connection(&e, "gh", "late");
    late.credentials_expires_at = Some(base + Duration::seconds(10_000));
    let mut never = connection(&e, "gh", "never");
    never.credentials_expires_at = None;
    let mut exhausted = connection(&e, "gh", "exhausted");
    exhausted.credentials_expires_at = Some(base + Duration::seconds(1));
    exhausted.refresh_exhausted = true;
    for r in [soon, sooner, late, never, exhausted] {
        s.upsert_connection(r).await.unwrap();
    }
    let got: Vec<String> = s
        .connections_expiring_before(
            base + Duration::seconds(60),
            Some((base, Uuid::nil())),
            1_000,
        )
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.environment == e)
        .map(|r| r.connection_id)
        .collect();
    assert_eq!(got, vec!["sooner", "soon"]);
    let limited = s
        .connections_expiring_before(base + Duration::seconds(60), None, 1)
        .await
        .unwrap();
    assert_eq!(limited.len(), 1);
}

pub async fn expiring_connections_page_with_a_cursor(s: Arc<dyn Store>) {
    let e = env();
    // A far-future window of this run only, so rows of other tests and of
    // earlier runs do not interfere.
    let base = far_window();
    let mut ids = Vec::new();
    for (i, secs) in [5, 5, 7, 9].into_iter().enumerate() {
        let mut r = connection(&e, "gh", &format!("c{i}"));
        r.credentials_expires_at = Some(base + Duration::seconds(secs));
        s.upsert_connection(r).await.unwrap();
    }
    let before = base + Duration::seconds(60);
    let mine = |rows: Vec<ConnectionRow>| {
        rows.into_iter()
            .filter(|r| r.environment == e)
            .collect::<Vec<_>>()
    };
    let start = Some((base, Uuid::nil()));
    let all = mine(
        s.connections_expiring_before(before, start, 1_000)
            .await
            .unwrap(),
    );
    assert_eq!(all.len(), 4);
    for w in all.windows(2) {
        assert!((w[0].credentials_expires_at, w[0].id) < (w[1].credentials_expires_at, w[1].id));
    }
    // Pages of one row reach each row once, also two rows with one expiry.
    // Start at `base`: the rows of other tests come before it.
    let mut after = start;
    loop {
        let page = s
            .connections_expiring_before(before, after, 1)
            .await
            .unwrap();
        let Some(r) = page.first() else { break };
        assert_eq!(page.len(), 1);
        after = Some((r.credentials_expires_at.unwrap(), r.id));
        if r.environment == e {
            ids.push(r.id);
        }
    }
    assert_eq!(ids, all.iter().map(|r| r.id).collect::<Vec<_>>());
}

/// Each start of a page gives the same rows as a check of each row: with
/// the cursor on a row, at both id edges of a time and between two times,
/// and with `before` below, at and above a time.
pub async fn expiring_connections_match_a_check_of_each_row(s: Arc<dyn Store>) {
    let e = env();
    // A far-future window of this run only, so rows of other tests and of
    // earlier runs do not interfere. The rows of the two tests above are in
    // the first 10,000 s of a window.
    let base = far_window() + Duration::seconds(50_000);
    let at = |secs| base + Duration::seconds(secs);
    let mut all = Vec::new();
    for (i, (secs, exhausted, refreshable)) in [
        (Some(5), false, true),
        (Some(5), false, true),
        (Some(5), true, true),
        (Some(5), false, true),
        (Some(7), true, true),
        (Some(8), false, true),
        (None, false, true),
        (None, true, true),
        (Some(9), false, true),
        (Some(9), false, true),
        (Some(4), false, false),
        (Some(5), false, false),
        (Some(9), true, false),
        (None, false, false),
    ]
    .into_iter()
    .enumerate()
    {
        let mut r = connection(&e, "gh", &format!("c{i}"));
        r.credentials_expires_at = secs.map(at);
        r.refresh_exhausted = exhausted;
        r.refreshable = refreshable;
        all.push(s.upsert_connection(r).await.unwrap().row);
    }
    all.sort_by_key(|r| (r.credentials_expires_at, r.id));
    let mut cursors = Vec::new();
    for secs in 4..=10 {
        cursors.extend([Uuid::nil(), Uuid::max()].map(|id| (at(secs), id)));
    }
    cursors.extend(
        all.iter()
            .filter_map(|r| r.credentials_expires_at.map(|t| (t, r.id))),
    );
    for before in (4..=10).map(at) {
        for after in &cursors {
            for limit in [1, 2, 100] {
                let want: Vec<Uuid> = all
                    .iter()
                    .filter(|r| {
                        r.refreshable
                            && !r.refresh_exhausted
                            && r.credentials_expires_at
                                .is_some_and(|t| t < before && (t, r.id) > *after)
                    })
                    .map(|r| r.id)
                    .take(limit)
                    .collect();
                let got: Vec<Uuid> = s
                    .connections_expiring_before(before, Some(*after), limit)
                    .await
                    .unwrap()
                    .iter()
                    .map(|r| r.id)
                    .collect();
                assert_eq!(got, want, "before {before}, after {after:?}, limit {limit}");
            }
        }
    }

    // An update and a replace each write `refreshable`, in both directions.
    let mut row = all.remove(0);
    for refreshable in [!row.refreshable, row.refreshable] {
        row.refreshable = refreshable;
        row = s.update_connection(&row).await.unwrap().unwrap();
        assert_eq!(row.refreshable, refreshable);
    }
    for refreshable in [!row.refreshable, row.refreshable] {
        row.refreshable = refreshable;
        s.upsert_connection(row.clone()).await.unwrap();
        row = s
            .get_connection(&e, "gh", &row.connection_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.refreshable, refreshable);
    }
}

pub async fn leases(s: Arc<dyn Store>) {
    let name = format!("lease-{}", Uuid::new_v4());
    assert!(s.try_lease(&name, "a", t(0), 10_000).await.unwrap());
    assert!(!s.try_lease(&name, "b", t(5), 10_000).await.unwrap());
    // The owner can take it again.
    assert!(s.try_lease(&name, "a", t(5), 10_000).await.unwrap());
    // Only the owner can give it back.
    s.release_lease(&name, "b").await.unwrap();
    assert!(!s.try_lease(&name, "b", t(6), 10_000).await.unwrap());
    s.release_lease(&name, "a").await.unwrap();
    assert!(s.try_lease(&name, "b", t(6), 10_000).await.unwrap());
    // An expired lease is free.
    assert!(s.try_lease(&name, "c", t(17), 10_000).await.unwrap());
}

fn connect_session(env: &str, hash: &str, expires: DateTime<Utc>) -> ConnectSessionRow {
    ConnectSessionRow {
        id: Uuid::new_v4(),
        environment: env.to_owned(),
        token_hash: hash.to_owned(),
        end_user: Some(EndUser {
            id: "u1".to_owned(),
            ..EndUser::default()
        }),
        organization: None,
        allowed_integrations: vec!["gh".to_owned()],
        integrations_config_defaults: BTreeMap::from([(
            "gh".to_owned(),
            IntegrationDefaults {
                user_scopes: Some("repo".to_owned()),
                ..IntegrationDefaults::default()
            },
        )]),
        tags: BTreeMap::new(),
        webhook_url_override: Some("https://hooks.example.com/x".to_owned()),
        reconnect: Some(ConnectionKey::new("gh", "c1")),
        created_at: t(0),
        expires_at: expires,
    }
}

pub async fn connect_sessions(s: Arc<dyn Store>) {
    let e = env();
    let hash = format!("h-{}", Uuid::new_v4());
    let row = connect_session(&e, &hash, t(1_800));
    s.insert_connect_session(row.clone()).await.unwrap();
    assert_eq!(
        s.get_connect_session(&hash).await.unwrap(),
        Some(row.clone())
    );
    assert_eq!(s.get_connect_session("nope").await.unwrap(), None);
    assert_eq!(
        s.get_connect_session_by_id(row.id).await.unwrap(),
        Some(row.clone())
    );
    assert_eq!(
        s.get_connect_session_by_id(Uuid::new_v4()).await.unwrap(),
        None
    );
    assert!(s.delete_connect_session(row.id).await.unwrap());
    assert!(!s.delete_connect_session(row.id).await.unwrap());
    assert_eq!(s.get_connect_session(&hash).await.unwrap(), None);
}

fn oauth_session(env: &str, hash: &str, expires: DateTime<Utc>) -> OAuthSessionRow {
    OAuthSessionRow {
        state_hash: hash.to_owned(),
        environment: env.to_owned(),
        provider_config_key: "gh".to_owned(),
        connection_id: "c1".to_owned(),
        connect_session_id: Some(Uuid::new_v4()),
        code_verifier: Some("sm1.k.verifier".to_owned()),
        connection_config: json!({"a": 1}),
        redirect_uri: "https://sm.example.com/oauth/callback".to_owned(),
        created_at: t(0),
        expires_at: expires,
    }
}

pub async fn oauth_sessions_are_single_use(s: Arc<dyn Store>) {
    let e = env();
    let hash = format!("s-{}", Uuid::new_v4());
    let row = oauth_session(&e, &hash, t(900));
    s.insert_oauth_session(row.clone()).await.unwrap();
    assert_eq!(s.take_oauth_session(&hash).await.unwrap(), Some(row));
    assert_eq!(s.take_oauth_session(&hash).await.unwrap(), None);
}

pub async fn purge_expired(s: Arc<dyn Store>) {
    let e = env();
    let old_c = format!("oc-{}", Uuid::new_v4());
    let new_c = format!("nc-{}", Uuid::new_v4());
    let old_o = format!("oo-{}", Uuid::new_v4());
    let new_o = format!("no-{}", Uuid::new_v4());
    s.insert_connect_session(connect_session(&e, &old_c, t(10)))
        .await
        .unwrap();
    s.insert_connect_session(connect_session(&e, &new_c, t(1_000_000)))
        .await
        .unwrap();
    s.insert_oauth_session(oauth_session(&e, &old_o, t(10)))
        .await
        .unwrap();
    s.insert_oauth_session(oauth_session(&e, &new_o, t(1_000_000)))
        .await
        .unwrap();
    let n = s.purge_expired(t(500)).await.unwrap();
    assert!(n >= 2, "{n}");
    assert_eq!(s.get_connect_session(&old_c).await.unwrap(), None);
    assert!(s.get_connect_session(&new_c).await.unwrap().is_some());
    assert_eq!(s.take_oauth_session(&old_o).await.unwrap(), None);
    assert!(s.take_oauth_session(&new_o).await.unwrap().is_some());
}

pub async fn record_upsert_classes(s: Arc<dyn Store>) {
    let conn = new_connection(&s).await;
    let got = s
        .upsert_records(
            conn,
            "m",
            vec![write(conn, "1", "a"), write(conn, "2", "b")],
            t(1),
        )
        .await
        .unwrap();
    assert_eq!(
        got,
        vec![
            ("1".to_owned(), Change::Added),
            ("2".to_owned(), Change::Added)
        ]
    );
    let got = s
        .upsert_records(
            conn,
            "m",
            vec![
                write(conn, "1", "a"),
                write(conn, "2", "c"),
                write(conn, "3", "d"),
            ],
            t(2),
        )
        .await
        .unwrap();
    assert_eq!(
        got,
        vec![
            ("1".to_owned(), Change::Unchanged),
            ("2".to_owned(), Change::Updated),
            ("3".to_owned(), Change::Added)
        ]
    );
    s.delete_records(
        conn,
        "m",
        vec![(crate::records::record_id(conn, "m", "1"), "1".to_owned())],
        t(3),
    )
    .await
    .unwrap();
    // A record that comes back after a delete is added again.
    let got = s
        .upsert_records(conn, "m", vec![write(conn, "1", "a")], t(4))
        .await
        .unwrap();
    assert_eq!(got, vec![("1".to_owned(), Change::Added)]);
    let q = RecordQuery {
        model: "m".to_owned(),
        limit: 100,
        ..RecordQuery::default()
    };
    let rows = s.list_records(conn, &q).await.unwrap();
    let one = rows.iter().find(|r| r.external_id == "1").unwrap();
    assert_eq!(one.deleted_at, None);
    assert_eq!(one.created_at, t(4));
    assert_eq!(one.updated_at, t(4));
    let two = rows.iter().find(|r| r.external_id == "2").unwrap();
    assert_eq!(two.created_at, t(1));
    assert_eq!(two.updated_at, t(2));
    assert_eq!(two.data, "sm1.k.2.c");
    // Another model with the same external id is a different record.
    let got = s
        .upsert_records(conn, "other", vec![write(conn, "1", "a")], t(5))
        .await
        .unwrap();
    assert_eq!(got, vec![("1".to_owned(), Change::Added)]);
}

pub async fn record_deletes(s: Arc<dyn Store>) {
    let conn = new_connection(&s).await;
    s.upsert_records(conn, "m", vec![write(conn, "1", "a")], t(1))
        .await
        .unwrap();
    let id1 = crate::records::record_id(conn, "m", "1");
    let id9 = crate::records::record_id(conn, "m", "9");
    let got = s
        .delete_records(
            conn,
            "m",
            vec![(id1, "1".to_owned()), (id9, "9".to_owned())],
            t(2),
        )
        .await
        .unwrap();
    assert_eq!(
        got,
        vec![
            ("1".to_owned(), Change::Deleted),
            ("9".to_owned(), Change::Ignored)
        ]
    );
    let got = s
        .delete_records(conn, "m", vec![(id1, "1".to_owned())], t(3))
        .await
        .unwrap();
    assert_eq!(got, vec![("1".to_owned(), Change::Ignored)]);
    let q = RecordQuery {
        model: "m".to_owned(),
        limit: 10,
        ..RecordQuery::default()
    };
    let rows = s.list_records(conn, &q).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].deleted_at, Some(t(2)));
    assert_eq!(rows[0].updated_at, t(2));
}

/// One batch with each class of change, in an order that is not the id
/// order. The results come in input order, and each row gets the write of
/// its class only.
pub async fn record_batch_mixes_all_classes(s: Arc<dyn Store>) {
    let conn = new_connection(&s).await;
    s.upsert_records(conn, "m", vec![write(conn, "a", "a")], t(1))
        .await
        .unwrap();
    s.upsert_records(
        conn,
        "m",
        ["b", "c", "d", "e"]
            .iter()
            .map(|x| write(conn, x, x))
            .collect(),
        t(2),
    )
    .await
    .unwrap();
    let id = |x: &str| crate::records::record_id(conn, "m", x);
    s.delete_records(conn, "m", vec![(id("e"), "e".to_owned())], t(3))
        .await
        .unwrap();
    let a = list_model(&s, conn, "m").await.remove(0);
    assert_eq!(a.external_id, "a");
    assert_eq!(
        s.prune_records(conn, "m", cursor_of(&a), 100, t(4))
            .await
            .unwrap(),
        (1, false)
    );
    let got = s
        .upsert_records(
            conn,
            "m",
            vec![
                write(conn, "f", "f"),
                write(conn, "e", "e"),
                write(conn, "d", "d2"),
                write(conn, "a", "a"),
                write(conn, "b", "b"),
                write(conn, "c", "c2"),
            ],
            t(5),
        )
        .await
        .unwrap();
    let names = |v: &[(&str, Change)]| -> Vec<(String, Change)> {
        v.iter().map(|(n, c)| ((*n).to_owned(), *c)).collect()
    };
    assert_eq!(
        got,
        names(&[
            ("f", Change::Added),
            ("e", Change::Added),
            ("d", Change::Updated),
            ("a", Change::Unchanged),
            ("b", Change::Unchanged),
            ("c", Change::Updated),
        ])
    );
    let rows: BTreeMap<String, super::RecordRow> = list_model(&s, conn, "m")
        .await
        .into_iter()
        .map(|r| (r.external_id.clone(), r))
        .collect();
    let state = |x: &str| {
        let r = &rows[x];
        (
            r.data.clone(),
            r.data_hash.clone(),
            r.created_at,
            r.updated_at,
            r.deleted_at,
            r.pruned_at,
        )
    };
    let data = |x: &str, h: &str| format!("sm1.k.{x}.{h}");
    // The pruned record gets its data back. Its times do not change.
    assert_eq!(
        state("a"),
        (data("a", "a"), "a".into(), t(1), t(1), None, None)
    );
    assert_eq!(
        state("b"),
        (data("b", "b"), "b".into(), t(2), t(2), None, None)
    );
    assert_eq!(
        state("c"),
        (data("c", "c2"), "c2".into(), t(2), t(5), None, None)
    );
    assert_eq!(
        state("d"),
        (data("d", "d2"), "d2".into(), t(2), t(5), None, None)
    );
    // The deleted record is new again.
    assert_eq!(
        state("e"),
        (data("e", "e"), "e".into(), t(5), t(5), None, None)
    );
    assert_eq!(
        state("f"),
        (data("f", "f"), "f".into(), t(5), t(5), None, None)
    );
    let got = s
        .delete_records(
            conn,
            "m",
            vec![
                (id("z"), "z".to_owned()),
                (id("b"), "b".to_owned()),
                (id("d"), "d".to_owned()),
            ],
            t(6),
        )
        .await
        .unwrap();
    assert_eq!(
        got,
        names(&[
            ("z", Change::Ignored),
            ("b", Change::Deleted),
            ("d", Change::Deleted),
        ])
    );
    let got = s
        .delete_records(
            conn,
            "m",
            vec![
                (id("d"), "d".to_owned()),
                (id("a"), "a".to_owned()),
                (id("b"), "b".to_owned()),
            ],
            t(7),
        )
        .await
        .unwrap();
    assert_eq!(
        got,
        names(&[
            ("d", Change::Ignored),
            ("a", Change::Deleted),
            ("b", Change::Ignored),
        ])
    );
    let rows = list_model(&s, conn, "m").await;
    assert_eq!(rows.len(), 6, "a delete for an unknown id adds no row");
    let mut deleted: Vec<_> = rows
        .iter()
        .filter(|r| r.deleted_at.is_some())
        .map(|r| (r.external_id.as_str(), r.deleted_at, r.updated_at))
        .collect();
    deleted.sort_unstable();
    assert_eq!(
        deleted,
        vec![
            ("a", Some(t(7)), t(7)),
            ("b", Some(t(6)), t(6)),
            ("d", Some(t(6)), t(6)),
        ]
    );
}

/// A store gets each id of a batch in turn: a later write of the same id
/// sees the earlier one. (`SanMateo` sends each id one time, but the store
/// does not need that.)
pub async fn record_batch_repeats_an_id(s: Arc<dyn Store>) {
    let conn = new_connection(&s).await;
    let got = s
        .upsert_records(
            conn,
            "m",
            vec![
                write(conn, "x", "1"),
                write(conn, "y", "y"),
                write(conn, "x", "2"),
                write(conn, "x", "2"),
            ],
            t(1),
        )
        .await
        .unwrap();
    assert_eq!(
        got,
        vec![
            ("x".to_owned(), Change::Added),
            ("y".to_owned(), Change::Added),
            ("x".to_owned(), Change::Updated),
            ("x".to_owned(), Change::Unchanged),
        ]
    );
    let rows = list_model(&s, conn, "m").await;
    let x = rows.iter().find(|r| r.external_id == "x").unwrap();
    assert_eq!((x.data_hash.as_str(), x.created_at), ("2", t(1)));
    let id = crate::records::record_id(conn, "m", "x");
    let got = s
        .delete_records(
            conn,
            "m",
            vec![(id, "x".to_owned()), (id, "x".to_owned())],
            t(2),
        )
        .await
        .unwrap();
    assert_eq!(
        got,
        vec![
            ("x".to_owned(), Change::Deleted),
            ("x".to_owned(), Change::Ignored),
        ]
    );
}

pub async fn record_listing(s: Arc<dyn Store>) {
    let conn = new_connection(&s).await;
    for (i, ext) in ["a", "b", "c", "d", "e"].iter().enumerate() {
        s.upsert_records(
            conn,
            "m",
            vec![write(conn, ext, "h")],
            t(i64::try_from(i).unwrap() / 2),
        )
        .await
        .unwrap();
    }
    // a, b at t(0); c, d at t(1); e at t(2). Then b changes at t(3), d is deleted at t(4).
    // The second batch of a time gets 1 µs more: write times only go up.
    s.upsert_records(conn, "m", vec![write(conn, "b", "h2")], t(3))
        .await
        .unwrap();
    s.delete_records(
        conn,
        "m",
        vec![(crate::records::record_id(conn, "m", "d"), "d".to_owned())],
        t(4),
    )
    .await
    .unwrap();

    let base = RecordQuery {
        model: "m".to_owned(),
        limit: 100,
        ..RecordQuery::default()
    };
    let all = s.list_records(conn, &base).await.unwrap();
    assert_eq!(all.len(), 5);
    for w in all.windows(2) {
        assert!((w[0].updated_at, w[0].id) < (w[1].updated_at, w[1].id));
    }
    assert_eq!(all[3].external_id, "b");
    assert_eq!(all[4].external_id, "d");

    // `limit + 1` rows at most.
    let page = s
        .list_records(
            conn,
            &RecordQuery {
                limit: 2,
                ..base.clone()
            },
        )
        .await
        .unwrap();
    assert_eq!(page.len(), 3);
    // The cursor gives the rows after it, with a strict compare.
    let cursor = Cursor {
        updated_at_us: page[1].updated_at.timestamp_micros(),
        id: page[1].id,
    };
    let rest = s
        .list_records(
            conn,
            &RecordQuery {
                cursor: Some(cursor),
                ..base.clone()
            },
        )
        .await
        .unwrap();
    assert_eq!(rest.len(), 3);
    assert_eq!(rest[0].id, page[2].id);

    let modified = s
        .list_records(
            conn,
            &RecordQuery {
                modified_after_us: Some(t(2).timestamp_micros()),
                ..base.clone()
            },
        )
        .await
        .unwrap();
    let ext: Vec<&str> = modified.iter().map(|r| r.external_id.as_str()).collect();
    assert_eq!(ext, vec!["e", "b", "d"]);

    let deleted = s
        .list_records(
            conn,
            &RecordQuery {
                filter: vec![LastAction::Deleted],
                ..base.clone()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        deleted
            .iter()
            .map(|r| r.external_id.as_str())
            .collect::<Vec<_>>(),
        vec!["d"]
    );
    let updated = s
        .list_records(
            conn,
            &RecordQuery {
                filter: vec![LastAction::Updated],
                ..base.clone()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        updated
            .iter()
            .map(|r| r.external_id.as_str())
            .collect::<Vec<_>>(),
        vec!["b"]
    );
    let added = s
        .list_records(
            conn,
            &RecordQuery {
                filter: vec![LastAction::Added],
                ..base.clone()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        added
            .iter()
            .map(|r| r.external_id.as_str())
            .collect::<Vec<_>>(),
        vec!["a", "c", "e"]
    );
    let by_id = s
        .list_records(
            conn,
            &RecordQuery {
                external_ids: vec!["c".to_owned(), "zz".to_owned()],
                ..base.clone()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        by_id
            .iter()
            .map(|r| r.external_id.as_str())
            .collect::<Vec<_>>(),
        vec!["c"]
    );
    let other_model = s
        .list_records(
            conn,
            &RecordQuery {
                model: "x".to_owned(),
                ..base
            },
        )
        .await
        .unwrap();
    assert!(other_model.is_empty());
}

/// Each start of a page gives the same rows as a check of each record.
///
/// The cursors are on a record, between two records and at the edges of a
/// time that more than one record has, each with each `modified_after`.
pub async fn record_pages_start_after_the_cursor(s: Arc<dyn Store>) {
    let conn = new_connection(&s).await;
    // Batches of 1 to 4 records: the records of a batch have one time.
    for (at, names) in [
        (1, &["a", "b", "c", "d"][..]),
        (2, &["e"]),
        (4, &["f", "g", "h"]),
    ] {
        let batch = names.iter().map(|n| write(conn, n, "h1")).collect();
        s.upsert_records(conn, "m", batch, t(at)).await.unwrap();
    }
    s.upsert_records(conn, "m", vec![write(conn, "b", "h2")], t(5))
        .await
        .unwrap();
    let gone = vec![(crate::records::record_id(conn, "m", "g"), "g".to_owned())];
    s.delete_records(conn, "m", gone, t(6)).await.unwrap();
    // Another model and another connection have rows at the same times.
    s.upsert_records(conn, "n", vec![write(conn, "a", "h1")], t(4))
        .await
        .unwrap();
    let other = new_connection(&s).await;
    s.upsert_records(other, "m", vec![write(other, "a", "h1")], t(4))
        .await
        .unwrap();

    let base = RecordQuery {
        model: "m".to_owned(),
        limit: 100,
        ..RecordQuery::default()
    };
    let all = s.list_records(conn, &base).await.unwrap();
    assert_eq!(all.len(), 8);
    let mut cursors = vec![None];
    let mut times = vec![None];
    for r in &all {
        let us = r.updated_at.timestamp_micros();
        for id in [r.id, Uuid::nil(), Uuid::max()] {
            cursors.push(Some(Cursor {
                updated_at_us: us,
                id,
            }));
        }
        times.extend([us - 1, us, us + 1].map(Some));
    }
    times.sort_unstable();
    times.dedup();
    let filters = [vec![], vec![LastAction::Deleted], vec![LastAction::Added]];
    for cursor in &cursors {
        for modified_after_us in &times {
            for filter in &filters {
                let query = RecordQuery {
                    cursor: *cursor,
                    modified_after_us: *modified_after_us,
                    filter: filter.clone(),
                    limit: 2,
                    ..base.clone()
                };
                let want: Vec<Uuid> = all
                    .iter()
                    .filter(|r| {
                        let at = (r.updated_at.timestamp_micros(), r.id);
                        cursor.is_none_or(|c| at > (c.updated_at_us, c.id))
                            && modified_after_us.is_none_or(|m| at.0 >= m)
                            && (filter.is_empty() || filter.contains(&r.last_action()))
                    })
                    .map(|r| r.id)
                    .take(3)
                    .collect();
                let got: Vec<Uuid> = s
                    .list_records(conn, &query)
                    .await
                    .unwrap()
                    .iter()
                    .map(|r| r.id)
                    .collect();
                assert_eq!(got, want, "{query:?}");
            }
        }
    }
}

/// A filter with more than one action reads only the records of the
/// connection and the model of the call.
pub async fn record_filters_stay_in_the_connection(s: Arc<dyn Store>) {
    let conn = new_connection(&s).await;
    let other = new_connection(&s).await;
    for (c, model) in [(conn, "m"), (conn, "n"), (other, "m")] {
        let batch = ["a", "b"].iter().map(|n| write(c, n, "h1")).collect();
        s.upsert_records(c, model, batch, t(1)).await.unwrap();
        s.upsert_records(c, model, vec![write(c, "b", "h2")], t(2))
            .await
            .unwrap();
    }
    for filter in [
        vec![LastAction::Added, LastAction::Updated],
        vec![LastAction::Added, LastAction::Updated, LastAction::Deleted],
    ] {
        let query = RecordQuery {
            model: "m".to_owned(),
            limit: 100,
            filter,
            ..RecordQuery::default()
        };
        let rows = s.list_records(conn, &query).await.unwrap();
        let got: Vec<(Uuid, &str)> = rows
            .iter()
            .map(|r| (r.id, r.external_id.as_str()))
            .collect();
        let want = ["a", "b"].map(|n| (crate::records::record_id(conn, "m", n), n));
        assert_eq!(got, want, "{:?}", query.filter);
    }
}

pub async fn record_times_only_go_up(s: Arc<dyn Store>) {
    let conn = new_connection(&s).await;
    let base = RecordQuery {
        model: "m".to_owned(),
        limit: 100,
        ..RecordQuery::default()
    };
    s.upsert_records(
        conn,
        "m",
        vec![write(conn, "a", "h"), write(conn, "b", "h")],
        t(10),
    )
    .await
    .unwrap();
    let first = s.list_records(conn, &base).await.unwrap();
    assert_eq!(first.len(), 2);
    let cursor = Cursor {
        updated_at_us: first[1].updated_at.timestamp_micros(),
        id: first[1].id,
    };
    // Later batches with an earlier `now`: a slow writer or a clock step back.
    s.upsert_records(conn, "m", vec![write(conn, "c", "h")], t(5))
        .await
        .unwrap();
    s.upsert_records(conn, "m", vec![write(conn, "a", "h2")], t(5))
        .await
        .unwrap();
    s.delete_records(
        conn,
        "m",
        vec![(crate::records::record_id(conn, "m", "b"), "b".to_owned())],
        t(5),
    )
    .await
    .unwrap();
    // A reader with the old cursor sees each later change, in write order.
    let next = s
        .list_records(
            conn,
            &RecordQuery {
                cursor: Some(cursor),
                ..base.clone()
            },
        )
        .await
        .unwrap();
    let ext: Vec<&str> = next.iter().map(|r| r.external_id.as_str()).collect();
    assert_eq!(ext, vec!["c", "a", "b"]);
    assert!(next[0].updated_at > first[1].updated_at);
    for w in next.windows(2) {
        assert!(w[0].updated_at < w[1].updated_at);
    }
    assert_eq!(next[0].last_action(), LastAction::Added);
    assert_eq!(next[1].last_action(), LastAction::Updated);
    assert_eq!(next[2].deleted_at, Some(next[2].updated_at));
    // A later `now` is used as it is.
    s.upsert_records(conn, "m", vec![write(conn, "d", "h")], t(100))
        .await
        .unwrap();
    let d = s
        .list_records(
            conn,
            &RecordQuery {
                external_ids: vec!["d".to_owned()],
                ..base
            },
        )
        .await
        .unwrap();
    assert_eq!(d[0].updated_at, t(100));
}

pub async fn writes_for_an_unknown_connection_fail(s: Arc<dyn Store>) {
    let unknown = |r: crate::error::Result<()>| {
        assert!(matches!(r, Err(Error::UnknownConnection(_))), "{r:?}");
    };
    let e = env();
    let row = s
        .upsert_connection(connection(&e, "gh", "c1"))
        .await
        .unwrap()
        .row;
    s.delete_connection(&e, "gh", "c1").await.unwrap().unwrap();
    for conn in [Uuid::new_v4(), row.id] {
        unknown(
            s.upsert_records(conn, "m", vec![write(conn, "1", "h")], t(1))
                .await
                .map(drop),
        );
        unknown(
            s.delete_records(
                conn,
                "m",
                vec![(crate::records::record_id(conn, "m", "1"), "1".to_owned())],
                t(1),
            )
            .await
            .map(drop),
        );
        unknown(s.put_sync_state(sync_state(conn, "s")).await);
        unknown(s.set_sync_paused(sync_state(conn, "s")).await);
        unknown(s.set_syncs_paused(vec![sync_state(conn, "s")]).await);
        unknown(s.set_sync_frequency(sync_state(conn, "s")).await);
        unknown(s.set_sync_checkpoint(sync_state(conn, "s")).await);
        let q = RecordQuery {
            model: "m".to_owned(),
            limit: 10,
            ..RecordQuery::default()
        };
        assert!(s.list_records(conn, &q).await.unwrap().is_empty());
        assert_eq!(s.get_sync_state(conn, "s").await.unwrap(), None);
    }
}

pub async fn sync_states(s: Arc<dyn Store>) {
    let conn = new_connection(&s).await;
    assert_eq!(s.get_sync_state(conn, "b").await.unwrap(), None);
    s.put_sync_state(sync_state(conn, "b")).await.unwrap();
    s.put_sync_state(sync_state(conn, "a")).await.unwrap();
    let mut changed = sync_state(conn, "b");
    changed.status = SyncStatus::Error;
    changed.last_error = Some("boom".to_owned());
    changed.last_counts = SyncCounts::default();
    s.put_sync_state(changed.clone()).await.unwrap();
    assert_eq!(s.get_sync_state(conn, "b").await.unwrap(), Some(changed));
    let names: Vec<String> = s
        .list_sync_states(conn)
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.sync_name)
        .collect();
    assert_eq!(names, vec!["a", "b"]);
}

pub async fn integration_sync_states(s: Arc<dyn Store>) {
    let e = env();
    let other_env = env();
    let add = async |env: &str, key: &str, id: &str| {
        s.upsert_connection(connection(env, key, id))
            .await
            .unwrap()
            .row
            .id
    };
    let a = add(&e, "gh", "c1").await;
    let b = add(&e, "gh", "c2").await;
    let none = add(&e, "gh", "c3").await;
    let other_key = add(&e, "gl", "c1").await;
    let other = add(&other_env, "gh", "c1").await;
    // Each field round trips, also the fields with their own writes.
    let mut a_state = sync_state(a, "sync");
    a_state.status = SyncStatus::Error;
    a_state.last_error = Some("boom".to_owned());
    a_state.last_success_at = None;
    s.put_sync_state(a_state.clone()).await.unwrap();
    a_state.paused = true;
    s.set_sync_paused(a_state.clone()).await.unwrap();
    a_state.frequency_override_ms = Some(90_000);
    s.set_sync_frequency(a_state.clone()).await.unwrap();
    a_state.checkpoint = Some("sm1.k.cp".to_owned());
    s.set_sync_checkpoint(a_state.clone()).await.unwrap();
    let b_state = sync_state(b, "sync");
    s.put_sync_state(b_state.clone()).await.unwrap();
    // Other syncs, integrations and environments stay out.
    s.put_sync_state(sync_state(a, "other")).await.unwrap();
    s.put_sync_state(sync_state(none, "other")).await.unwrap();
    s.put_sync_state(sync_state(other_key, "sync"))
        .await
        .unwrap();
    s.put_sync_state(sync_state(other, "sync")).await.unwrap();

    let mut got = s
        .list_integration_sync_states(&e, "gh", "sync")
        .await
        .unwrap();
    got.sort_by_key(|r| r.connection);
    let mut want = vec![a_state, b_state];
    want.sort_by_key(|r| r.connection);
    assert_eq!(got, want);
    // Each read agrees with the read of one state.
    for row in &got {
        assert_eq!(
            s.get_sync_state(row.connection, "sync")
                .await
                .unwrap()
                .as_ref(),
            Some(row)
        );
    }
    let mut got = s
        .list_integration_sync_states(&e, "gh", "other")
        .await
        .unwrap();
    got.sort_by_key(|r| r.connection);
    let mut want = vec![sync_state(a, "other"), sync_state(none, "other")];
    want.sort_by_key(|r| r.connection);
    assert_eq!(got, want);
    // No match gives an empty list.
    assert!(
        s.list_integration_sync_states(&e, "gh", "missing")
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        s.list_integration_sync_states(&e, "nope", "sync")
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        s.list_integration_sync_states(&env(), "gh", "sync")
            .await
            .unwrap()
            .is_empty()
    );
    // A deleted connection takes its states with it.
    assert!(s.delete_connection(&e, "gh", "c2").await.unwrap().is_some());
    let got = s
        .list_integration_sync_states(&e, "gh", "sync")
        .await
        .unwrap();
    assert_eq!(
        got.iter().map(|r| r.connection).collect::<Vec<_>>(),
        vec![a]
    );
}

pub async fn sync_pause_is_its_own_write(s: Arc<dyn Store>) {
    let e = env();
    let conn = s
        .upsert_connection(connection(&e, "gh", "c1"))
        .await
        .unwrap()
        .row
        .id;
    // With no state, a pause adds the row.
    let mut first = sync_state(conn, "a");
    first.paused = true;
    s.set_sync_paused(first.clone()).await.unwrap();
    assert_eq!(s.get_sync_state(conn, "a").await.unwrap(), Some(first));
    // The end of a run does not undo a pause.
    let mut run = sync_state(conn, "a");
    run.status = SyncStatus::Error;
    run.last_error = Some("boom".to_owned());
    s.put_sync_state(run.clone()).await.unwrap();
    let got = s.get_sync_state(conn, "a").await.unwrap().unwrap();
    assert!(got.paused);
    assert_eq!(got.status, SyncStatus::Error);
    assert_eq!(got.last_error.as_deref(), Some("boom"));
    // A pause change keeps all other fields.
    let mut other = sync_state(conn, "a");
    other.status = SyncStatus::Running;
    other.last_error = None;
    other.paused = false;
    s.set_sync_paused(other).await.unwrap();
    let got = s.get_sync_state(conn, "a").await.unwrap().unwrap();
    assert!(!got.paused);
    assert_eq!(got.status, SyncStatus::Error);
    assert_eq!(got.last_error.as_deref(), Some("boom"));
    // A new state from a run takes its own value.
    let mut b = sync_state(conn, "b");
    b.paused = true;
    s.put_sync_state(b.clone()).await.unwrap();
    assert_eq!(s.get_sync_state(conn, "b").await.unwrap(), Some(b));
}

/// `set_syncs_paused` gives the states of one `set_sync_paused` for each
/// row, in order.
pub async fn sync_pause_of_many_states(s: Arc<dyn Store>) {
    let (a, b, other) = (
        new_connection(&s).await,
        new_connection(&s).await,
        new_connection(&s).await,
    );
    let pause = |conn, name: &str, paused| SyncStateRow {
        paused,
        status: SyncStatus::Stopped,
        last_started_at: None,
        last_error: None,
        ..sync_state(conn, name)
    };
    // Each field of a stored state stays, and only `paused` changes. `a`
    // has a state with all fields set. `other` is not in the batch.
    let mut full = sync_state(a, "x");
    full.status = SyncStatus::Error;
    full.last_error = Some("it's \"quoted\" \u{e9}\n".to_owned());
    full.frequency_override_ms = Some(90_000);
    full.checkpoint = Some("sm1.k.cp".to_owned());
    for row in [&full, &sync_state(b, "x"), &sync_state(other, "x")] {
        s.put_sync_state(row.clone()).await.unwrap();
    }
    s.set_syncs_paused(Vec::new()).await.unwrap();
    // `b` has no state for `it's "y"`: the pause adds the row. The
    // repeated state keeps its first row with the last `paused`.
    let odd = "it's \"y\"";
    let mut first = pause(b, "twice", false);
    first.frequency_ms = 7;
    s.set_syncs_paused(vec![
        pause(b, "x", true),
        pause(a, "x", true),
        pause(b, odd, true),
        first.clone(),
        pause(b, "twice", true),
    ])
    .await
    .unwrap();
    full.paused = true;
    first.paused = true;
    let mut plain = sync_state(b, "x");
    plain.paused = true;
    let want = vec![pause(b, odd, true), first, plain];
    assert_eq!(s.list_sync_states(a).await.unwrap(), vec![full.clone()]);
    assert_eq!(s.list_sync_states(b).await.unwrap(), want);
    assert_eq!(
        s.list_sync_states(other).await.unwrap(),
        vec![sync_state(other, "x")]
    );
    // An unknown connection stops the batch, and the error names it.
    let gone = Uuid::new_v4();
    let r = s
        .set_syncs_paused(vec![
            pause(gone, "x", false),
            pause(a, "x", false),
            pause(b, "new", false),
        ])
        .await;
    assert!(
        matches!(&r, Err(Error::UnknownConnection(id)) if *id == gone.to_string()),
        "{r:?}"
    );
    assert_eq!(s.list_sync_states(a).await.unwrap(), vec![full.clone()]);
    assert_eq!(s.list_sync_states(b).await.unwrap(), want);
    // A start is the reverse.
    s.set_syncs_paused(vec![pause(a, "x", false)])
        .await
        .unwrap();
    full.paused = false;
    assert_eq!(s.list_sync_states(a).await.unwrap(), vec![full]);
}

pub async fn sync_frequency_and_checkpoint_are_their_own_writes(s: Arc<dyn Store>) {
    let conn = new_connection(&s).await;
    // With no state, a frequency change adds the row.
    let mut f = sync_state(conn, "a");
    f.frequency_override_ms = Some(120_000);
    s.set_sync_frequency(f.clone()).await.unwrap();
    assert_eq!(s.get_sync_state(conn, "a").await.unwrap(), Some(f));
    // A checkpoint change keeps all other fields.
    let mut c = sync_state(conn, "a");
    c.checkpoint = Some("sm1.k.cp".to_owned());
    c.status = SyncStatus::Running;
    s.set_sync_checkpoint(c).await.unwrap();
    let got = s.get_sync_state(conn, "a").await.unwrap().unwrap();
    assert_eq!(got.checkpoint.as_deref(), Some("sm1.k.cp"));
    assert_eq!(got.frequency_override_ms, Some(120_000));
    assert_eq!(got.status, SyncStatus::Success);
    // The end of a run keeps both, and the pause.
    s.set_sync_paused(SyncStateRow {
        paused: true,
        ..sync_state(conn, "a")
    })
    .await
    .unwrap();
    let mut run = sync_state(conn, "a");
    run.status = SyncStatus::Error;
    s.put_sync_state(run).await.unwrap();
    let got = s.get_sync_state(conn, "a").await.unwrap().unwrap();
    assert_eq!(got.status, SyncStatus::Error);
    assert_eq!(got.frequency_override_ms, Some(120_000));
    assert_eq!(got.checkpoint.as_deref(), Some("sm1.k.cp"));
    assert!(got.paused);
    // A frequency change keeps the checkpoint, and the reverse.
    s.set_sync_frequency(sync_state(conn, "a")).await.unwrap();
    let got = s.get_sync_state(conn, "a").await.unwrap().unwrap();
    assert_eq!(got.frequency_override_ms, None);
    assert_eq!(got.checkpoint.as_deref(), Some("sm1.k.cp"));
    s.set_sync_checkpoint(sync_state(conn, "a")).await.unwrap();
    let got = s.get_sync_state(conn, "a").await.unwrap().unwrap();
    assert_eq!(got.checkpoint, None);
    assert_eq!(got.status, SyncStatus::Error);
    // A new state from a run takes its own values.
    let mut b = sync_state(conn, "b");
    b.frequency_override_ms = Some(90_000);
    b.checkpoint = Some("sm1.k.b".to_owned());
    s.put_sync_state(b.clone()).await.unwrap();
    assert_eq!(s.get_sync_state(conn, "b").await.unwrap(), Some(b));
    // An unknown connection fails.
    for r in [
        s.set_sync_frequency(sync_state(Uuid::new_v4(), "x")).await,
        s.set_sync_checkpoint(sync_state(Uuid::new_v4(), "x")).await,
    ] {
        assert!(matches!(r, Err(Error::UnknownConnection(_))), "{r:?}");
    }
}

const fn cursor_of(r: &super::RecordRow) -> Cursor {
    Cursor {
        updated_at_us: crate::records::to_micros(r.updated_at),
        id: r.id,
    }
}

async fn list_model(s: &Arc<dyn Store>, conn: Uuid, model: &str) -> Vec<super::RecordRow> {
    let q = RecordQuery {
        model: model.to_owned(),
        limit: 100,
        ..RecordQuery::default()
    };
    s.list_records(conn, &q).await.unwrap()
}

pub async fn record_prune_keeps_metadata_and_a_save_restores_data(s: Arc<dyn Store>) {
    let conn = new_connection(&s).await;
    for (i, ext) in ["a", "b", "c"].iter().enumerate() {
        s.upsert_records(
            conn,
            "m",
            vec![write(conn, ext, "h")],
            t(i64::try_from(i).unwrap()),
        )
        .await
        .unwrap();
    }
    s.upsert_records(conn, "n", vec![write(conn, "a", "h")], t(0))
        .await
        .unwrap();
    s.delete_records(
        conn,
        "m",
        vec![(crate::records::record_id(conn, "m", "a"), "a".to_owned())],
        t(3),
    )
    .await
    .unwrap();
    let before = list_model(&s, conn, "m").await;
    let names: Vec<&str> = before.iter().map(|r| r.external_id.as_str()).collect();
    assert_eq!(names, ["b", "c", "a"]);
    // Up to and with `c`: b and c. The deleted a is after c.
    let until = cursor_of(&before[1]);
    assert_eq!(
        s.prune_records(conn, "m", until, 1, t(20)).await.unwrap(),
        (1, true)
    );
    assert_eq!(
        s.prune_records(conn, "m", until, 1000, t(20))
            .await
            .unwrap(),
        (1, false)
    );
    assert_eq!(
        s.prune_records(conn, "m", until, 1000, t(20))
            .await
            .unwrap(),
        (0, false)
    );
    let after = list_model(&s, conn, "m").await;
    for (b, a) in before.iter().zip(&after) {
        // Metadata, hash and times stay. Only the data goes.
        assert_eq!(
            (
                &b.id,
                &b.external_id,
                &b.data_hash,
                b.created_at,
                b.updated_at,
                b.deleted_at
            ),
            (
                &a.id,
                &a.external_id,
                &a.data_hash,
                a.created_at,
                a.updated_at,
                a.deleted_at
            )
        );
    }
    assert_eq!(after[0].data, "");
    assert_eq!(after[1].data, "");
    assert_eq!(after[2].data, before[2].data);
    assert_eq!(after[0].pruned_at, Some(t(20)));
    assert_eq!(after[1].pruned_at, Some(t(20)));
    assert_eq!(after[2].pruned_at, None);
    // Another model is not pruned.
    assert_ne!(list_model(&s, conn, "n").await[0].data, "");
    // The same data again: unchanged, and the data comes back.
    let out = s
        .upsert_records(conn, "m", vec![write(conn, "b", "h")], t(10))
        .await
        .unwrap();
    assert_eq!(out, vec![("b".to_owned(), Change::Unchanged)]);
    let again = list_model(&s, conn, "m").await;
    assert_eq!(again[0].data, before[0].data);
    assert_eq!(again[0].updated_at, before[0].updated_at);
    assert_eq!(again[0].pruned_at, None);
    // New data: updated, as before.
    let out = s
        .upsert_records(conn, "m", vec![write(conn, "c", "h2")], t(11))
        .await
        .unwrap();
    assert_eq!(out, vec![("c".to_owned(), Change::Updated)]);
    let again = list_model(&s, conn, "m").await;
    let c = again.iter().find(|r| r.external_id == "c").unwrap();
    assert_eq!((c.pruned_at, c.data.is_empty()), (None, false));
    // An unknown connection fails.
    let r = s.prune_records(Uuid::new_v4(), "m", until, 10, t(20)).await;
    assert!(matches!(r, Err(Error::UnknownConnection(_))), "{r:?}");
}

/// A prune empties the first `limit` records with data, and tells if more
/// are left.
///
/// It checks each `until`, with a limit below, at and above the count. Some
/// records have the same time. Some before `until` have no data, and one of
/// those has its data back.
pub async fn record_prune_tells_if_more_remain(s: Arc<dyn Store>) {
    let conn = new_connection(&s).await;
    for last in 0..6_usize {
        for limit in 0..=7_u32 {
            let model = format!("m-{last}-{limit}");
            let m = model.as_str();
            for (at, names) in [(0, ["a", "b", "c"]), (1, ["d", "e", "f"])] {
                let rows = names.iter().map(|n| write(conn, n, "h")).collect();
                s.upsert_records(conn, m, rows, t(at)).await.unwrap();
            }
            let start = list_model(&s, conn, m).await;
            assert_eq!(start.len(), 6);
            // The second and the third record have no data, and a save puts
            // back the data of the first one.
            let out = s.prune_records(conn, m, cursor_of(&start[2]), 10, t(5));
            assert_eq!(out.await.unwrap(), (3, false));
            let first = vec![write(conn, &start[0].external_id, "h")];
            s.upsert_records(conn, m, first, t(6)).await.unwrap();

            let before = list_model(&s, conn, m).await;
            let due: Vec<Uuid> = before[..=last]
                .iter()
                .filter(|r| !r.data.is_empty())
                .map(|r| r.id)
                .collect();
            let n = due.len().min(limit as usize);
            let out = s
                .prune_records(conn, m, cursor_of(&before[last]), limit, t(7))
                .await
                .unwrap();
            assert_eq!(
                out,
                (n as u64, due.len() > n),
                "until {last}, limit {limit}"
            );
            for (b, a) in before.iter().zip(list_model(&s, conn, m).await) {
                let data = if due[..n].contains(&b.id) {
                    ""
                } else {
                    &b.data
                };
                assert_eq!(a.data, data, "until {last}, limit {limit}");
            }
        }
    }
}

pub async fn record_purge_removes_one_model(s: Arc<dyn Store>) {
    let conn = new_connection(&s).await;
    s.upsert_records(
        conn,
        "m",
        vec![write(conn, "a", "h"), write(conn, "b", "h")],
        t(0),
    )
    .await
    .unwrap();
    s.upsert_records(conn, "n", vec![write(conn, "a", "h")], t(0))
        .await
        .unwrap();
    assert_eq!(s.purge_records(conn, "m").await.unwrap(), 2);
    assert!(list_model(&s, conn, "m").await.is_empty());
    assert_eq!(list_model(&s, conn, "n").await.len(), 1);
    assert_eq!(s.purge_records(conn, "m").await.unwrap(), 0);
    // After a purge, a record is new again.
    let out = s
        .upsert_records(conn, "m", vec![write(conn, "a", "h")], t(1))
        .await
        .unwrap();
    assert_eq!(out, vec![("a".to_owned(), Change::Added)]);
    let r = s.purge_records(Uuid::new_v4(), "m").await;
    assert!(matches!(r, Err(Error::UnknownConnection(_))), "{r:?}");
}

pub async fn environments_are_isolated(s: Arc<dyn Store>) {
    let (e1, e2) = (env(), env());
    s.insert_integration(integration(&e1, "gh")).await.unwrap();
    s.insert_integration(integration(&e2, "gh")).await.unwrap();
    s.upsert_connection(connection(&e1, "gh", "c1"))
        .await
        .unwrap();
    assert!(s.get_connection(&e2, "gh", "c1").await.unwrap().is_none());
    assert_eq!(
        s.list_connections(&e2, &ConnectionFilter::default())
            .await
            .unwrap()
            .len(),
        0
    );
    assert!(s.delete_integration(&e2, "gh").await.unwrap());
    assert!(s.get_connection(&e1, "gh", "c1").await.unwrap().is_some());
    assert_eq!(s.list_integrations(&e1).await.unwrap().len(), 1);
}

fn grant(env: &str, parent: Option<Uuid>, created: i64, max_uses: Option<u64>) -> GrantRow {
    GrantRow {
        id: Uuid::new_v4(),
        environment: env.to_owned(),
        parent_id: parent,
        display_name: format!("agent-{created}"),
        end_user_id: "owner-1".to_owned(),
        token_hash: format!("grant-{}", Uuid::new_v4().simple()),
        integrations: vec![
            GrantIntegration::new("github", false),
            GrantIntegration {
                methods: Some(vec!["GET".to_owned(), "POST".to_owned()]),
                paths: Some(vec!["/issues/**".to_owned()]),
                tools: Some(vec!["create-issue".to_owned()]),
                rate: Some(RateWindow {
                    calls: 2,
                    window_ms: 10,
                }),
                ..GrantIntegration::new("linear", true)
            },
        ],
        expires_at: t(10_000),
        require_purpose: false,
        approval: ApprovalMode::None,
        max_uses,
        uses: 0,
        created_at: t(created),
        revoked_at: None,
        last_used_at: None,
        require_dpop: false,
        dpop_jkt: None,
        actor: None,
    }
}

pub async fn end_user_grants_are_a_part_of_the_list(s: Arc<dyn Store>) {
    let (e, other) = (env(), env());
    // Ids that differ only in case, in a space at the end or in a wildcard
    // are different end users. The rows go in out of creation order, and
    // two of them have the same time: the id decides.
    let users = ["owner-1", "Owner-1", "owner-1 ", "owner-%", "", "ünï"];
    let mut rows = Vec::new();
    for (i, created) in [7, 3, 5, 3].into_iter().enumerate() {
        for user in users {
            let mut g = grant(&e, None, created, None);
            user.clone_into(&mut g.end_user_id);
            // Revoked and expired grants are in the list too.
            g.revoked_at = (i == 1).then(|| t(9));
            if i == 2 {
                g.expires_at = t(6);
            }
            s.insert_grant(g.clone()).await.unwrap();
            rows.push(g);
        }
    }
    let child = grant(&e, Some(rows[0].id), 8, Some(5));
    s.insert_grant(child).await.unwrap();
    let elsewhere = grant(&other, None, 1, None);
    s.insert_grant(elsewhere.clone()).await.unwrap();

    let all = s.list_grants(&e).await.unwrap();
    assert_eq!(all.len(), 25);
    for user in users {
        let want: Vec<GrantRow> = all
            .iter()
            .filter(|g| g.end_user_id == user)
            .cloned()
            .collect();
        assert_eq!(want.len(), if user == "owner-1" { 5 } else { 4 });
        assert_eq!(s.list_end_user_grants(&e, user).await.unwrap(), want);
    }
    assert_eq!(
        s.list_end_user_grants(&other, "owner-1").await.unwrap(),
        vec![elsewhere]
    );
    assert_eq!(
        s.list_end_user_grants(&e, "nobody").await.unwrap(),
        Vec::new()
    );
    assert_eq!(
        s.list_end_user_grants(&env(), "owner-1").await.unwrap(),
        Vec::new()
    );
}

/// `get_grants` gives the full row of each id in the environment, as
/// `get_grant` does, and no row for an id of another environment or an
/// unknown id.
pub async fn grants_by_id(s: Arc<dyn Store>) {
    let (e, other) = (env(), env());
    let root = grant(&e, None, 2, None);
    let mut child = grant(&e, Some(root.id), 3, Some(5));
    child.revoked_at = Some(t(9));
    child.actor = Some(GrantActor {
        issuer: "https://idp.example.com".to_owned(),
        subject: "agent-1".to_owned(),
    });
    let mut expired = grant(&e, None, 1, None);
    expired.expires_at = t(2);
    let left_out = grant(&e, None, 4, None);
    let elsewhere = grant(&other, None, 1, None);
    for g in [&root, &child, &expired, &left_out, &elsewhere] {
        s.insert_grant(g.clone()).await.unwrap();
    }
    let sorted = |mut rows: Vec<GrantRow>| {
        rows.sort_by_key(|r| r.id);
        rows
    };
    // Each row is the row of `get_grant`, also for a revoked and an expired
    // grant. The other grants of the environment are not in the reply.
    let ids = [expired.id, child.id, root.id];
    let got = sorted(s.get_grants(&e, &ids).await.unwrap());
    assert_eq!(got, sorted(vec![root.clone(), child.clone(), expired]));
    for g in got {
        assert_eq!(s.get_grant(&e, g.id).await.unwrap(), Some(g));
    }
    // Another environment, an unknown id: no row. A repeated id: one row.
    let ids = [root.id, elsewhere.id, Uuid::new_v4(), root.id];
    assert_eq!(s.get_grants(&e, &ids).await.unwrap(), vec![root.clone()]);
    assert_eq!(
        s.get_grants(&other, &ids).await.unwrap(),
        vec![elsewhere.clone()]
    );
    assert!(s.get_grants(&env(), &ids).await.unwrap().is_empty());
    // No ids: no rows.
    assert!(s.get_grants(&e, &[]).await.unwrap().is_empty());
}

pub async fn grants(s: Arc<dyn Store>) {
    let e = env();
    let other = env();
    let root = grant(&e, None, 2, None);
    let child = grant(&e, Some(root.id), 3, Some(5));
    let elsewhere = grant(&other, None, 1, None);
    for r in [root.clone(), child.clone(), elsewhere.clone()] {
        s.insert_grant(r).await.unwrap();
    }
    // The same token hash twice is a conflict.
    let mut dup = grant(&e, None, 4, None);
    dup.token_hash.clone_from(&root.token_hash);
    assert!(matches!(s.insert_grant(dup).await, Err(Error::Conflict(_))));
    // A parent must exist in the same environment.
    let orphan = grant(&e, Some(Uuid::new_v4()), 5, None);
    assert!(matches!(
        s.insert_grant(orphan).await,
        Err(Error::UnknownGrant(_))
    ));
    let cross = grant(&other, Some(root.id), 5, None);
    assert!(matches!(
        s.insert_grant(cross).await,
        Err(Error::UnknownGrant(_))
    ));

    assert_eq!(
        s.list_grants(&e).await.unwrap(),
        vec![root.clone(), child.clone()]
    );
    assert_eq!(s.list_grants(&other).await.unwrap(), vec![elsewhere]);
    assert_eq!(
        s.get_grant_by_hash(&child.token_hash).await.unwrap(),
        Some(child.clone())
    );
    assert_eq!(s.get_grant_by_hash("nope").await.unwrap(), None);
    assert_eq!(s.get_grant(&e, root.id).await.unwrap(), Some(root.clone()));
    assert_eq!(s.get_grant(&other, root.id).await.unwrap(), None);

    // Revocation keeps the first time and is per environment.
    assert!(!s.revoke_grant(&other, root.id, t(20)).await.unwrap());
    assert!(s.revoke_grant(&e, root.id, t(20)).await.unwrap());
    assert!(s.revoke_grant(&e, root.id, t(30)).await.unwrap());
    let got = s.get_grant(&e, root.id).await.unwrap().unwrap();
    assert_eq!(got.revoked_at, Some(t(20)));
    assert!(!s.revoke_grant(&e, Uuid::new_v4(), t(20)).await.unwrap());
}

pub async fn grant_charges_are_all_or_nothing(s: Arc<dyn Store>) {
    let e = env();
    let root = grant(&e, None, 1, Some(3));
    let child = grant(&e, Some(root.id), 2, Some(1));
    s.insert_grant(root.clone()).await.unwrap();
    s.insert_grant(child.clone()).await.unwrap();

    // One call through the child charges both.
    assert!(
        s.charge_grants(
            &[GrantCharge::plain(root.id), GrantCharge::plain(child.id)],
            t(5)
        )
        .await
        .unwrap()
    );
    let r = s.get_grant(&e, root.id).await.unwrap().unwrap();
    let c = s.get_grant(&e, child.id).await.unwrap().unwrap();
    assert_eq!((r.uses, c.uses), (1, 1));
    assert_eq!(c.last_used_at, Some(t(5)));

    // The child is spent, so the second charge fails and the root keeps
    // its count.
    assert!(
        !s.charge_grants(
            &[GrantCharge::plain(root.id), GrantCharge::plain(child.id)],
            t(6)
        )
        .await
        .unwrap()
    );
    let r = s.get_grant(&e, root.id).await.unwrap().unwrap();
    assert_eq!(r.uses, 1);
    assert_eq!(r.last_used_at, Some(t(5)));

    // The root alone still has calls, up to its limit.
    assert!(
        s.charge_grants(&[GrantCharge::plain(root.id)], t(7))
            .await
            .unwrap()
    );
    assert!(
        s.charge_grants(&[GrantCharge::plain(root.id)], t(8))
            .await
            .unwrap()
    );
    assert!(
        !s.charge_grants(&[GrantCharge::plain(root.id)], t(9))
            .await
            .unwrap()
    );
    assert_eq!(s.get_grant(&e, root.id).await.unwrap().unwrap().uses, 3);

    // A revoked grant takes no charge. No limit means no limit.
    let open = grant(&e, None, 3, None);
    s.insert_grant(open.clone()).await.unwrap();
    for i in 0..4 {
        assert!(
            s.charge_grants(&[GrantCharge::plain(open.id)], t(10 + i))
                .await
                .unwrap()
        );
    }
    s.revoke_grant(&e, open.id, t(20)).await.unwrap();
    assert!(
        !s.charge_grants(&[GrantCharge::plain(open.id)], t(21))
            .await
            .unwrap()
    );
    // An unknown grant takes no charge.
    assert!(
        !s.charge_grants(&[GrantCharge::plain(Uuid::new_v4())], t(22))
            .await
            .unwrap()
    );
}

pub async fn grant_rate_windows(s: Arc<dyn Store>) {
    let e = env();
    let root = grant(&e, None, 1, None);
    let child = grant(&e, Some(root.id), 2, Some(10));
    s.insert_grant(root.clone()).await.unwrap();
    s.insert_grant(child.clone()).await.unwrap();
    let window = |calls, window_ms| {
        Some(RateCharge {
            integration: "linear".to_owned(),
            window: RateWindow { calls, window_ms },
        })
    };
    let both = |root_calls| {
        vec![
            GrantCharge {
                id: root.id,
                rate: window(root_calls, 10_000_000),
            },
            GrantCharge {
                id: child.id,
                rate: window(2, 1_000_000),
            },
        ]
    };
    assert!(s.list_grant_windows(&[root.id]).await.unwrap().is_empty());
    assert!(s.list_grant_windows(&[]).await.unwrap().is_empty());

    // Two calls fill the window of the child. The third call fails, and
    // charges neither grant nor the window of the root.
    assert!(s.charge_grants(&both(5), t(100)).await.unwrap());
    assert!(s.charge_grants(&both(5), t(400)).await.unwrap());
    assert!(!s.charge_grants(&both(5), t(900)).await.unwrap());
    let r = s.get_grant(&e, root.id).await.unwrap().unwrap();
    let c = s.get_grant(&e, child.id).await.unwrap().unwrap();
    assert_eq!((r.uses, c.uses), (2, 2));
    let rows = s.list_grant_windows(&[root.id, child.id]).await.unwrap();
    assert_eq!(rows.len(), 2);
    for w in &rows {
        assert_eq!(w.integration, "linear");
        assert_eq!(w.window_start, t(100));
        assert_eq!(w.uses, 2);
    }
    // Each integration has its own window.
    let other = vec![GrantCharge {
        id: child.id,
        rate: Some(RateCharge {
            integration: "github".to_owned(),
            window: RateWindow {
                calls: 1,
                window_ms: 1_000_000,
            },
        }),
    }];
    assert!(s.charge_grants(&other, t(901)).await.unwrap());
    assert!(!s.charge_grants(&other, t(902)).await.unwrap());
    assert_eq!(s.list_grant_windows(&[child.id]).await.unwrap().len(), 2);

    // A call that read the time before the window started, and is charged
    // after it, counts in the window. It does not open the window again.
    assert!(!s.charge_grants(&both(5), t(99)).await.unwrap());
    assert!(!s.charge_grants(&both(5), t(400)).await.unwrap());
    let rows = s.list_grant_windows(&[child.id]).await.unwrap();
    let linear = rows.iter().find(|w| w.integration == "linear").unwrap();
    assert_eq!((linear.window_start, linear.uses), (t(100), 2));

    // A new window starts when the last one ended.
    assert!(s.charge_grants(&both(5), t(1_100)).await.unwrap());
    let rows = s.list_grant_windows(&[child.id]).await.unwrap();
    let linear = rows.iter().find(|w| w.integration == "linear").unwrap();
    assert_eq!((linear.window_start, linear.uses), (t(1_100), 1));
    // The root window ran on: 3 uses since t(100), and a limit of 3 stops it.
    assert!(!s.charge_grants(&both(3), t(1_200)).await.unwrap());
    let rows = s.list_grant_windows(&[root.id]).await.unwrap();
    assert_eq!((rows[0].window_start, rows[0].uses), (t(100), 3));
    // The windows of other grants do not show.
    assert!(
        s.list_grant_windows(&[Uuid::new_v4()])
            .await
            .unwrap()
            .is_empty()
    );
}

pub async fn grant_calls(s: Arc<dyn Store>) {
    let e = env();
    let g = grant(&e, None, 1, None);
    s.insert_grant(g.clone()).await.unwrap();
    let call = |at: i64, verdict: u8| GrantCallRow {
        id: Uuid::new_v4(),
        environment: e.clone(),
        grant_id: g.id,
        integration: "github".to_owned(),
        connection_id: Some("conn-1".to_owned()),
        method: "GET".to_owned(),
        path: "/user/repos".to_owned(),
        status: (verdict == 0).then_some(200),
        verdict,
        at: t(at),
        goal: None,
        intent: None,
    };
    let a = call(5, 0);
    let b = call(6, 5);
    let c = call(7, 0);
    for r in [a.clone(), b.clone(), c.clone()] {
        s.insert_grant_call(r).await.unwrap();
    }
    // Newest first, with a limit.
    assert_eq!(
        s.list_grant_calls(&e, g.id, 2).await.unwrap(),
        vec![c.clone(), b.clone()]
    );
    assert_eq!(s.list_grant_calls(&e, g.id, 10).await.unwrap().len(), 3);
    assert!(
        s.list_grant_calls(&env(), g.id, 10)
            .await
            .unwrap()
            .is_empty()
    );
}

/// A decoy (ADR 0069) is a grant with no integration.
pub async fn a_grant_with_no_integration_round_trips(s: Arc<dyn Store>) {
    let e = env();
    let decoy = GrantRow {
        integrations: Vec::new(),
        ..grant(&e, None, 1, None)
    };
    s.insert_grant(decoy.clone()).await.unwrap();
    assert_eq!(
        s.get_grant_by_hash(&decoy.token_hash).await.unwrap(),
        Some(decoy.clone())
    );
    let charge = [GrantCharge {
        id: decoy.id,
        rate: None,
    }];
    assert!(s.charge_grants(&charge, t(5)).await.unwrap());
    let got = s.get_grant(&e, decoy.id).await.unwrap().unwrap();
    assert_eq!((got.uses, got.last_used_at), (1, Some(t(5))));
    assert!(s.revoke_grant(&e, decoy.id, t(6)).await.unwrap());
    assert!(!s.charge_grants(&charge, t(7)).await.unwrap());
}

pub async fn grant_dpop_binds_once(s: Arc<dyn Store>) {
    let e = env();
    let bound = GrantRow {
        require_dpop: true,
        dpop_jkt: Some("jkt-bound".to_owned()),
        ..grant(&e, None, 1, None)
    };
    let open = GrantRow {
        require_dpop: true,
        ..grant(&e, None, 2, None)
    };
    let bearer = grant(&e, None, 3, None);
    for g in [bound.clone(), open.clone(), bearer.clone()] {
        s.insert_grant(g).await.unwrap();
    }
    // Both fields round-trip.
    assert_eq!(
        s.get_grant(&e, bound.id).await.unwrap(),
        Some(bound.clone())
    );
    assert_eq!(s.get_grant(&e, open.id).await.unwrap(), Some(open.clone()));
    // A bound grant keeps its key. A bearer grant takes no key.
    assert!(!s.bind_grant_key(&e, bound.id, "jkt-x").await.unwrap());
    assert!(!s.bind_grant_key(&e, bearer.id, "jkt-x").await.unwrap());
    let got = s.get_grant(&e, bearer.id).await.unwrap().unwrap();
    assert_eq!(got.dpop_jkt, None);
    // Another environment and an unknown grant change nothing.
    assert!(!s.bind_grant_key(&env(), open.id, "jkt-x").await.unwrap());
    assert!(!s.bind_grant_key(&e, Uuid::new_v4(), "jkt-x").await.unwrap());
    // The first bind wins.
    assert!(s.bind_grant_key(&e, open.id, "jkt-first").await.unwrap());
    assert!(!s.bind_grant_key(&e, open.id, "jkt-second").await.unwrap());
    let got = s.get_grant(&e, open.id).await.unwrap().unwrap();
    assert_eq!(got.dpop_jkt.as_deref(), Some("jkt-first"));
    assert_eq!(
        s.get_grant_by_hash(&open.token_hash).await.unwrap(),
        Some(got)
    );
}

pub async fn dpop_keys_round_trip(s: Arc<dyn Store>) {
    let e = env();
    let bound = ApiKeyRow {
        dpop_jkt: Some("jkt-key".to_owned()),
        ..api_key(&e, "bound", 1)
    };
    s.insert_api_key(bound.clone()).await.unwrap();
    assert_eq!(
        s.get_api_key_by_hash(&bound.key_hash).await.unwrap(),
        Some(bound.clone())
    );
    let plain = api_key(&e, "plain", 2);
    s.insert_api_key(plain.clone()).await.unwrap();
    assert_eq!(s.list_api_keys(&e).await.unwrap(), vec![bound, plain]);

    let f = McpRefreshFamilyRow {
        dpop_jkt: Some("jkt-family".to_owned()),
        ..family(&e, 1, 1_000)
    };
    let first = refresh_hash();
    s.insert_mcp_refresh_family(f.clone(), &first)
        .await
        .unwrap();
    let McpRefreshRotation::Rotated(got) = s
        .rotate_mcp_refresh_token(&e, &first, &refresh_hash(), t(5))
        .await
        .unwrap()
    else {
        panic!("the first rotation rotates");
    };
    assert_eq!(got.dpop_jkt.as_deref(), Some("jkt-family"));
}

pub async fn grant_actor_round_trips(s: Arc<dyn Store>) {
    let e = env();
    let root = GrantRow {
        actor: Some(GrantActor {
            issuer: "https://spire.example.org".to_owned(),
            subject: "spiffe://example.org/ns/agents/sa/planner 週".to_owned(),
        }),
        ..grant(&e, None, 1, None)
    };
    s.insert_grant(root.clone()).await.unwrap();
    assert_eq!(s.get_grant(&e, root.id).await.unwrap(), Some(root.clone()));
    assert_eq!(
        s.get_grant_by_hash(&root.token_hash).await.unwrap(),
        Some(root.clone())
    );
    let child = GrantRow {
        actor: Some(GrantActor {
            issuer: "https://spire.example.org".to_owned(),
            subject: "spiffe://example.org/ns/agents/sa/coder".to_owned(),
        }),
        ..grant(&e, Some(root.id), 2, None)
    };
    s.insert_grant(child.clone()).await.unwrap();
    let plain = grant(&e, None, 3, None);
    s.insert_grant(plain.clone()).await.unwrap();
    let listed = s.list_grants(&e).await.unwrap();
    assert_eq!(listed, vec![root, child, plain.clone()]);
    assert_eq!(
        s.get_grant(&e, plain.id).await.unwrap().unwrap().actor,
        None
    );
}

pub async fn grant_approval_mode_round_trips(s: Arc<dyn Store>) {
    let e = env();
    for (i, mode) in [ApprovalMode::None, ApprovalMode::Writes, ApprovalMode::All]
        .into_iter()
        .enumerate()
    {
        let g = GrantRow {
            approval: mode,
            ..grant(&e, None, i64::try_from(i).unwrap(), None)
        };
        s.insert_grant(g.clone()).await.unwrap();
        assert_eq!(s.get_grant(&e, g.id).await.unwrap(), Some(g.clone()));
        assert_eq!(
            s.get_grant_by_hash(&g.token_hash)
                .await
                .unwrap()
                .unwrap()
                .approval,
            mode
        );
    }
}

fn approval(env: &str, grant_id: Uuid, hash: &str, created: i64) -> GrantApprovalRow {
    GrantApprovalRow {
        id: Uuid::new_v4(),
        environment: env.to_owned(),
        grant_id,
        integration: "linear".to_owned(),
        method: "POST".to_owned(),
        path: "/issues".to_owned(),
        call_hash: hash.to_owned(),
        goal: Some("file the bug".to_owned()),
        intent: None,
        state: ApprovalState::Pending,
        created_at: t(created),
        expires_at: t(created + 900),
        decided_at: None,
        used_at: None,
    }
}

pub async fn grant_approvals(s: Arc<dyn Store>) {
    let e = env();
    let g = grant(&e, None, 1, None);
    s.insert_grant(g.clone()).await.unwrap();
    let a = approval(&e, g.id, "h1", 10);
    assert_eq!(s.park_grant_approval(a.clone()).await.unwrap(), a);
    assert_eq!(
        s.get_grant_approval(&e, a.id).await.unwrap(),
        Some(a.clone())
    );
    assert_eq!(s.get_grant_approval(&env(), a.id).await.unwrap(), None);
    let same_id = GrantApprovalRow {
        id: a.id,
        ..approval(&e, g.id, "h9", 10)
    };
    assert!(matches!(
        s.park_grant_approval(same_id).await,
        Err(Error::Conflict(_))
    ));
    // The grant must be in the same environment.
    let stray = approval(&env(), g.id, "h1", 10);
    assert!(matches!(
        s.park_grant_approval(stray).await,
        Err(Error::UnknownGrant(_))
    ));

    // An equal call gets the live request. After its end, it gets a new
    // one, and the newest request of a call wins.
    let equal = approval(&e, g.id, "h1", 909);
    assert_eq!(s.park_grant_approval(equal.clone()).await.unwrap(), a);
    assert_eq!(s.get_grant_approval(&e, equal.id).await.unwrap(), None);
    let newer = approval(&e, g.id, "h1", 910);
    let other_call = approval(&e, g.id, "h2", 920);
    for row in [&newer, &other_call] {
        assert_eq!(s.park_grant_approval(row.clone()).await.unwrap(), *row);
    }
    assert_eq!(
        s.find_grant_approval(&e, g.id, "h1").await.unwrap(),
        Some(newer.clone())
    );
    assert_eq!(s.find_grant_approval(&e, g.id, "h3").await.unwrap(), None);
    assert_eq!(
        s.find_grant_approval(&env(), g.id, "h1").await.unwrap(),
        None
    );
    assert_eq!(
        s.find_grant_approval(&e, Uuid::new_v4(), "h1")
            .await
            .unwrap(),
        None
    );

    // A decision needs a pending request whose time did not end.
    assert!(
        !s.decide_grant_approval(&e, a.id, ApprovalState::Approved, t(910), t(1200))
            .await
            .unwrap()
    );
    assert!(
        s.decide_grant_approval(&e, a.id, ApprovalState::Approved, t(100), t(400))
            .await
            .unwrap()
    );
    assert!(
        !s.decide_grant_approval(&e, a.id, ApprovalState::Denied, t(101), t(400))
            .await
            .unwrap()
    );
    assert!(
        !s.decide_grant_approval(&env(), newer.id, ApprovalState::Denied, t(101), t(400))
            .await
            .unwrap()
    );
    let decided = s.get_grant_approval(&e, a.id).await.unwrap().unwrap();
    assert_eq!(decided.state, ApprovalState::Approved);
    assert_eq!(decided.decided_at, Some(t(100)));
    assert_eq!(decided.expires_at, t(400));
    assert_eq!(decided.used_at, None);
    assert!(
        s.decide_grant_approval(&e, newer.id, ApprovalState::Denied, t(100), t(400))
            .await
            .unwrap()
    );

    // An approval is used once, before its time ends, and only when approved.
    assert!(!s.use_grant_approval(&e, newer.id, t(150)).await.unwrap());
    assert!(
        !s.use_grant_approval(&e, other_call.id, t(150))
            .await
            .unwrap()
    );
    assert!(!s.use_grant_approval(&env(), a.id, t(150)).await.unwrap());
    assert!(!s.use_grant_approval(&e, a.id, t(400)).await.unwrap());
    assert!(s.use_grant_approval(&e, a.id, t(150)).await.unwrap());
    assert!(!s.use_grant_approval(&e, a.id, t(151)).await.unwrap());
    assert_eq!(
        s.get_grant_approval(&e, a.id)
            .await
            .unwrap()
            .unwrap()
            .used_at,
        Some(t(150))
    );

    // The list is newest first, and filters by decision.
    let ids = |rows: Vec<GrantApprovalRow>| rows.into_iter().map(|r| r.id).collect::<Vec<_>>();
    assert_eq!(
        ids(s.list_grant_approvals(&e, None, None, 10).await.unwrap()),
        vec![other_call.id, newer.id, a.id]
    );
    assert_eq!(
        ids(s.list_grant_approvals(&e, None, None, 2).await.unwrap()),
        vec![other_call.id, newer.id]
    );
    assert_eq!(
        ids(s
            .list_grant_approvals(&e, Some(ApprovalState::Pending), None, 10)
            .await
            .unwrap()),
        vec![other_call.id]
    );
    assert_eq!(
        ids(s
            .list_grant_approvals(&e, Some(ApprovalState::Denied), None, 10)
            .await
            .unwrap()),
        vec![newer.id]
    );
    // `since` is a start that counts: a request of that time is in the list.
    let from = async |state, since, limit| {
        ids(s
            .list_grant_approvals(&e, state, Some(since), limit)
            .await
            .unwrap())
    };
    let start = newer.created_at;
    let us = chrono::Duration::microseconds(1);
    let all = vec![other_call.id, newer.id, a.id];
    assert_eq!(from(None, a.created_at, 10).await, all);
    assert_eq!(from(None, DateTime::UNIX_EPOCH, 10).await, all);
    assert_eq!(from(None, start, 10).await, all[..2]);
    assert_eq!(from(None, start, 1).await, all[..1]);
    assert_eq!(from(None, start + us, 10).await, all[..1]);
    assert_eq!(
        from(Some(ApprovalState::Denied), start, 10).await,
        all[1..2]
    );
    assert!(
        from(Some(ApprovalState::Denied), start + us, 10)
            .await
            .is_empty()
    );
    assert!(from(None, other_call.created_at + us, 10).await.is_empty());
    assert!(
        s.list_grant_approvals(&env(), None, None, 10)
            .await
            .unwrap()
            .is_empty()
    );
}

/// A decided request stays the request of its call until a call uses it or
/// its time ends. Another grant has its own requests.
pub async fn grant_approval_park_reads_the_decision(s: Arc<dyn Store>) {
    let e = env();
    let g = grant(&e, None, 1, None);
    let other = grant(&e, None, 2, None);
    s.insert_grant(g.clone()).await.unwrap();
    s.insert_grant(other.clone()).await.unwrap();

    let first = approval(&e, g.id, "h1", 10);
    s.park_grant_approval(first.clone()).await.unwrap();
    let elsewhere = approval(&e, other.id, "h1", 11);
    assert_eq!(
        s.park_grant_approval(elsewhere.clone()).await.unwrap(),
        elsewhere
    );
    assert!(
        s.decide_grant_approval(&e, first.id, ApprovalState::Approved, t(20), t(320))
            .await
            .unwrap()
    );
    let got = s
        .park_grant_approval(approval(&e, g.id, "h1", 30))
        .await
        .unwrap();
    assert_eq!((got.id, got.state), (first.id, ApprovalState::Approved));

    // A used approval is not live.
    assert!(s.use_grant_approval(&e, first.id, t(40)).await.unwrap());
    let second = approval(&e, g.id, "h1", 50);
    assert_eq!(s.park_grant_approval(second.clone()).await.unwrap(), second);

    // A denial holds until its time ends.
    assert!(
        s.decide_grant_approval(&e, second.id, ApprovalState::Denied, t(60), t(360))
            .await
            .unwrap()
    );
    let got = s
        .park_grant_approval(approval(&e, g.id, "h1", 359))
        .await
        .unwrap();
    assert_eq!((got.id, got.state), (second.id, ApprovalState::Denied));
    let third = approval(&e, g.id, "h1", 360);
    assert_eq!(s.park_grant_approval(third.clone()).await.unwrap(), third);
}

/// Equal calls that race share one request (issue #157).
pub async fn grant_approval_equal_calls_share_one_request(s: Arc<dyn Store>) {
    let e = env();
    let g = grant(&e, None, 1, None);
    s.insert_grant(g.clone()).await.unwrap();
    for round in 0..10 {
        let hash = format!("h{round}");
        let calls = (0..8).map(|_| s.park_grant_approval(approval(&e, g.id, &hash, 10)));
        let ids: BTreeSet<Uuid> = futures::future::join_all(calls)
            .await
            .into_iter()
            .map(|r| r.unwrap().id)
            .collect();
        assert_eq!(ids.len(), 1, "round {round}");
    }
    let rows = s.list_grant_approvals(&e, None, None, 100).await.unwrap();
    assert_eq!(rows.len(), 10);
}

pub async fn grant_purpose_round_trips(s: Arc<dyn Store>) {
    let e = env();
    let g = GrantRow {
        require_purpose: true,
        ..grant(&e, None, 1, None)
    };
    s.insert_grant(g.clone()).await.unwrap();
    assert_eq!(s.get_grant(&e, g.id).await.unwrap(), Some(g.clone()));
    let free = grant(&e, None, 2, None);
    s.insert_grant(free.clone()).await.unwrap();
    assert!(
        !s.get_grant(&e, free.id)
            .await
            .unwrap()
            .unwrap()
            .require_purpose
    );
    let with = GrantCallRow {
        id: Uuid::new_v4(),
        environment: e.clone(),
        grant_id: g.id,
        integration: "github".to_owned(),
        connection_id: None,
        method: "GET".to_owned(),
        path: "/user".to_owned(),
        status: Some(200),
        verdict: 0,
        at: t(5),
        goal: Some("Résumé der Woche: 週報 🗓".to_owned()),
        intent: Some("read the profile".to_owned()),
    };
    let without = GrantCallRow {
        id: Uuid::new_v4(),
        at: t(6),
        goal: None,
        intent: None,
        ..with.clone()
    };
    s.insert_grant_call(with.clone()).await.unwrap();
    s.insert_grant_call(without.clone()).await.unwrap();
    assert_eq!(
        s.list_grant_calls(&e, g.id, 10).await.unwrap(),
        vec![without.clone(), with.clone()]
    );
    assert_eq!(
        s.list_environment_grant_calls(&e, None, 10).await.unwrap(),
        vec![with, without]
    );
}

pub async fn environment_grant_calls_page_in_order(s: Arc<dyn Store>) {
    let e = env();
    let g1 = grant(&e, None, 1, None);
    let g2 = grant(&e, None, 1, None);
    s.insert_grant(g1.clone()).await.unwrap();
    s.insert_grant(g2.clone()).await.unwrap();
    let call = |grant_id: Uuid, at: i64, id: Uuid| GrantCallRow {
        id,
        environment: e.clone(),
        grant_id,
        integration: "github".to_owned(),
        connection_id: None,
        method: "POST".to_owned(),
        path: "/issues".to_owned(),
        status: None,
        verdict: 1,
        at: t(at),
        goal: None,
        intent: None,
    };
    // The times go back, as when a slow call ends after a fast one that
    // started later. The order is the order of the inserts.
    let rows = [
        call(g2.id, 9, Uuid::new_v4()),
        call(g1.id, 5, Uuid::new_v4()),
        call(g2.id, 5, Uuid::new_v4()),
        call(g1.id, 7, Uuid::new_v4()),
    ];
    for r in &rows {
        s.insert_grant_call(r.clone()).await.unwrap();
    }
    let other = env();
    s.insert_grant_call(GrantCallRow {
        environment: other.clone(),
        ..call(g1.id, 6, Uuid::new_v4())
    })
    .await
    .unwrap();
    assert_eq!(
        s.list_environment_grant_calls(&e, None, 10).await.unwrap(),
        rows
    );
    // Page by two: no row repeats and none is skipped.
    let first = s.list_environment_grant_calls(&e, None, 2).await.unwrap();
    assert_eq!(first, rows[..2]);
    let last = Some(rows[1].id);
    let second = s.list_environment_grant_calls(&e, last, 2).await.unwrap();
    assert_eq!(second, rows[2..]);
    let end = Some(rows[3].id);
    assert!(
        s.list_environment_grant_calls(&e, end, 2)
            .await
            .unwrap()
            .is_empty()
    );
    // A call that started before each row, but ended now, comes after the
    // cursor of the last row (issue 164).
    let late = call(g1.id, 1, Uuid::new_v4());
    s.insert_grant_call(late.clone()).await.unwrap();
    assert_eq!(
        s.list_environment_grant_calls(&e, end, 2).await.unwrap(),
        vec![late]
    );
    // A cursor that names no call of the environment is an error, not an
    // empty page.
    for (env, id) in [(&e, Uuid::new_v4()), (&other, rows[0].id)] {
        let got = s.list_environment_grant_calls(env, Some(id), 2).await;
        assert!(matches!(got, Err(Error::Invalid(_))), "{got:?}");
    }
    assert_eq!(
        s.list_environment_grant_calls(&other, None, 10)
            .await
            .unwrap()
            .len(),
        1
    );
}

fn api_key(env: &str, name: &str, created: i64) -> ApiKeyRow {
    ApiKeyRow {
        id: Uuid::new_v4(),
        environment: env.to_owned(),
        display_name: name.to_owned(),
        key_hash: format!("hash-{}", Uuid::new_v4().simple()),
        scopes: vec![
            "environment:connections:read".to_owned(),
            "environment:proxy".to_owned(),
        ],
        created_at: t(created),
        last_used_at: None,
        expires_at: None,
        dpop_jkt: None,
    }
}

pub async fn api_key_expiry(s: Arc<dyn Store>) {
    let e = env();
    let mut k = api_key(&e, "Signed in", 1);
    k.expires_at = Some(t(3_600));
    s.insert_api_key(k.clone()).await.unwrap();
    assert_eq!(
        s.get_api_key_by_hash(&k.key_hash).await.unwrap(),
        Some(k.clone())
    );
    assert_eq!(s.list_api_keys(&e).await.unwrap(), vec![k]);
}

fn mcp_request(env: &str, created: i64) -> McpAuthRequestRow {
    McpAuthRequestRow {
        id: Uuid::new_v4(),
        environment: env.to_owned(),
        client_id: "https://client.example/meta.json".to_owned(),
        client_name: "Example client".to_owned(),
        redirect_uri: "http://127.0.0.1:3000/cb".to_owned(),
        code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".to_owned(),
        resource: "https://sm.example/mcp".to_owned(),
        scope: Some("mcp".to_owned()),
        state: Some("st".to_owned()),
        created_at: t(created),
        expires_at: t(created + 600),
        decided_at: None,
        approval: None,
        code_hash: None,
        code_expires_at: None,
        code_used_at: None,
        client_refresh: true,
    }
}

fn family(env: &str, created: i64, life: i64) -> McpRefreshFamilyRow {
    McpRefreshFamilyRow {
        id: Uuid::new_v4(),
        environment: env.to_owned(),
        client_id: "https://client.example/meta.json".to_owned(),
        client_name: "Example client".to_owned(),
        resource: "https://sm.example/mcp".to_owned(),
        approval: json!({"kind": "mcp", "scopes": ["environment:mcp"], "expires_in_ms": 60_000}),
        access_id: None,
        created_at: t(created),
        expires_at: t(created + life),
        revoked_at: None,
        dpop_jkt: None,
    }
}

fn refresh_hash() -> String {
    format!("rt-{}", Uuid::new_v4().simple())
}

pub async fn mcp_refresh_rotation(s: Arc<dyn Store>) {
    let e = env();
    let other = env();
    let f = family(&e, 1, 1_000);
    let first = refresh_hash();
    s.insert_mcp_refresh_family(f.clone(), &first)
        .await
        .unwrap();
    assert!(matches!(
        s.insert_mcp_refresh_family(f.clone(), &refresh_hash())
            .await,
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        s.insert_mcp_refresh_family(family(&e, 1, 1_000), &first)
            .await,
        Err(Error::Conflict(_))
    ));
    let access = Uuid::new_v4();
    s.set_mcp_refresh_access(f.id, access).await.unwrap();
    s.set_mcp_refresh_access(Uuid::new_v4(), access)
        .await
        .unwrap();

    // Another environment does not see the token.
    let second = refresh_hash();
    assert_eq!(
        s.rotate_mcp_refresh_token(&other, &first, &second, t(10))
            .await
            .unwrap(),
        McpRefreshRotation::Unknown
    );
    assert_eq!(
        s.rotate_mcp_refresh_token(&e, "nope", &second, t(10))
            .await
            .unwrap(),
        McpRefreshRotation::Unknown
    );
    let mut want = f.clone();
    want.access_id = Some(access);
    assert_eq!(
        s.rotate_mcp_refresh_token(&e, &first, &second, t(10))
            .await
            .unwrap(),
        McpRefreshRotation::Rotated(want.clone())
    );
    let third = refresh_hash();
    assert_eq!(
        s.rotate_mcp_refresh_token(&e, &second, &third, t(20))
            .await
            .unwrap(),
        McpRefreshRotation::Rotated(want)
    );
    // The family ends at its expiry.
    assert_eq!(
        s.rotate_mcp_refresh_token(&e, &third, &refresh_hash(), t(1_001))
            .await
            .unwrap(),
        McpRefreshRotation::Unknown
    );
}

pub async fn mcp_refresh_reuse_revokes_the_family(s: Arc<dyn Store>) {
    let e = env();
    let f = family(&e, 1, 1_000);
    let first = refresh_hash();
    let second = refresh_hash();
    s.insert_mcp_refresh_family(f.clone(), &first)
        .await
        .unwrap();
    s.rotate_mcp_refresh_token(&e, &first, &second, t(10))
        .await
        .unwrap();
    // A second use of the first token revokes the family.
    match s
        .rotate_mcp_refresh_token(&e, &first, &refresh_hash(), t(20))
        .await
        .unwrap()
    {
        McpRefreshRotation::Reused(got) => {
            assert_eq!(got.id, f.id);
            assert_eq!(got.revoked_at, Some(t(20)));
        }
        other => panic!("{other:?}"),
    }
    // The current token is dead too.
    assert_eq!(
        s.rotate_mcp_refresh_token(&e, &second, &refresh_hash(), t(21))
            .await
            .unwrap(),
        McpRefreshRotation::Unknown
    );
    // A later reuse keeps the first revocation time.
    match s
        .rotate_mcp_refresh_token(&e, &first, &refresh_hash(), t(30))
        .await
        .unwrap()
    {
        McpRefreshRotation::Reused(got) => assert_eq!(got.revoked_at, Some(t(20))),
        other => panic!("{other:?}"),
    }
}

/// Pins the order of the checks of an MCP refresh rotation.
///
/// Clone class "MCP refresh rotation": `MemoryStore`, `PgStore` and
/// `SqliteStore` each write the same decision (ADR 0018, OAuth 2.1 section
/// 4.3.1). This case fails if the three copies drift: (1) a used token
/// revokes its family, also when the family is expired or revoked; (2) a
/// revoked or expired family gives `Unknown`; (3) a current token rotates.
/// A new token that exists is an error, and the old token stays current.
/// The kind of that error is different: `MemoryStore` gives `Conflict`, the
/// database stores give `Store`. The trait does not specify it.
pub async fn mcp_refresh_rotation_checks_reuse_first(s: Arc<dyn Store>) {
    let e = env();

    // A reuse after the expiry still revokes the family.
    let f = family(&e, 1, 100);
    let (first, second) = (refresh_hash(), refresh_hash());
    s.insert_mcp_refresh_family(f.clone(), &first)
        .await
        .unwrap();
    // One tick before the expiry, the token rotates.
    assert!(matches!(
        s.rotate_mcp_refresh_token(&e, &first, &second, t(100))
            .await
            .unwrap(),
        McpRefreshRotation::Rotated(_)
    ));
    match s
        .rotate_mcp_refresh_token(&e, &first, &refresh_hash(), t(500))
        .await
        .unwrap()
    {
        McpRefreshRotation::Reused(got) => {
            assert_eq!(got.id, f.id);
            assert_eq!(got.revoked_at, Some(t(500)));
        }
        other => panic!("{other:?}"),
    }

    // A reuse after a revoke keeps the time of the revoke.
    let g = family(&e, 1, 1_000);
    let (first, second) = (refresh_hash(), refresh_hash());
    s.insert_mcp_refresh_family(g.clone(), &first)
        .await
        .unwrap();
    s.rotate_mcp_refresh_token(&e, &first, &second, t(10))
        .await
        .unwrap();
    s.revoke_mcp_refresh_family(&e, &second, t(20))
        .await
        .unwrap()
        .unwrap();
    match s
        .rotate_mcp_refresh_token(&e, &first, &refresh_hash(), t(30))
        .await
        .unwrap()
    {
        McpRefreshRotation::Reused(got) => {
            assert_eq!(got.id, g.id);
            assert_eq!(got.revoked_at, Some(t(20)));
        }
        other => panic!("{other:?}"),
    }

    // A new token that exists is an error. The old token stays current.
    let h = family(&e, 1, 1_000);
    let (first, taken) = (refresh_hash(), refresh_hash());
    s.insert_mcp_refresh_family(h.clone(), &first)
        .await
        .unwrap();
    s.insert_mcp_refresh_family(family(&e, 1, 1_000), &taken)
        .await
        .unwrap();
    assert!(
        s.rotate_mcp_refresh_token(&e, &first, &taken, t(10))
            .await
            .is_err()
    );
    assert!(matches!(
        s.rotate_mcp_refresh_token(&e, &first, &refresh_hash(), t(11))
            .await
            .unwrap(),
        McpRefreshRotation::Rotated(_)
    ));
}

pub async fn mcp_refresh_revoke_and_purge(s: Arc<dyn Store>) {
    let e = env();
    let other = env();
    let f = family(&e, 1, 1_000);
    let first = refresh_hash();
    let second = refresh_hash();
    s.insert_mcp_refresh_family(f.clone(), &first)
        .await
        .unwrap();
    s.rotate_mcp_refresh_token(&e, &first, &second, t(10))
        .await
        .unwrap();
    assert_eq!(
        s.revoke_mcp_refresh_family(&other, &first, t(20))
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        s.revoke_mcp_refresh_family(&e, "nope", t(20))
            .await
            .unwrap(),
        None
    );
    // A used token revokes the family too.
    let got = s
        .revoke_mcp_refresh_family(&e, &first, t(20))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.id, f.id);
    assert_eq!(got.revoked_at, Some(t(20)));
    assert_eq!(
        s.revoke_mcp_refresh_family(&e, &second, t(30))
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        s.rotate_mcp_refresh_token(&e, &second, &refresh_hash(), t(31))
            .await
            .unwrap(),
        McpRefreshRotation::Unknown
    );

    // The purge deletes an expired family, and keeps a live one.
    let old = family(&e, 1, 100);
    let old_token = refresh_hash();
    let live = family(&e, 1, 1_000_000);
    let live_token = refresh_hash();
    s.insert_mcp_refresh_family(old.clone(), &old_token)
        .await
        .unwrap();
    s.insert_mcp_refresh_family(live.clone(), &live_token)
        .await
        .unwrap();
    let n = s.purge_expired(t(5_000)).await.unwrap();
    assert!(n >= 1, "{n}");
    assert_eq!(
        s.revoke_mcp_refresh_family(&e, &old_token, t(5_001))
            .await
            .unwrap(),
        None
    );
    // The hash of a purged token is free again.
    s.insert_mcp_refresh_family(family(&e, 6_000, 100), &old_token)
        .await
        .unwrap();
    assert!(
        s.revoke_mcp_refresh_family(&e, &live_token, t(5_001))
            .await
            .unwrap()
            .is_some()
    );
}

fn approve(code_hash: &str, until: i64) -> McpAuthDecision {
    McpAuthDecision {
        approval: Some(json!({"scopes": ["environment:connections:read"], "ttl": 3600})),
        code_hash: Some(code_hash.to_owned()),
        code_expires_at: Some(t(until)),
    }
}

const fn deny() -> McpAuthDecision {
    McpAuthDecision {
        approval: None,
        code_hash: None,
        code_expires_at: None,
    }
}

pub async fn mcp_auth_requests(s: Arc<dyn Store>) {
    let e = env();
    let other = env();
    let r = mcp_request(&e, 1);
    let mut no_extras = mcp_request(&e, 2);
    no_extras.scope = None;
    no_extras.state = None;
    no_extras.client_refresh = false;
    s.insert_mcp_auth_request(r.clone()).await.unwrap();
    s.insert_mcp_auth_request(no_extras.clone()).await.unwrap();
    assert!(matches!(
        s.insert_mcp_auth_request(r.clone()).await,
        Err(Error::Conflict(_))
    ));
    assert_eq!(
        s.get_mcp_auth_request(&e, r.id).await.unwrap(),
        Some(r.clone())
    );
    assert_eq!(
        s.get_mcp_auth_request(&e, no_extras.id).await.unwrap(),
        Some(no_extras.clone())
    );
    assert_eq!(s.get_mcp_auth_request(&other, r.id).await.unwrap(), None);
    assert_eq!(
        s.get_mcp_auth_request(&e, Uuid::new_v4()).await.unwrap(),
        None
    );

    // A decision needs the right environment and must come in time.
    let hash = format!("code-{}", Uuid::new_v4().simple());
    assert!(
        !s.decide_mcp_auth_request(&other, r.id, approve(&hash, 70), t(10))
            .await
            .unwrap()
    );
    assert!(
        !s.decide_mcp_auth_request(&e, r.id, approve(&hash, 700), t(601))
            .await
            .unwrap()
    );
    assert!(
        s.decide_mcp_auth_request(&e, r.id, approve(&hash, 70), t(10))
            .await
            .unwrap()
    );
    // One decision only.
    assert!(
        !s.decide_mcp_auth_request(&e, r.id, deny(), t(11))
            .await
            .unwrap()
    );
    let got = s.get_mcp_auth_request(&e, r.id).await.unwrap().unwrap();
    assert_eq!(got.decided_at, Some(t(10)));
    assert_eq!(got.approval, approve(&hash, 70).approval);
    assert_eq!(got.code_hash.as_deref(), Some(hash.as_str()));
    assert_eq!(got.code_expires_at, Some(t(70)));
    assert_eq!(got.code_used_at, None);

    assert!(
        s.decide_mcp_auth_request(&e, no_extras.id, deny(), t(12))
            .await
            .unwrap()
    );
    let got = s
        .get_mcp_auth_request(&e, no_extras.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.decided_at, Some(t(12)));
    assert_eq!(got.approval, None);
    assert_eq!(got.code_hash, None);
}

pub async fn mcp_auth_codes_are_single_use(s: Arc<dyn Store>) {
    let e = env();
    let r = mcp_request(&e, 1);
    let late = mcp_request(&e, 1);
    s.insert_mcp_auth_request(r.clone()).await.unwrap();
    s.insert_mcp_auth_request(late.clone()).await.unwrap();
    let hash = format!("code-{}", Uuid::new_v4().simple());
    let late_hash = format!("code-{}", Uuid::new_v4().simple());
    assert_eq!(s.take_mcp_auth_code(&hash, t(20)).await.unwrap(), None);
    s.decide_mcp_auth_request(&e, r.id, approve(&hash, 70), t(10))
        .await
        .unwrap();
    s.decide_mcp_auth_request(&e, late.id, approve(&late_hash, 70), t(10))
        .await
        .unwrap();

    let got = s.take_mcp_auth_code(&hash, t(20)).await.unwrap().unwrap();
    assert_eq!(got.id, r.id);
    assert_eq!(got.code_used_at, Some(t(20)));
    assert_eq!(s.take_mcp_auth_code(&hash, t(21)).await.unwrap(), None);
    assert_eq!(s.take_mcp_auth_code("nope", t(21)).await.unwrap(), None);
    // An expired code does not work, and stays unused.
    assert_eq!(s.take_mcp_auth_code(&late_hash, t(70)).await.unwrap(), None);
    let got = s.get_mcp_auth_request(&e, late.id).await.unwrap().unwrap();
    assert_eq!(got.code_used_at, None);
}

pub async fn mcp_auth_purge(s: Arc<dyn Store>) {
    let e = env();
    let old = mcp_request(&e, 1);
    let fresh = mcp_request(&e, 1_000_000);
    let coded = mcp_request(&e, 1);
    for r in [old.clone(), fresh.clone(), coded.clone()] {
        s.insert_mcp_auth_request(r).await.unwrap();
    }
    let hash = format!("code-{}", Uuid::new_v4().simple());
    // The code lives past the request.
    s.decide_mcp_auth_request(&e, coded.id, approve(&hash, 2_000), t(590))
        .await
        .unwrap();
    let n = s.purge_expired(t(1_000)).await.unwrap();
    assert!(n >= 1, "{n}");
    assert_eq!(s.get_mcp_auth_request(&e, old.id).await.unwrap(), None);
    assert!(
        s.get_mcp_auth_request(&e, fresh.id)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        s.get_mcp_auth_request(&e, coded.id)
            .await
            .unwrap()
            .is_some()
    );
    s.purge_expired(t(2_000)).await.unwrap();
    assert_eq!(s.get_mcp_auth_request(&e, coded.id).await.unwrap(), None);
}

pub async fn assertion_uses(s: Arc<dyn Store>) {
    let key = format!("jti-{}", Uuid::new_v4().simple());
    let other = format!("jti-{}", Uuid::new_v4().simple());
    // A far-future expiry: a purge of another test must not drop the row.
    let far = t(1_000_000_000);
    assert!(s.use_assertion(&key, far, t(0)).await.unwrap());
    assert!(!s.use_assertion(&key, far, t(1)).await.unwrap());
    // A replay with a later expiry is still a replay.
    assert!(!s.use_assertion(&key, t(2_000_000_000), t(2)).await.unwrap());
    assert!(s.use_assertion(&other, far, t(2)).await.unwrap());
    // A use whose kept time is over counts as a first use.
    let short = format!("jti-{}", Uuid::new_v4().simple());
    assert!(s.use_assertion(&short, t(10), t(0)).await.unwrap());
    assert!(!s.use_assertion(&short, t(10), t(9)).await.unwrap());
    assert!(s.use_assertion(&short, t(30), t(10)).await.unwrap());
    assert!(!s.use_assertion(&short, t(30), t(11)).await.unwrap());
    // The purge drops only the uses that are over.
    let gone = format!("jti-{}", Uuid::new_v4().simple());
    assert!(s.use_assertion(&gone, t(40), t(0)).await.unwrap());
    s.purge_expired(t(50)).await.unwrap();
    assert!(!s.use_assertion(&key, far, t(51)).await.unwrap());
    assert!(s.use_assertion(&gone, t(100), t(51)).await.unwrap());
}

pub async fn api_keys(s: Arc<dyn Store>) {
    let e = env();
    let other = env();
    let a = api_key(&e, "CI deploy", 2);
    let b = api_key(&e, "Backend", 1);
    let c = api_key(&other, "CI deploy", 3);
    for r in [a.clone(), b.clone(), c.clone()] {
        s.insert_api_key(r).await.unwrap();
    }
    // Names are unique in an environment, hashes everywhere.
    let mut dup = api_key(&e, "CI deploy", 4);
    assert!(matches!(
        s.insert_api_key(dup.clone()).await,
        Err(Error::Conflict(_))
    ));
    "Other".clone_into(&mut dup.display_name);
    dup.key_hash.clone_from(&a.key_hash);
    assert!(matches!(
        s.insert_api_key(dup).await,
        Err(Error::Conflict(_))
    ));

    assert_eq!(
        s.list_api_keys(&e).await.unwrap(),
        vec![b.clone(), a.clone()]
    );
    assert_eq!(s.list_api_keys(&other).await.unwrap(), vec![c.clone()]);
    assert_eq!(
        s.get_api_key_by_hash(&a.key_hash).await.unwrap(),
        Some(a.clone())
    );
    assert_eq!(s.get_api_key_by_hash("nope").await.unwrap(), None);

    s.touch_api_key(a.id, t(50)).await.unwrap();
    s.touch_api_key(Uuid::new_v4(), t(50)).await.unwrap();
    let got = s.get_api_key_by_hash(&a.key_hash).await.unwrap().unwrap();
    assert_eq!(got.last_used_at, Some(t(50)));

    // A delete needs the right environment.
    assert!(!s.delete_api_key(&other, a.id).await.unwrap());
    assert!(s.delete_api_key(&e, a.id).await.unwrap());
    assert!(!s.delete_api_key(&e, a.id).await.unwrap());
    assert_eq!(s.get_api_key_by_hash(&a.key_hash).await.unwrap(), None);
    assert_eq!(s.list_api_keys(&e).await.unwrap(), vec![b]);
    // The name is free again.
    s.insert_api_key(api_key(&e, "CI deploy", 9)).await.unwrap();
}

pub async fn environment_state(s: Arc<dyn Store>) {
    let e = env();
    assert_eq!(s.get_environment_state(&e).await.unwrap(), None);
    let mut row = EnvironmentStateRow {
        environment: e.clone(),
        webhook_signing_key: Some("sm1.k.sealed".to_owned()),
        updated_at: t(1),
    };
    s.put_environment_state(row.clone()).await.unwrap();
    assert_eq!(
        s.get_environment_state(&e).await.unwrap(),
        Some(row.clone())
    );
    row.webhook_signing_key = Some("sm1.k.other".to_owned());
    row.updated_at = t(2);
    s.put_environment_state(row.clone()).await.unwrap();
    assert_eq!(s.get_environment_state(&e).await.unwrap(), Some(row));
    assert_eq!(s.get_environment_state(&env()).await.unwrap(), None);
}

/// Lists all values of `column` with pages of `limit` values.
async fn all_sealed(
    s: &Arc<dyn Store>,
    column: SealedColumn,
    skip: &str,
    limit: u32,
) -> Vec<SealedValue> {
    let mut out: Vec<SealedValue> = Vec::new();
    loop {
        let after = out.last().map(|v| v.row.clone());
        let page = s
            .list_sealed(column, skip, after.as_deref(), limit)
            .await
            .unwrap();
        assert!(page.len() <= limit as usize);
        if page.is_empty() {
            return out;
        }
        out.extend(page);
    }
}

/// The key ids are unique: other tests can share the database.
pub async fn sealed_values(s: Arc<dyn Store>) {
    let e = env();
    let id = format!("k_{}", &Uuid::new_v4().simple().to_string()[..20]);
    let old = |n: &str| format!("sm1.{id}.{n}.x");
    let start = format!("sm1.{id}.");
    // `_` in a key id is not a pattern character.
    let near = format!("sm1.{}.n.x", id.replace('_', "-"));

    let mut row = integration(&e, "a");
    row.client_secret = Some(old("cs-a"));
    row.webhook_secret = Some(old("wh-a"));
    s.insert_integration(row.clone()).await.unwrap();
    let mut other = integration(&e, "b");
    other.client_secret = Some(near.clone());
    other.webhook_secret = None;
    s.insert_integration(other).await.unwrap();
    s.put_environment_state(EnvironmentStateRow {
        environment: e.clone(),
        webhook_signing_key: Some(old("env")),
        updated_at: t(1),
    })
    .await
    .unwrap();
    let mut conns = Vec::new();
    for name in ["c1", "c2", "c3"] {
        let mut c = connection(&e, "a", name);
        c.credentials = old(name);
        conns.push(s.upsert_connection(c).await.unwrap().row);
    }
    let conn = conns[0].id;
    let mut state = sync_state(conn, "sync");
    state.checkpoint = Some(old("cp"));
    s.put_sync_state(state.clone()).await.unwrap();
    let mut empty = sync_state(conn, "no-checkpoint");
    empty.checkpoint = None;
    s.put_sync_state(empty).await.unwrap();
    let mut records = Vec::new();
    for n in ["r1", "r2", "r3", "r4", "r5"] {
        let mut w = write(conn, n, n);
        w.data = old(n);
        records.push(w);
    }
    s.upsert_records(conn, "m", records, t(1)).await.unwrap();
    // A pruned record has no sealed value.
    let first = list_model(&s, conn, "m").await[0].clone();
    let until = Cursor {
        updated_at_us: first.updated_at.timestamp_micros(),
        id: first.id,
    };
    s.prune_records(conn, "m", until, 1, t(2)).await.unwrap();
    let hash = format!("state-{id}");
    let mut oauth = oauth_session(&e, &hash, t(4_000_000_000));
    oauth.code_verifier = Some(old("pkce"));
    s.insert_oauth_session(oauth).await.unwrap();

    let c = conn.to_string();
    let want: [(SealedColumn, usize, Vec<String>); 7] = [
        (SealedColumn::ClientSecret, 1, vec![e.clone(), "a".into()]),
        (
            SealedColumn::InboundWebhookSecret,
            1,
            vec![e.clone(), "a".into()],
        ),
        (SealedColumn::WebhookSigningKey, 1, vec![e.clone()]),
        (
            SealedColumn::Credentials,
            3,
            vec![e.clone(), "a".into(), "c1".into()],
        ),
        (SealedColumn::Checkpoint, 1, vec![c.clone(), "sync".into()]),
        (SealedColumn::Record, 4, vec![c, "m".into()]),
        (SealedColumn::PkceVerifier, 1, vec![hash.clone()]),
    ];
    for (column, n, row) in want {
        let count = |counts: Vec<(String, u64)>, id: &str| {
            counts
                .into_iter()
                .find_map(|(k, n)| (k == id).then_some(n))
                .unwrap_or(0)
        };
        let counts = s.count_sealed(column).await.unwrap();
        assert_eq!(count(counts, &id), n as u64, "{column:?}");

        // Each page size gives the same values, one time each.
        let mine = |v: &SealedValue| v.sealed.starts_with(&start);
        let mut found = all_sealed(&s, column, "sm1.no-key.", 2).await;
        found.retain(mine);
        assert_eq!(found.len(), n, "{column:?}");
        assert!(found[0].row.starts_with(&row), "{:?}", found[0].row);
        let mut large = all_sealed(&s, column, "sm1.no-key.", 1000).await;
        large.retain(mine);
        assert_eq!(large, found, "{column:?}");
        // `skip` leaves out the values of the key.
        let skipped = all_sealed(&s, column, &start, 1000).await;
        assert!(!skipped.iter().any(mine), "{column:?}");
        if column == SealedColumn::ClientSecret {
            assert!(skipped.iter().any(|v| v.sealed == near));
        }

        // A change with a stale value or an unknown row writes nothing.
        let to = |v: &SealedValue| v.sealed.replace(&id, &format!("new-{}", &id[2..]));
        let old_value = SealedChange {
            row: found[0].row.clone(),
            from: "sm1.k.stale.x".to_owned(),
            to: "sm1.k.lost.x".to_owned(),
        };
        let mut gone = found[0].row.clone();
        // The last part of a record row is a UUID.
        *gone.last_mut().unwrap() = Uuid::nil().to_string();
        let gone = SealedChange {
            row: gone,
            from: found[0].sealed.clone(),
            to: "sm1.k.lost.x".to_owned(),
        };
        let none = s
            .replace_sealed(column, vec![old_value, gone])
            .await
            .unwrap();
        assert_eq!(none, 0, "{column:?}");
        let changes = found
            .iter()
            .map(|v| SealedChange {
                row: v.row.clone(),
                from: v.sealed.clone(),
                to: to(v),
            })
            .collect();
        let written = s.replace_sealed(column, changes).await.unwrap();
        assert_eq!(written, n as u64, "{column:?}");
        let counts = s.count_sealed(column).await.unwrap();
        assert_eq!(count(counts, &id), 0, "{column:?}");
        assert_eq!(s.replace_sealed(column, vec![]).await.unwrap(), 0);
    }

    // The writes changed the sealed values only.
    let new = |n: &str| format!("sm1.new-{}.{n}.x", &id[2..]);
    row.client_secret = Some(new("cs-a"));
    row.webhook_secret = Some(new("wh-a"));
    assert_eq!(s.get_integration(&e, "a").await.unwrap(), Some(row));
    let env_state = s.get_environment_state(&e).await.unwrap().unwrap();
    assert_eq!(env_state.webhook_signing_key, Some(new("env")));
    assert_eq!(env_state.updated_at, t(1));
    for (name, before) in ["c1", "c2", "c3"].into_iter().zip(conns) {
        let after = s.get_connection(&e, "a", name).await.unwrap().unwrap();
        let want = ConnectionRow {
            credentials: new(name),
            ..before
        };
        assert_eq!(after, want);
    }
    state.checkpoint = Some(new("cp"));
    assert_eq!(s.get_sync_state(conn, "sync").await.unwrap(), Some(state));
    let after = list_model(&s, conn, "m").await;
    assert_eq!(after.len(), 5);
    for r in after {
        if r.id == first.id {
            assert_eq!(r.data, "");
        } else {
            assert_eq!(r.data, new(&r.external_id));
            assert_eq!(
                (r.updated_at, r.data_hash),
                (first.updated_at, r.external_id)
            );
        }
    }
    let oauth = s.take_oauth_session(&hash).await.unwrap().unwrap();
    assert_eq!(oauth.code_verifier, Some(new("pkce")));
}

/// Text with U+0000: Postgres `TEXT` and `JSONB` cannot hold it.
const NUL: &str = "a\0b";

/// The panic text has no row and no error text: a row can hold a hash or a
/// sealed value.
fn refused<T>(what: &str, result: Result<T, Error>) {
    match result {
        Err(Error::Invalid(m)) => assert!(m.contains("U+0000"), "{what}: another refusal"),
        Err(e) => panic!("{what}: {}", e.code()),
        Ok(_) => panic!("{what}: the store took the text"),
    }
}

/// No store takes U+0000 in a text, so a store change never finds text
/// that the new store cannot hold (issue 222).
pub async fn writes_refuse_nul_text(s: Arc<dyn Store>) {
    let e = env();
    let nul = || NUL.to_owned();

    let mut i = integration(&e, NUL);
    refused("unique_key", s.insert_integration(i.clone()).await);
    "gh".clone_into(&mut i.unique_key);
    s.insert_integration(i.clone()).await.unwrap();
    let mut bad = i.clone();
    bad.scopes.push(nul());
    refused("scopes", s.update_integration(bad).await);
    let mut bad = i.clone();
    bad.custom.insert(nul(), "v".to_owned());
    refused("custom", s.update_integration(bad).await);
    assert_eq!(s.get_integration(&e, "gh").await.unwrap(), Some(i));

    let good = connection(&e, "gh", "c1");
    let bad_rows: Vec<(&str, ConnectionRow)> = vec![
        ("connection_id", connection(&e, "gh", NUL)),
        (
            "metadata value",
            ConnectionRow {
                metadata: json!({"a": [{"b": NUL}]}),
                ..good.clone()
            },
        ),
        (
            "metadata key",
            ConnectionRow {
                metadata: json!({"a": {NUL: 1}}),
                ..good.clone()
            },
        ),
        (
            "connection_config",
            ConnectionRow {
                connection_config: json!({"note": NUL}),
                ..good.clone()
            },
        ),
        (
            "tags",
            ConnectionRow {
                tags: BTreeMap::from([("t".to_owned(), nul())]),
                ..good.clone()
            },
        ),
        (
            "end_user",
            ConnectionRow {
                end_user: Some(EndUser {
                    id: "u".to_owned(),
                    organization: Some(Organization {
                        id: "o".to_owned(),
                        display_name: Some(nul()),
                    }),
                    ..EndUser::default()
                }),
                ..good.clone()
            },
        ),
    ];
    for (what, row) in bad_rows {
        refused(what, s.upsert_connection(row).await);
    }
    // The six characters `\u0000` are text with no U+0000.
    let good = ConnectionRow {
        metadata: json!({"note": "\\u0000"}),
        ..good
    };
    let conn = s.upsert_connection(good).await.unwrap().row;
    let bad = ConnectionRow {
        metadata: json!({"note": NUL}),
        ..conn.clone()
    };
    refused("update_connection", s.update_connection(&bad).await);
    let stored = s.get_connection(&e, "gh", "c1").await.unwrap();
    assert_eq!(stored.as_ref(), Some(&conn));

    let mut session = connect_session(&e, &format!("h-{e}"), t(4_000_000_000));
    session.integrations_config_defaults = BTreeMap::from([(
        "gh".to_owned(),
        IntegrationDefaults {
            connection_config: serde_json::Map::from_iter([("k".to_owned(), json!(NUL))]),
            ..IntegrationDefaults::default()
        },
    )]);
    refused("connect session", s.insert_connect_session(session).await);
    let mut oauth = oauth_session(&e, &format!("s-{e}"), t(4_000_000_000));
    oauth.connection_config = json!({"note": NUL});
    refused("OAuth session", s.insert_oauth_session(oauth).await);

    // One bad record refuses the batch, before any write.
    let batch = vec![write(conn.id, "good", "h"), write(conn.id, NUL, "h")];
    refused(
        "record batch",
        s.upsert_records(conn.id, "m", batch, t(1)).await,
    );
    assert!(list_model(&s, conn.id, "m").await.is_empty());

    let mut state = sync_state(conn.id, "sync");
    state.last_error = Some(nul());
    refused("put_sync_state", s.put_sync_state(state.clone()).await);
    refused("set_sync_paused", s.set_sync_paused(state.clone()).await);
    let batch = vec![state.clone(), sync_state(conn.id, "good")];
    refused("set_syncs_paused", s.set_syncs_paused(batch).await);
    refused(
        "set_sync_frequency",
        s.set_sync_frequency(state.clone()).await,
    );
    refused("set_sync_checkpoint", s.set_sync_checkpoint(state).await);
    assert!(s.list_sync_states(conn.id).await.unwrap().is_empty());

    let mut key = api_key(&e, "key", 1);
    key.display_name = nul();
    refused("API key", s.insert_api_key(key).await);

    let g = grant(&e, None, 1, None);
    s.insert_grant(g.clone()).await.unwrap();
    let mut bad = grant(&e, None, 1, None);
    bad.end_user_id = nul();
    refused("grant end user", s.insert_grant(bad).await);
    let mut bad = grant(&e, None, 1, None);
    bad.integrations = vec![GrantIntegration {
        tools: Some(vec![nul()]),
        ..GrantIntegration::new("gh", true)
    }];
    refused("grant tools", s.insert_grant(bad).await);
    let mut held = approval(&e, g.id, "h", 1);
    held.path = nul();
    refused("approval", s.park_grant_approval(held).await);
    let call = GrantCallRow {
        id: Uuid::new_v4(),
        environment: e.clone(),
        grant_id: g.id,
        integration: nul(),
        connection_id: None,
        method: "GET".to_owned(),
        path: "/".to_owned(),
        status: None,
        verdict: 0,
        at: t(1),
        goal: None,
        intent: None,
    };
    refused("grant call", s.insert_grant_call(call).await);

    let mut request = mcp_request(&e, 1);
    request.state = Some(nul());
    refused("sign-in", s.insert_mcp_auth_request(request).await);
    let request = mcp_request(&e, 1);
    s.insert_mcp_auth_request(request.clone()).await.unwrap();
    let decision = McpAuthDecision {
        approval: Some(json!({"end_user_id": NUL})),
        ..approve(&refresh_hash(), 100)
    };
    let decided = s
        .decide_mcp_auth_request(&e, request.id, decision, t(2))
        .await;
    refused("sign-in decision", decided);
    let mut bad = family(&e, 1, 100);
    bad.client_name = nul();
    let added = s.insert_mcp_refresh_family(bad, &refresh_hash()).await;
    refused("refresh family", added);
}

/// No stored text has U+0000. So a lookup with it finds nothing, and it is
/// not a database error (issue 222).
pub async fn a_lookup_with_nul_finds_nothing(s: Arc<dyn Store>) {
    let e = env();
    s.insert_integration(integration(&e, "gh")).await.unwrap();
    let conn = s
        .upsert_connection(connection(&e, "gh", "c1"))
        .await
        .unwrap()
        .row;
    s.upsert_records(conn.id, "m", vec![write(conn.id, "r1", "h")], t(1))
        .await
        .unwrap();

    assert_eq!(s.get_integration(&e, NUL).await.unwrap(), None);
    assert!(!s.delete_integration(&e, NUL).await.unwrap());
    for (key, id) in [("gh", NUL), (NUL, "c1")] {
        assert_eq!(s.get_connection(&e, key, id).await.unwrap(), None);
        assert_eq!(s.delete_connection(&e, key, id).await.unwrap(), None);
    }
    let nul = || Some(NUL.to_owned());
    for filter in [
        ConnectionFilter {
            provider_config_key: nul(),
            ..ConnectionFilter::default()
        },
        ConnectionFilter {
            connection_id: nul(),
            ..ConnectionFilter::default()
        },
        ConnectionFilter {
            end_user_id: nul(),
            ..ConnectionFilter::default()
        },
        ConnectionFilter {
            connection_config: Some(("subdomain".to_owned(), NUL.to_owned())),
            ..ConnectionFilter::default()
        },
        ConnectionFilter {
            connection_config: Some((NUL.to_owned(), "acme".to_owned())),
            ..ConnectionFilter::default()
        },
    ] {
        let found = s.list_connections(&e, &filter).await.unwrap();
        assert!(found.is_empty(), "{filter:?}");
    }
    assert!(s.list_connection_keys(&e, NUL).await.unwrap().is_empty());
    assert_eq!(s.get_sync_state(conn.id, NUL).await.unwrap(), None);
    for (key, sync) in [("gh", NUL), (NUL, "sync")] {
        let found = s.list_integration_sync_states(&e, key, sync).await.unwrap();
        assert!(found.is_empty());
    }
    assert!(s.list_end_user_grants(&e, NUL).await.unwrap().is_empty());

    let query = |model: &str, ids: &[&str]| RecordQuery {
        model: model.to_owned(),
        limit: 10,
        external_ids: ids.iter().map(|&i| i.to_owned()).collect(),
        ..RecordQuery::default()
    };
    // An empty list of ids selects each record, so a list with only this
    // id must not become empty.
    for (q, n) in [
        (query(NUL, &[]), 0),
        (query("m", &[NUL]), 0),
        (query("m", &[NUL, "r1"]), 1),
    ] {
        assert_eq!(s.list_records(conn.id, &q).await.unwrap().len(), n, "{q:?}");
    }
    assert_eq!(s.purge_records(conn.id, NUL).await.unwrap(), 0);
    let until = Cursor {
        updated_at_us: t(9).timestamp_micros(),
        id: Uuid::nil(),
    };
    let pruned = s.prune_records(conn.id, NUL, until, 5, t(2)).await.unwrap();
    assert_eq!(pruned, (0, false));
    let gone = vec![(Uuid::new_v4(), "x".to_owned())];
    assert_eq!(
        s.delete_records(conn.id, NUL, gone, t(2)).await.unwrap(),
        vec![("x".to_owned(), Change::Ignored)]
    );
    assert_eq!(list_model(&s, conn.id, "m").await.len(), 1);
}
