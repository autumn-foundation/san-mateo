//! Database rows and their conversion to and from the store types.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use diesel::prelude::*;
use san_mateo::model::{ConnectionKey, EndUser, IntegrationDefaults, Organization, Tags};
use san_mateo::store::{
    ApiKeyRow, ApprovalMode, ApprovalState, ConnectSessionRow, ConnectionRow, EnvironmentStateRow,
    GrantActor, GrantApprovalRow, GrantCallRow, GrantRow, IntegrationRow, McpAuthRequestRow,
    McpRefreshFamilyRow, OAuthSessionRow, RecordRow, SyncCounts, SyncStateRow, SyncStatus,
};
use san_mateo::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::schema::{
    sm_api_keys, sm_connect_sessions, sm_connections, sm_environment_states, sm_grant_approvals,
    sm_grant_calls, sm_grants, sm_integrations, sm_mcp_auth_requests, sm_mcp_refresh_families,
    sm_oauth_sessions, sm_records,
};

fn to_json<T: Serialize>(v: &T) -> Result<Value> {
    serde_json::to_value(v).map_err(|e| Error::Store(format!("serialize: {e}")))
}

fn from_json<T: serde::de::DeserializeOwned>(v: Value) -> Result<T> {
    serde_json::from_value(v)
        .map_err(|e| Error::Store(format!("a stored JSON column is not valid: {e}")))
}

#[derive(Queryable, Selectable, Insertable, AsChangeset)]
#[diesel(table_name = sm_integrations, check_for_backend(diesel::pg::Pg), treat_none_as_null = true)]
pub struct IntegrationDb {
    pub environment: String,
    pub unique_key: String,
    pub provider: String,
    pub display_name: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub scopes: Value,
    pub custom: Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub webhook_secret: Option<String>,
    pub allow_unverified_webhooks: bool,
}

impl IntegrationDb {
    pub fn from_row(r: &IntegrationRow) -> Result<Self> {
        Ok(Self {
            environment: r.environment.clone(),
            unique_key: r.unique_key.clone(),
            provider: r.provider.clone(),
            display_name: r.display_name.clone(),
            client_id: r.client_id.clone(),
            client_secret: r.client_secret.clone(),
            scopes: to_json(&r.scopes)?,
            custom: to_json(&r.custom)?,
            created_at: r.created_at,
            updated_at: r.updated_at,
            webhook_secret: r.webhook_secret.clone(),
            allow_unverified_webhooks: r.allow_unverified_webhooks,
        })
    }

    pub fn into_row(self) -> Result<IntegrationRow> {
        Ok(IntegrationRow {
            environment: self.environment,
            unique_key: self.unique_key,
            provider: self.provider,
            display_name: self.display_name,
            client_id: self.client_id,
            client_secret: self.client_secret,
            scopes: from_json(self.scopes)?,
            custom: from_json::<BTreeMap<String, String>>(self.custom)?,
            webhook_secret: self.webhook_secret,
            allow_unverified_webhooks: self.allow_unverified_webhooks,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

#[derive(Queryable, Selectable, Insertable, AsChangeset)]
#[diesel(table_name = sm_connections, check_for_backend(diesel::pg::Pg), treat_none_as_null = true)]
pub struct ConnectionDb {
    pub id: Uuid,
    pub environment: String,
    pub provider_config_key: String,
    pub connection_id: String,
    pub provider: String,
    pub credentials: String,
    pub credentials_expires_at: Option<DateTime<Utc>>,
    pub connection_config: Value,
    pub metadata: Value,
    pub tags: Value,
    pub end_user: Option<Value>,
    pub end_user_id: Option<String>,
    pub webhook_url_override: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub last_fetched_at: Option<DateTime<Utc>>,
    pub last_refresh_success: Option<DateTime<Utc>>,
    pub last_refresh_failure: Option<DateTime<Utc>>,
    pub refresh_attempts: i32,
    pub refresh_exhausted: bool,
    pub version: i64,
    pub refreshable: bool,
}

/// The columns that a write changes. `id`, `created_at`, `last_fetched_at` and
/// `version` stay. Only `touch_connection` changes the read time of a stored
/// row.
#[derive(AsChangeset)]
#[diesel(table_name = sm_connections, treat_none_as_null = true)]
pub struct ConnectionChange {
    pub environment: String,
    pub provider_config_key: String,
    pub connection_id: String,
    pub provider: String,
    pub credentials: String,
    pub credentials_expires_at: Option<DateTime<Utc>>,
    pub connection_config: Value,
    pub metadata: Value,
    pub tags: Value,
    pub end_user: Option<Value>,
    pub end_user_id: Option<String>,
    pub webhook_url_override: Option<String>,
    pub updated_at: DateTime<Utc>,
    pub last_refresh_success: Option<DateTime<Utc>>,
    pub last_refresh_failure: Option<DateTime<Utc>>,
    pub refresh_attempts: i32,
    pub refresh_exhausted: bool,
    pub refreshable: bool,
}

impl ConnectionDb {
    pub fn from_row(r: &ConnectionRow) -> Result<Self> {
        Ok(Self {
            id: r.id,
            environment: r.environment.clone(),
            provider_config_key: r.provider_config_key.clone(),
            connection_id: r.connection_id.clone(),
            provider: r.provider.clone(),
            credentials: r.credentials.clone(),
            credentials_expires_at: r.credentials_expires_at,
            connection_config: r.connection_config.clone(),
            metadata: r.metadata.clone(),
            tags: to_json(&r.tags)?,
            end_user: r.end_user.as_ref().map(to_json).transpose()?,
            end_user_id: r.end_user.as_ref().map(|u| u.id.clone()),
            webhook_url_override: r.webhook_url_override.clone(),
            created_at: r.created_at,
            updated_at: r.updated_at,
            last_fetched_at: r.last_fetched_at,
            last_refresh_success: r.last_refresh_success,
            last_refresh_failure: r.last_refresh_failure,
            refresh_attempts: i32::try_from(r.refresh_attempts).unwrap_or(i32::MAX),
            refresh_exhausted: r.refresh_exhausted,
            version: r.version,
            refreshable: r.refreshable,
        })
    }

    pub fn change(&self) -> ConnectionChange {
        ConnectionChange {
            environment: self.environment.clone(),
            provider_config_key: self.provider_config_key.clone(),
            connection_id: self.connection_id.clone(),
            provider: self.provider.clone(),
            credentials: self.credentials.clone(),
            credentials_expires_at: self.credentials_expires_at,
            connection_config: self.connection_config.clone(),
            metadata: self.metadata.clone(),
            tags: self.tags.clone(),
            end_user: self.end_user.clone(),
            end_user_id: self.end_user_id.clone(),
            webhook_url_override: self.webhook_url_override.clone(),
            updated_at: self.updated_at,
            last_refresh_success: self.last_refresh_success,
            last_refresh_failure: self.last_refresh_failure,
            refresh_attempts: self.refresh_attempts,
            refresh_exhausted: self.refresh_exhausted,
            refreshable: self.refreshable,
        }
    }

    pub fn into_row(self) -> Result<ConnectionRow> {
        Ok(ConnectionRow {
            id: self.id,
            environment: self.environment,
            provider_config_key: self.provider_config_key,
            connection_id: self.connection_id,
            provider: self.provider,
            credentials: self.credentials,
            credentials_expires_at: self.credentials_expires_at,
            connection_config: self.connection_config,
            metadata: self.metadata,
            tags: from_json::<Tags>(self.tags)?,
            end_user: self.end_user.map(from_json::<EndUser>).transpose()?,
            webhook_url_override: self.webhook_url_override,
            created_at: self.created_at,
            updated_at: self.updated_at,
            last_fetched_at: self.last_fetched_at,
            last_refresh_success: self.last_refresh_success,
            last_refresh_failure: self.last_refresh_failure,
            refresh_attempts: u32::try_from(self.refresh_attempts).unwrap_or(0),
            refresh_exhausted: self.refresh_exhausted,
            refreshable: self.refreshable,
            version: self.version,
        })
    }
}

/// The JSON part of a connect session row.
#[derive(Serialize, Deserialize)]
struct SessionData {
    end_user: Option<EndUser>,
    organization: Option<Organization>,
    allowed_integrations: Vec<String>,
    integrations_config_defaults: BTreeMap<String, IntegrationDefaults>,
    tags: Tags,
    webhook_url_override: Option<String>,
    reconnect: Option<ConnectionKey>,
}

#[derive(Queryable, Selectable, Insertable)]
#[diesel(table_name = sm_connect_sessions, check_for_backend(diesel::pg::Pg))]
pub struct SessionDb {
    pub id: Uuid,
    pub environment: String,
    pub token_hash: String,
    pub data: Value,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl SessionDb {
    pub fn from_row(r: &ConnectSessionRow) -> Result<Self> {
        Ok(Self {
            id: r.id,
            environment: r.environment.clone(),
            token_hash: r.token_hash.clone(),
            data: to_json(&SessionData {
                end_user: r.end_user.clone(),
                organization: r.organization.clone(),
                allowed_integrations: r.allowed_integrations.clone(),
                integrations_config_defaults: r.integrations_config_defaults.clone(),
                tags: r.tags.clone(),
                webhook_url_override: r.webhook_url_override.clone(),
                reconnect: r.reconnect.clone(),
            })?,
            created_at: r.created_at,
            expires_at: r.expires_at,
        })
    }

    pub fn into_row(self) -> Result<ConnectSessionRow> {
        let d: SessionData = from_json(self.data)?;
        Ok(ConnectSessionRow {
            id: self.id,
            environment: self.environment,
            token_hash: self.token_hash,
            end_user: d.end_user,
            organization: d.organization,
            allowed_integrations: d.allowed_integrations,
            integrations_config_defaults: d.integrations_config_defaults,
            tags: d.tags,
            webhook_url_override: d.webhook_url_override,
            reconnect: d.reconnect,
            created_at: self.created_at,
            expires_at: self.expires_at,
        })
    }
}

#[derive(Queryable, Selectable, Insertable)]
#[diesel(table_name = sm_oauth_sessions, check_for_backend(diesel::pg::Pg))]
pub struct OAuthDb {
    pub state_hash: String,
    pub environment: String,
    pub provider_config_key: String,
    pub connection_id: String,
    pub connect_session_id: Option<Uuid>,
    pub code_verifier: Option<String>,
    pub connection_config: Value,
    pub redirect_uri: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl OAuthDb {
    pub fn from_row(r: OAuthSessionRow) -> Self {
        Self {
            state_hash: r.state_hash,
            environment: r.environment,
            provider_config_key: r.provider_config_key,
            connection_id: r.connection_id,
            connect_session_id: r.connect_session_id,
            code_verifier: r.code_verifier,
            connection_config: r.connection_config,
            redirect_uri: r.redirect_uri,
            created_at: r.created_at,
            expires_at: r.expires_at,
        }
    }

    pub fn into_row(self) -> OAuthSessionRow {
        OAuthSessionRow {
            state_hash: self.state_hash,
            environment: self.environment,
            provider_config_key: self.provider_config_key,
            connection_id: self.connection_id,
            connect_session_id: self.connect_session_id,
            code_verifier: self.code_verifier,
            connection_config: self.connection_config,
            redirect_uri: self.redirect_uri,
            created_at: self.created_at,
            expires_at: self.expires_at,
        }
    }
}

#[derive(Queryable, Selectable, Insertable)]
#[diesel(table_name = sm_records, check_for_backend(diesel::pg::Pg))]
pub struct RecordDb {
    pub connection: Uuid,
    pub model: String,
    pub id: Uuid,
    pub external_id: String,
    pub data: String,
    pub data_hash: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
    pub pruned_at: Option<DateTime<Utc>>,
}

impl RecordDb {
    pub fn into_row(self) -> RecordRow {
        RecordRow {
            id: self.id,
            external_id: self.external_id,
            data: self.data,
            data_hash: self.data_hash,
            created_at: self.created_at,
            updated_at: self.updated_at,
            deleted_at: self.deleted_at,
            pruned_at: self.pruned_at,
        }
    }
}

/// The JSON part of a sync state row.
#[derive(Serialize, Deserialize)]
struct SyncData {
    status: SyncStatus,
    frequency_ms: u64,
    paused: bool,
    last_started_at: Option<DateTime<Utc>>,
    last_finished_at: Option<DateTime<Utc>>,
    last_success_at: Option<DateTime<Utc>>,
    last_error: Option<String>,
    last_counts: SyncCounts,
    // Rows from before these fields have no key: `None`.
    #[serde(default)]
    frequency_override_ms: Option<u64>,
    #[serde(default)]
    checkpoint: Option<String>,
}

pub fn sync_data(r: &SyncStateRow) -> Result<Value> {
    to_json(&SyncData {
        status: r.status,
        frequency_ms: r.frequency_ms,
        paused: r.paused,
        last_started_at: r.last_started_at,
        last_finished_at: r.last_finished_at,
        last_success_at: r.last_success_at,
        last_error: r.last_error.clone(),
        last_counts: r.last_counts,
        frequency_override_ms: r.frequency_override_ms,
        checkpoint: r.checkpoint.clone(),
    })
}

pub fn sync_row(connection: Uuid, sync_name: String, data: Value) -> Result<SyncStateRow> {
    let d: SyncData = from_json(data)?;
    Ok(SyncStateRow {
        connection,
        sync_name,
        status: d.status,
        frequency_ms: d.frequency_ms,
        paused: d.paused,
        last_started_at: d.last_started_at,
        last_finished_at: d.last_finished_at,
        last_success_at: d.last_success_at,
        last_error: d.last_error,
        last_counts: d.last_counts,
        frequency_override_ms: d.frequency_override_ms,
        checkpoint: d.checkpoint,
    })
}

#[derive(Queryable, Selectable, Insertable)]
#[diesel(table_name = sm_api_keys, check_for_backend(diesel::pg::Pg))]
pub struct ApiKeyDb {
    pub id: Uuid,
    pub environment: String,
    pub display_name: String,
    pub key_hash: String,
    pub scopes: Value,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub dpop_jkt: Option<String>,
}

impl ApiKeyDb {
    pub fn from_row(r: &ApiKeyRow) -> Result<Self> {
        Ok(Self {
            id: r.id,
            environment: r.environment.clone(),
            display_name: r.display_name.clone(),
            key_hash: r.key_hash.clone(),
            scopes: to_json(&r.scopes)?,
            created_at: r.created_at,
            last_used_at: r.last_used_at,
            expires_at: r.expires_at,
            dpop_jkt: r.dpop_jkt.clone(),
        })
    }

    pub fn into_row(self) -> Result<ApiKeyRow> {
        Ok(ApiKeyRow {
            id: self.id,
            environment: self.environment,
            display_name: self.display_name,
            key_hash: self.key_hash,
            scopes: from_json(self.scopes)?,
            created_at: self.created_at,
            last_used_at: self.last_used_at,
            expires_at: self.expires_at,
            dpop_jkt: self.dpop_jkt,
        })
    }
}

#[derive(Queryable, Selectable, Insertable)]
#[diesel(table_name = sm_mcp_auth_requests, check_for_backend(diesel::pg::Pg))]
pub struct McpAuthDb {
    pub id: Uuid,
    pub environment: String,
    pub client_id: String,
    pub client_name: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub resource: String,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub decided_at: Option<DateTime<Utc>>,
    pub approval: Option<Value>,
    pub code_hash: Option<String>,
    pub code_expires_at: Option<DateTime<Utc>>,
    pub code_used_at: Option<DateTime<Utc>>,
    pub client_refresh: bool,
}

impl McpAuthDb {
    pub fn from_row(r: McpAuthRequestRow) -> Self {
        Self {
            id: r.id,
            environment: r.environment,
            client_id: r.client_id,
            client_name: r.client_name,
            redirect_uri: r.redirect_uri,
            code_challenge: r.code_challenge,
            resource: r.resource,
            scope: r.scope,
            state: r.state,
            created_at: r.created_at,
            expires_at: r.expires_at,
            decided_at: r.decided_at,
            approval: r.approval,
            code_hash: r.code_hash,
            code_expires_at: r.code_expires_at,
            code_used_at: r.code_used_at,
            client_refresh: r.client_refresh,
        }
    }

    pub fn into_row(self) -> McpAuthRequestRow {
        McpAuthRequestRow {
            id: self.id,
            environment: self.environment,
            client_id: self.client_id,
            client_name: self.client_name,
            redirect_uri: self.redirect_uri,
            code_challenge: self.code_challenge,
            resource: self.resource,
            scope: self.scope,
            state: self.state,
            created_at: self.created_at,
            expires_at: self.expires_at,
            decided_at: self.decided_at,
            approval: self.approval,
            code_hash: self.code_hash,
            code_expires_at: self.code_expires_at,
            code_used_at: self.code_used_at,
            client_refresh: self.client_refresh,
        }
    }
}

#[derive(Queryable, Selectable, Insertable)]
#[diesel(table_name = sm_mcp_refresh_families, check_for_backend(diesel::pg::Pg))]
pub struct McpRefreshFamilyDb {
    pub id: Uuid,
    pub environment: String,
    pub client_id: String,
    pub client_name: String,
    pub resource: String,
    pub approval: Value,
    pub access_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub dpop_jkt: Option<String>,
}

impl McpRefreshFamilyDb {
    pub fn from_row(r: McpRefreshFamilyRow) -> Self {
        Self {
            id: r.id,
            environment: r.environment,
            client_id: r.client_id,
            client_name: r.client_name,
            resource: r.resource,
            approval: r.approval,
            access_id: r.access_id,
            created_at: r.created_at,
            expires_at: r.expires_at,
            revoked_at: r.revoked_at,
            dpop_jkt: r.dpop_jkt,
        }
    }

    pub fn into_row(self) -> McpRefreshFamilyRow {
        McpRefreshFamilyRow {
            id: self.id,
            environment: self.environment,
            client_id: self.client_id,
            client_name: self.client_name,
            resource: self.resource,
            approval: self.approval,
            access_id: self.access_id,
            created_at: self.created_at,
            expires_at: self.expires_at,
            revoked_at: self.revoked_at,
            dpop_jkt: self.dpop_jkt,
        }
    }
}

#[derive(Queryable, Selectable, Insertable)]
#[diesel(table_name = sm_environment_states, check_for_backend(diesel::pg::Pg))]
pub struct EnvironmentStateDb {
    pub environment: String,
    pub webhook_signing_key: Option<String>,
    pub updated_at: DateTime<Utc>,
}

impl EnvironmentStateDb {
    pub fn from_row(r: &EnvironmentStateRow) -> Self {
        Self {
            environment: r.environment.clone(),
            webhook_signing_key: r.webhook_signing_key.clone(),
            updated_at: r.updated_at,
        }
    }

    pub fn into_row(self) -> EnvironmentStateRow {
        EnvironmentStateRow {
            environment: self.environment,
            webhook_signing_key: self.webhook_signing_key,
            updated_at: self.updated_at,
        }
    }
}

/// A count as Postgres stores it. A count past `i64::MAX` saturates.
fn count(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// A stored count. A negative value reads as zero.
fn uncount(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

#[derive(Queryable, Selectable, Insertable)]
#[diesel(table_name = sm_grants, check_for_backend(diesel::pg::Pg))]
pub struct GrantDb {
    pub id: Uuid,
    pub environment: String,
    pub parent_id: Option<Uuid>,
    pub display_name: String,
    pub end_user_id: String,
    pub token_hash: String,
    pub integrations: Value,
    pub expires_at: DateTime<Utc>,
    pub max_uses: Option<i64>,
    pub uses: i64,
    pub created_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub require_purpose: bool,
    pub require_dpop: bool,
    pub dpop_jkt: Option<String>,
    pub actor_issuer: Option<String>,
    pub actor_subject: Option<String>,
    pub approval: String,
}

impl GrantDb {
    pub fn from_row(r: &GrantRow) -> Result<Self> {
        Ok(Self {
            id: r.id,
            environment: r.environment.clone(),
            parent_id: r.parent_id,
            display_name: r.display_name.clone(),
            end_user_id: r.end_user_id.clone(),
            token_hash: r.token_hash.clone(),
            integrations: to_json(&r.integrations)?,
            expires_at: r.expires_at,
            max_uses: r.max_uses.map(count),
            uses: count(r.uses),
            created_at: r.created_at,
            revoked_at: r.revoked_at,
            last_used_at: r.last_used_at,
            require_purpose: r.require_purpose,
            require_dpop: r.require_dpop,
            dpop_jkt: r.dpop_jkt.clone(),
            actor_issuer: r.actor.as_ref().map(|a| a.issuer.clone()),
            actor_subject: r.actor.as_ref().map(|a| a.subject.clone()),
            approval: r.approval.as_str().to_owned(),
        })
    }

    pub fn into_row(self) -> Result<GrantRow> {
        Ok(GrantRow {
            id: self.id,
            environment: self.environment,
            parent_id: self.parent_id,
            display_name: self.display_name,
            end_user_id: self.end_user_id,
            token_hash: self.token_hash,
            integrations: from_json(self.integrations)?,
            expires_at: self.expires_at,
            max_uses: self.max_uses.map(uncount),
            uses: uncount(self.uses),
            created_at: self.created_at,
            revoked_at: self.revoked_at,
            last_used_at: self.last_used_at,
            require_purpose: self.require_purpose,
            require_dpop: self.require_dpop,
            dpop_jkt: self.dpop_jkt,
            actor: match (self.actor_issuer, self.actor_subject) {
                (Some(issuer), Some(subject)) => Some(GrantActor { issuer, subject }),
                _ => None,
            },
            approval: ApprovalMode::parse(&self.approval).ok_or_else(|| {
                Error::Store(format!("grant {} has an unknown approval mode", self.id))
            })?,
        })
    }
}

#[derive(Queryable, Selectable, Insertable)]
#[diesel(table_name = sm_grant_approvals, check_for_backend(diesel::pg::Pg))]
pub struct GrantApprovalDb {
    pub id: Uuid,
    pub environment: String,
    pub grant_id: Uuid,
    pub integration: String,
    pub method: String,
    pub path: String,
    pub call_hash: String,
    pub goal: Option<String>,
    pub intent: Option<String>,
    pub state: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub decided_at: Option<DateTime<Utc>>,
    pub used_at: Option<DateTime<Utc>>,
}

impl GrantApprovalDb {
    pub fn from_row(r: &GrantApprovalRow) -> Self {
        Self {
            id: r.id,
            environment: r.environment.clone(),
            grant_id: r.grant_id,
            integration: r.integration.clone(),
            method: r.method.clone(),
            path: r.path.clone(),
            call_hash: r.call_hash.clone(),
            goal: r.goal.clone(),
            intent: r.intent.clone(),
            state: r.state.as_str().to_owned(),
            created_at: r.created_at,
            expires_at: r.expires_at,
            decided_at: r.decided_at,
            used_at: r.used_at,
        }
    }

    pub fn into_row(self) -> Result<GrantApprovalRow> {
        Ok(GrantApprovalRow {
            state: ApprovalState::parse(&self.state).ok_or_else(|| {
                Error::Store(format!("approval {} has an unknown state", self.id))
            })?,
            id: self.id,
            environment: self.environment,
            grant_id: self.grant_id,
            integration: self.integration,
            method: self.method,
            path: self.path,
            call_hash: self.call_hash,
            goal: self.goal,
            intent: self.intent,
            created_at: self.created_at,
            expires_at: self.expires_at,
            decided_at: self.decided_at,
            used_at: self.used_at,
        })
    }
}

#[derive(Queryable, Selectable, Insertable)]
#[diesel(table_name = sm_grant_calls, check_for_backend(diesel::pg::Pg))]
pub struct GrantCallDb {
    pub id: Uuid,
    pub environment: String,
    pub grant_id: Uuid,
    pub integration: String,
    pub connection_id: Option<String>,
    pub method: String,
    pub path: String,
    pub status: Option<i32>,
    pub verdict: i16,
    pub at: DateTime<Utc>,
    pub goal: Option<String>,
    pub intent: Option<String>,
}

impl GrantCallDb {
    pub fn from_row(r: &GrantCallRow) -> Self {
        Self {
            id: r.id,
            environment: r.environment.clone(),
            grant_id: r.grant_id,
            integration: r.integration.clone(),
            connection_id: r.connection_id.clone(),
            method: r.method.clone(),
            path: r.path.clone(),
            status: r.status.map(i32::from),
            verdict: i16::from(r.verdict),
            at: r.at,
            goal: r.goal.clone(),
            intent: r.intent.clone(),
        }
    }

    pub fn into_row(self) -> GrantCallRow {
        GrantCallRow {
            id: self.id,
            environment: self.environment,
            grant_id: self.grant_id,
            integration: self.integration,
            connection_id: self.connection_id,
            method: self.method,
            path: self.path,
            status: self.status.and_then(|s| u16::try_from(s).ok()),
            verdict: u8::try_from(self.verdict).unwrap_or(u8::MAX),
            at: self.at,
            goal: self.goal,
            intent: self.intent,
        }
    }
}
