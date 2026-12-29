//! The items of the connection list and the provider list, and the reply of
//! one connection.
//!
//! Each item borrows the row that it shows, so the reply is written with no
//! `serde_json::Value` tree. The fields are in the order of their names:
//! `Value` writes them in that order, and the reply keeps its bytes. See
//! `docs/perf/connections_list/README.md` and
//! `docs/perf/connection_read/README.md`.

use serde::Serialize;
use serde_json::{Map, Value};
use uuid::Uuid;

use super::rfc3339;
use crate::model::{EndUser, Organization, Tags};
use crate::provider::{AuthMode, Provider};
use crate::service::ConnectionSummary;

/// The reply of `GET /connections`.
#[derive(Serialize)]
pub(super) struct ConnectionList<'a> {
    pub(super) connections: Vec<ConnectionItem<'a>>,
}

/// One connection of `GET /connections`.
#[derive(Serialize)]
pub(super) struct ConnectionItem<'a> {
    connection_id: &'a str,
    created: String,
    end_user: Option<EndUserItem<'a>>,
    errors: &'static [ErrorItem],
    id: Uuid,
    metadata: &'a Map<String, Value>,
    provider: &'a str,
    provider_config_key: &'a str,
    tags: &'a Tags,
}

/// The reply of `GET /connections/{connection_id}` and `POST /connections`.
#[derive(Serialize)]
pub(super) struct ConnectionReply<'a> {
    pub(super) connection_config: Map<String, Value>,
    pub(super) connection_id: &'a str,
    pub(super) created_at: String,
    pub(super) credentials: Value,
    pub(super) end_user: Option<EndUserItem<'a>>,
    /// Always empty. Nango has this field.
    pub(super) errors: [(); 0],
    pub(super) id: Uuid,
    pub(super) last_fetched_at: Option<String>,
    pub(super) metadata: &'a Map<String, Value>,
    pub(super) provider: &'a str,
    pub(super) provider_config_key: &'a str,
    pub(super) tags: &'a Tags,
    pub(super) updated_at: String,
    pub(super) webhook_url_override: Option<&'a str>,
}

#[derive(Serialize)]
pub(super) struct EndUserItem<'a> {
    display_name: Option<&'a str>,
    email: Option<&'a str>,
    id: &'a str,
    organization: Option<OrganizationItem<'a>>,
    tags: &'a Tags,
}

#[derive(Serialize)]
struct OrganizationItem<'a> {
    display_name: Option<&'a str>,
    id: &'a str,
}

#[derive(Serialize)]
struct ErrorItem {
    log_id: &'static str,
    #[serde(rename = "type")]
    kind: &'static str,
}

/// The error of a connection whose token refresh stopped.
const AUTH_ERROR: &[ErrorItem] = &[ErrorItem {
    log_id: "",
    kind: "auth",
}];

impl<'a> From<&'a ConnectionSummary> for ConnectionItem<'a> {
    fn from(c: &'a ConnectionSummary) -> Self {
        Self {
            connection_id: &c.connection_id,
            created: rfc3339(c.created_at),
            end_user: c.end_user.as_ref().map(EndUserItem::from),
            errors: if c.refresh_exhausted { AUTH_ERROR } else { &[] },
            id: c.id,
            metadata: &c.metadata,
            provider: &c.provider,
            provider_config_key: &c.provider_config_key,
            tags: &c.tags,
        }
    }
}

impl<'a> From<&'a EndUser> for EndUserItem<'a> {
    fn from(u: &'a EndUser) -> Self {
        Self {
            display_name: u.display_name.as_deref(),
            email: u.email.as_deref(),
            id: &u.id,
            organization: u.organization.as_ref().map(OrganizationItem::from),
            tags: &u.tags,
        }
    }
}

impl<'a> From<&'a Organization> for OrganizationItem<'a> {
    fn from(o: &'a Organization) -> Self {
        Self {
            display_name: o.display_name.as_deref(),
            id: &o.id,
        }
    }
}

/// The reply of `GET /providers`.
#[derive(Serialize)]
pub(super) struct ProviderList<'a> {
    pub(super) data: Vec<ProviderItem<'a>>,
}

/// One provider of `GET /providers`.
#[derive(Serialize)]
pub(super) struct ProviderItem<'a> {
    auth_mode: &'a AuthMode,
    categories: &'a [String],
    display_name: &'a str,
    docs: Option<&'a str>,
    name: &'a str,
    supported: bool,
}

impl<'a> From<&'a Provider> for ProviderItem<'a> {
    fn from(p: &'a Provider) -> Self {
        Self {
            auth_mode: &p.auth_mode,
            categories: &p.categories,
            display_name: &p.display_name,
            docs: p.docs.as_deref(),
            name: &p.name,
            supported: p.auth_mode.is_supported(),
        }
    }
}
