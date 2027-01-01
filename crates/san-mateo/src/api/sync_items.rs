//! The items of `GET /sync/status`.
//!
//! Each item borrows the state that it shows, so the reply is written with
//! no `serde_json::Value` tree. The fields are in the order of their names:
//! `Value` writes them in that order, and the reply keeps its bytes. See
//! `docs/perf/sync_schedule/README.md`.

use std::fmt;
use std::time::Duration;

use serde::{Serialize, Serializer};

use super::rfc3339;
use crate::service::SyncStatusEntry;
use crate::store::{SyncCounts, SyncStatus};

/// The reply of `GET /sync/status`.
#[derive(Serialize)]
pub(super) struct SyncList<'a> {
    pub(super) syncs: Vec<SyncItem<'a>>,
}

/// The state of one sync for one connection.
#[derive(Serialize)]
pub(super) struct SyncItem<'a> {
    connection_id: &'a str,
    #[serde(rename = "finishedAt")]
    finished_at: Option<String>,
    frequency: Every,
    id: ItemId<'a>,
    #[serde(rename = "latestResult")]
    latest_result: CountsItem,
    name: &'a str,
    #[serde(rename = "nextScheduledSyncAt")]
    next_scheduled_at: Option<String>,
    status: SyncStatus,
    #[serde(rename = "type")]
    kind: &'static str,
}

/// The counts of a run, in the order of the names.
#[derive(Serialize)]
struct CountsItem {
    added: u64,
    deleted: u64,
    updated: u64,
}

/// The id of an item: `CONNECTION:SYNC`.
struct ItemId<'a> {
    connection_id: &'a str,
    name: &'a str,
}

/// A frequency as text: `every 1h`.
pub(super) struct Every(pub(super) Duration);

impl fmt::Display for ItemId<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.connection_id, self.name)
    }
}

impl fmt::Display for Every {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0.as_secs() {
            s if s % 86_400 == 0 => write!(f, "every {}d", s / 86_400),
            s if s % 3_600 == 0 => write!(f, "every {}h", s / 3_600),
            s if s % 60 == 0 => write!(f, "every {}m", s / 60),
            s => write!(f, "every {s}s"),
        }
    }
}

// `collect_str` writes the text into the reply with no `String`.
impl Serialize for ItemId<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl Serialize for Every {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl From<SyncCounts> for CountsItem {
    fn from(c: SyncCounts) -> Self {
        Self {
            added: c.added,
            deleted: c.deleted,
            updated: c.updated,
        }
    }
}

impl<'a> From<&'a SyncStatusEntry> for SyncItem<'a> {
    fn from(e: &'a SyncStatusEntry) -> Self {
        Self {
            connection_id: &e.connection_id,
            finished_at: e.finished_at.map(rfc3339),
            frequency: Every(e.frequency),
            id: ItemId {
                connection_id: &e.connection_id,
                name: &e.name,
            },
            latest_result: e.latest_result.into(),
            name: &e.name,
            next_scheduled_at: e.next_scheduled_at.map(rfc3339),
            status: e.status,
            kind: "INCREMENTAL",
        }
    }
}
