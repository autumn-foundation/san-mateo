//! Approval-gated grants (ADR 0050): a grant call that waits until a person
//! approves it.
//!
//! A grant has an approval mode: `none`, `writes` or `all`. A child grant
//! takes the stricter mode of its parent and its request. When a grant of
//! the chain holds a call, [`SanMateo::grant_proxy`] does not send it. It
//! makes an approval request, writes the held call to the call log, and
//! fails with [`Error::ApprovalPending`]. The ticket names the request and,
//! when the environment has a grant approval page, the link to it.
//!
//! A person approves or denies the request on the page of the app, which
//! calls `POST /grant-approvals/{id}/approve` or `/deny`. The agent waits
//! with `GET /grant/approvals/{id}`, then sends the same call again. The
//! proxy finds the request by the lookup hash of the whole call: the
//! integration, the method, the endpoint with its query, the headers and
//! the body. An approval lets one call through, before its time ends. The
//! proxy drops the retries that the agent asks for on such a call. A
//! denial refuses the same call until its time ends.
//!
//! The Verus spec proves the kernel: a held call goes through only with a
//! live approval, an approval lets one call through, a decision is final,
//! and a child holds each call that its parent holds.

use std::time::Duration;

use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::SanMateo;
use crate::error::{Error, Result};
use crate::policy::{approval_decidable, approval_live, approval_live_since};
use crate::proxy::ProxyRequest;
use crate::store::{ApprovalState, GrantApprovalRow, GrantRow};

/// The time in which a person can decide a request: 15 minutes.
pub const APPROVAL_WAIT_MS: u64 = 15 * 60 * 1000;

/// The time in which the agent can use an approval, after the decision: 5
/// minutes. A denial holds for the same time.
pub const APPROVAL_USE_MS: u64 = 5 * 60 * 1000;

/// The longest wait of one `GET /grant/approvals/{id}`: 25 seconds.
pub const MAX_APPROVAL_POLL_MS: u64 = 25_000;

/// The most rows that [`SanMateo::list_grant_approvals`] returns.
pub const MAX_GRANT_APPROVALS: u32 = 1_000;

/// The time between two reads of a request in a long poll.
const POLL_STEP: Duration = Duration::from_millis(500);

/// Where an approval request is now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ApprovalStatus {
    /// Nobody decided yet. The call waits.
    Pending,
    /// A person approved the call. The next same call goes through.
    Approved,
    /// A person denied the call.
    Denied,
    /// A call used the approval.
    Used,
    /// Nobody decided in time, or the agent did not use the approval in
    /// time. The next same call makes a new request.
    Expired,
}

impl ApprovalStatus {
    /// The API name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Used => "used",
            Self::Expired => "expired",
        }
    }

    /// Reads an API name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(Self::Pending),
            "approved" => Some(Self::Approved),
            "denied" => Some(Self::Denied),
            "used" => Some(Self::Used),
            "expired" => Some(Self::Expired),
            _ => None,
        }
    }

    /// `true` when the status can still change by a decision.
    #[must_use]
    pub const fn waiting(self) -> bool {
        matches!(self, Self::Pending)
    }
}

/// An approval request, as the owner and the holder see it. It never holds
/// a body, a header or a query string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantApproval {
    /// The id.
    pub id: Uuid,
    /// The grant that the caller presented.
    pub grant_id: Uuid,
    /// The integration key of the call.
    pub integration: String,
    /// The HTTP method.
    pub method: String,
    /// The path, without the query string.
    pub path: String,
    /// The task of the user, as the agent tells it. Untrusted text.
    pub goal: Option<String>,
    /// The reason of the agent for this call. Untrusted text.
    pub intent: Option<String>,
    /// Where the request is now.
    pub status: ApprovalStatus,
    /// Creation time.
    pub created_at: DateTime<Utc>,
    /// The end of the decision time, or of the use time after an approval.
    pub expires_at: DateTime<Utc>,
    /// The time of the decision.
    pub decided_at: Option<DateTime<Utc>>,
    /// The time when a call used the approval.
    pub used_at: Option<DateTime<Utc>>,
}

/// What a held call gives the agent: the request to wait for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalTicket {
    /// The id of the approval request.
    pub id: Uuid,
    /// The grant that the caller presented.
    pub grant_id: Uuid,
    /// The end of the decision time.
    pub expires_at: DateTime<Utc>,
    /// The page where a person approves the call. Only for an environment
    /// with a grant approval page.
    pub approval_url: Option<String>,
}

impl GrantApproval {
    /// The JSON of the request, as the API gives it.
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        let t = |t: DateTime<Utc>| t.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true);
        serde_json::json!({
            "id": self.id,
            "grant_id": self.grant_id,
            "integration": self.integration,
            "method": self.method,
            "path": self.path,
            "goal": self.goal,
            "intent": self.intent,
            "status": self.status.as_str(),
            "created_at": t(self.created_at),
            "expires_at": t(self.expires_at),
            "decided_at": self.decided_at.map(t),
            "used_at": self.used_at.map(t),
        })
    }

    /// Reads the JSON of [`Self::to_json`]. `None` when a field is missing
    /// or not valid.
    #[must_use]
    pub fn from_json(v: &serde_json::Value) -> Option<Self> {
        let time = |key: &str| -> Option<Option<DateTime<Utc>>> {
            match v.get(key) {
                None | Some(serde_json::Value::Null) => Some(None),
                Some(t) => Some(Some(
                    DateTime::parse_from_rfc3339(t.as_str()?)
                        .ok()?
                        .with_timezone(&Utc),
                )),
            }
        };
        let text = |key: &str| -> Option<Option<String>> {
            match v.get(key) {
                None | Some(serde_json::Value::Null) => Some(None),
                Some(t) => Some(Some(t.as_str()?.to_owned())),
            }
        };
        Some(Self {
            id: Uuid::parse_str(v.get("id")?.as_str()?).ok()?,
            grant_id: Uuid::parse_str(v.get("grant_id")?.as_str()?).ok()?,
            integration: v.get("integration")?.as_str()?.to_owned(),
            method: v.get("method")?.as_str()?.to_owned(),
            path: v.get("path")?.as_str()?.to_owned(),
            goal: text("goal")?,
            intent: text("intent")?,
            status: ApprovalStatus::parse(v.get("status")?.as_str()?)?,
            created_at: time("created_at")??,
            expires_at: time("expires_at")??,
            decided_at: time("decided_at")?,
            used_at: time("used_at")?,
        })
    }
}

impl ApprovalTicket {
    /// The JSON of the ticket: `id`, `grant_id`, `expires_at` and
    /// `approval_url`.
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "id": self.id,
            "grant_id": self.grant_id,
            "expires_at": self.expires_at.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
            "approval_url": self.approval_url,
        })
    }

    /// Reads the JSON of [`Self::to_json`]. `None` when a field is missing
    /// or not valid.
    #[must_use]
    pub fn from_json(v: &serde_json::Value) -> Option<Self> {
        Some(Self {
            id: Uuid::parse_str(v.get("id")?.as_str()?).ok()?,
            grant_id: Uuid::parse_str(v.get("grant_id")?.as_str()?).ok()?,
            expires_at: DateTime::parse_from_rfc3339(v.get("expires_at")?.as_str()?)
                .ok()?
                .with_timezone(&Utc),
            approval_url: match v.get("approval_url") {
                None | Some(serde_json::Value::Null) => None,
                Some(u) => Some(u.as_str()?.to_owned()),
            },
        })
    }
}

fn ms(t: DateTime<Utc>) -> u64 {
    u64::try_from(t.timestamp_millis()).unwrap_or(0)
}

fn after(now: DateTime<Utc>, ms: u64) -> DateTime<Utc> {
    now.checked_add_signed(chrono::Duration::milliseconds(
        i64::try_from(ms).unwrap_or(i64::MAX),
    ))
    .unwrap_or(DateTime::<Utc>::MAX_UTC)
}

/// The status of a stored request at `now`.
pub(super) fn status_of(row: &GrantApprovalRow, now: DateTime<Utc>) -> ApprovalStatus {
    let live = approval_live(row.used_at.is_some(), ms(now), ms(row.expires_at));
    match row.state {
        _ if row.used_at.is_some() => ApprovalStatus::Used,
        ApprovalState::Denied => ApprovalStatus::Denied,
        _ if !live => ApprovalStatus::Expired,
        ApprovalState::Pending => ApprovalStatus::Pending,
        ApprovalState::Approved => ApprovalStatus::Approved,
    }
}

/// The earliest creation time of a request that can have `status` at `now`.
/// `None`: at any time.
///
/// A store keeps each request, and a request with no decision stays
/// `pending` in it. Only a request of the last minutes can still be live.
fn live_since(status: Option<ApprovalStatus>, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let life = match status? {
        ApprovalStatus::Pending => APPROVAL_WAIT_MS,
        // The decision comes before the end of the wait.
        ApprovalStatus::Approved => APPROVAL_WAIT_MS + APPROVAL_USE_MS,
        ApprovalStatus::Denied | ApprovalStatus::Used | ApprovalStatus::Expired => return None,
    };
    let since = approval_live_since(ms(now), life);
    DateTime::from_timestamp_millis(i64::try_from(since).ok()?)
}

fn to_approval(row: GrantApprovalRow, now: DateTime<Utc>) -> GrantApproval {
    GrantApproval {
        status: status_of(&row, now),
        id: row.id,
        grant_id: row.grant_id,
        integration: row.integration,
        method: row.method,
        path: row.path,
        goal: row.goal,
        intent: row.intent,
        created_at: row.created_at,
        expires_at: row.expires_at,
        decided_at: row.decided_at,
        used_at: row.used_at,
    }
}

/// Adds `value` to `out` with its length first, so that two different
/// lists never give the same text.
fn push_part(out: &mut String, value: &str) {
    out.push_str(&value.len().to_string());
    out.push(':');
    out.push_str(value);
}

/// The text that the lookup hash of a call reads: the integration, the
/// method, the endpoint, the query parameters in their order, the headers
/// sorted by name, and the SHA-256 of the body.
pub(super) fn call_text(integration: &str, request: &ProxyRequest) -> String {
    let mut out = String::from("grant-approval/1");
    push_part(&mut out, integration);
    push_part(&mut out, &request.method.to_ascii_uppercase());
    push_part(&mut out, &request.endpoint);
    push_part(&mut out, &request.params.len().to_string());
    for (k, v) in &request.params {
        push_part(&mut out, k);
        push_part(&mut out, v);
    }
    let mut headers: Vec<(String, &str)> = request
        .headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.as_str()))
        .collect();
    headers.sort_unstable();
    push_part(&mut out, &headers.len().to_string());
    for (k, v) in &headers {
        push_part(&mut out, k);
        push_part(&mut out, v);
    }
    push_part(&mut out, &hex::encode(Sha256::digest(&request.body)));
    out
}

impl SanMateo {
    /// The keyed lookup hash of a call. The store keeps only the hash, so a
    /// read of the store shows no query, header or body.
    pub(super) fn approval_call_hash(&self, integration: &str, request: &ProxyRequest) -> String {
        self.inner
            .keys
            .lookup_hash(&call_text(integration, request))
    }

    /// The ticket of a request, with the link to the approval page of the
    /// environment.
    pub(super) fn approval_ticket(&self, row: &GrantApprovalRow) -> Result<ApprovalTicket> {
        let page = self
            .environment(&row.environment)?
            .grant_approval_url
            .clone();
        let approval_url = match page {
            Some(page) => Some(crate::proxy::add_query(
                &page,
                &[
                    ("approval_id".to_owned(), row.id.to_string()),
                    ("grant_id".to_owned(), row.grant_id.to_string()),
                ],
            )?),
            None => None,
        };
        Ok(ApprovalTicket {
            id: row.id,
            grant_id: row.grant_id,
            expires_at: row.expires_at,
            approval_url,
        })
    }

    /// Gives the live request of a held call, or makes a new pending one.
    /// One store step does both, so equal calls at once share one request.
    #[allow(
        clippy::too_many_arguments,
        reason = "the fields of one held call, from grant_proxy"
    )]
    pub(super) async fn park_approval(
        &self,
        grant: &GrantRow,
        integration: &str,
        method: &str,
        path: &str,
        call_hash: String,
        goal: Option<String>,
        intent: Option<String>,
        now: DateTime<Utc>,
    ) -> Result<GrantApprovalRow> {
        let row = GrantApprovalRow {
            id: self.inner.entropy.uuid(),
            environment: grant.environment.clone(),
            grant_id: grant.id,
            integration: integration.to_owned(),
            method: method.to_ascii_uppercase(),
            path: path.to_owned(),
            call_hash,
            goal,
            intent,
            state: ApprovalState::Pending,
            created_at: now,
            expires_at: after(now, APPROVAL_WAIT_MS),
            decided_at: None,
            used_at: None,
        };
        self.inner.store.park_grant_approval(row).await
    }

    /// Lists the approval requests of an environment, newest first.
    /// `status`: only the requests in this status, of the newest
    /// [`MAX_GRANT_APPROVALS`] rows that the store gives for it.
    ///
    /// # Errors
    ///
    /// Store errors.
    pub async fn list_grant_approvals(
        &self,
        env: &str,
        status: Option<ApprovalStatus>,
        limit: u32,
    ) -> Result<Vec<GrantApproval>> {
        self.environment(env)?;
        let state = status.and_then(|s| match s {
            ApprovalStatus::Pending => Some(ApprovalState::Pending),
            ApprovalStatus::Approved | ApprovalStatus::Used => Some(ApprovalState::Approved),
            ApprovalStatus::Denied => Some(ApprovalState::Denied),
            ApprovalStatus::Expired => None,
        });
        let now = self.now();
        let limit = limit.min(MAX_GRANT_APPROVALS);
        let rows = self
            .inner
            .store
            .list_grant_approvals(env, state, live_since(status, now), MAX_GRANT_APPROVALS)
            .await?;
        Ok(rows
            .into_iter()
            .map(|r| to_approval(r, now))
            .filter(|a| status.is_none_or(|s| a.status == s))
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
            .collect())
    }

    /// Reads one approval request, as the owner.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownApproval`].
    pub async fn get_grant_approval(&self, env: &str, id: Uuid) -> Result<GrantApproval> {
        self.environment(env)?;
        let row = self
            .inner
            .store
            .get_grant_approval(env, id)
            .await?
            .ok_or_else(|| Error::UnknownApproval(id.to_string()))?;
        Ok(to_approval(row, self.now()))
    }

    /// Approves (`approve: true`) or denies a pending request, as the
    /// owner. An approval lets the next same call through, once, for
    /// [`APPROVAL_USE_MS`]. A denial refuses the same call for that time.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownApproval`], and [`Error::Conflict`] when the request
    /// is decided or its time ended.
    pub async fn decide_grant_approval(
        &self,
        env: &str,
        id: Uuid,
        approve: bool,
    ) -> Result<GrantApproval> {
        self.environment(env)?;
        let row = self
            .inner
            .store
            .get_grant_approval(env, id)
            .await?
            .ok_or_else(|| Error::UnknownApproval(id.to_string()))?;
        let now = self.now();
        let closed = || Error::Conflict("the approval request is decided or its time ended".into());
        if !approval_decidable(row.state.policy(), ms(now), ms(row.expires_at)) {
            return Err(closed());
        }
        let state = if approve {
            ApprovalState::Approved
        } else {
            ApprovalState::Denied
        };
        if !self
            .inner
            .store
            .decide_grant_approval(env, id, state, now, after(now, APPROVAL_USE_MS))
            .await?
        {
            return Err(closed());
        }
        self.get_grant_approval(env, id).await
    }

    /// Reads one approval request of the grant of `token`, as its holder.
    /// With a `wait_ms` above zero, a pending request is read again until a
    /// person decides it, its time ends, or `wait_ms` (at most
    /// [`MAX_APPROVAL_POLL_MS`]) passes.
    ///
    /// # Errors
    ///
    /// [`Error::Unauthorized`] for a token that is not valid, and
    /// [`Error::UnknownApproval`] for a request of another grant and an
    /// unknown id.
    pub async fn grant_approval(
        &self,
        token: &str,
        id: Uuid,
        wait_ms: u64,
    ) -> Result<GrantApproval> {
        let grant = self.grant_by_token(token).await?;
        let unknown = || Error::UnknownApproval(id.to_string());
        let step = u64::try_from(POLL_STEP.as_millis()).unwrap_or(u64::MAX);
        // The number of sleeps bounds the wait, also with a clock that does
        // not move.
        let mut sleeps = wait_ms.min(MAX_APPROVAL_POLL_MS).div_ceil(step);
        loop {
            let row = self
                .inner
                .store
                .get_grant_approval(&grant.environment, id)
                .await?
                .filter(|r| r.grant_id == grant.id)
                .ok_or_else(unknown)?;
            let view = to_approval(row, self.now());
            if !view.status.waiting() || sleeps == 0 {
                return Ok(view);
            }
            sleeps -= 1;
            self.inner.runtime.sleep(POLL_STEP).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_call_text_binds_each_part() {
        let base = ProxyRequest::new("post", "/issues");
        let text = call_text("linear", &base);
        assert_eq!(
            text,
            call_text("linear", &ProxyRequest::new("POST", "/issues"))
        );
        let mut other = base.clone();
        other.body = b"x".to_vec();
        assert_ne!(text, call_text("linear", &other));
        let mut other = base.clone();
        other.params.push(("a".into(), "b".into()));
        assert_ne!(text, call_text("linear", &other));
        let mut other = base.clone();
        other
            .headers
            .push(("X-HTTP-Method-Override".into(), "DELETE".into()));
        assert_ne!(text, call_text("linear", &other));
        assert_ne!(text, call_text("github", &base));
        assert_ne!(
            text,
            call_text("linear", &ProxyRequest::new("POST", "/issue"))
        );
        // Header names are not case sensitive, and their order is not part
        // of the call.
        let mut a = base.clone();
        a.headers = vec![("A".into(), "1".into()), ("b".into(), "2".into())];
        let mut b = base.clone();
        b.headers = vec![("B".into(), "2".into()), ("a".into(), "1".into())];
        assert_eq!(call_text("linear", &a), call_text("linear", &b));
        // The length prefix keeps two lists apart.
        let mut a = base.clone();
        a.params = vec![("ab".into(), "c".into())];
        let mut b = base;
        b.params = vec![("a".into(), "bc".into())];
        assert_ne!(call_text("linear", &a), call_text("linear", &b));
    }

    #[test]
    fn the_json_round_trips() {
        let t = DateTime::from_timestamp_millis(1_700_000_000_123).unwrap_or_default();
        let a = GrantApproval {
            id: Uuid::from_u128(1),
            grant_id: Uuid::from_u128(2),
            integration: "linear".into(),
            method: "POST".into(),
            path: "/issues".into(),
            goal: Some("g".into()),
            intent: None,
            status: ApprovalStatus::Approved,
            created_at: t,
            expires_at: t,
            decided_at: Some(t),
            used_at: None,
        };
        assert_eq!(GrantApproval::from_json(&a.to_json()), Some(a));
        assert_eq!(GrantApproval::from_json(&serde_json::json!({})), None);
        let ticket = ApprovalTicket {
            id: Uuid::from_u128(1),
            grant_id: Uuid::from_u128(2),
            expires_at: t,
            approval_url: None,
        };
        assert_eq!(ApprovalTicket::from_json(&ticket.to_json()), Some(ticket));
    }

    #[test]
    fn status_names_round_trip() {
        for s in [
            ApprovalStatus::Pending,
            ApprovalStatus::Approved,
            ApprovalStatus::Denied,
            ApprovalStatus::Used,
            ApprovalStatus::Expired,
        ] {
            assert_eq!(ApprovalStatus::parse(s.as_str()), Some(s));
        }
        assert_eq!(ApprovalStatus::parse("x"), None);
    }
}
