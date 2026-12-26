//! The OCSF export of the grant call log (ADR 0022).
//!
//! Each call through a grant is one OCSF 1.3.0 event of the class API
//! Activity (6003). The events come in the order in which the calls entered
//! the log. The order of their start times does not do: a slow call enters
//! the log after a collector passed its start. An opaque cursor names the
//! last event.
//! The export adds no body, no query string and no token: it reads only the
//! log, which holds none of them.

use std::collections::{HashMap, HashSet};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use uuid::Uuid;

use super::txn_token::grant_actor;
use super::{SanMateo, invalid};
use crate::error::Result;
use crate::policy::{
    GRANT_ALLOW, GRANT_APPROVAL_DENIED, GRANT_APPROVAL_PENDING, GRANT_EXHAUSTED, GRANT_EXPIRED,
    GRANT_INVALID_REQUEST, GRANT_METHOD, GRANT_NO_INTEGRATION, GRANT_NO_PURPOSE,
    GRANT_OTHER_END_USER, GRANT_PATH, GRANT_POLICY_DENIED, GRANT_POLICY_UNAVAILABLE,
    GRANT_RATE_LIMITED, GRANT_READ_ONLY, GRANT_REVOKED, GRANT_TOOL, OCSF_INFORMATIONAL, OCSF_LOW,
    OCSF_MEDIUM, OCSF_SUCCESS, ocsf_outcome,
};
use crate::store::{GrantCallRow, GrantRow};

/// The OCSF schema version of the events.
pub const OCSF_VERSION: &str = "1.3.0";
/// The OCSF class API Activity.
pub const OCSF_API_ACTIVITY: u32 = 6003;
/// The most events in one page.
pub const MAX_AUDIT_PAGE: u32 = 1_000;

/// One page of the OCSF export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditPage {
    /// The events, in the order in which the calls entered the log.
    pub events: Vec<Value>,
    /// The cursor of the next page. `None` when no more rows exist now.
    pub next_cursor: Option<String>,
}

/// The name of a `GRANT_*` verdict.
#[must_use]
pub const fn verdict_name(verdict: u8) -> &'static str {
    match verdict {
        GRANT_ALLOW => "allow",
        GRANT_REVOKED => "revoked",
        GRANT_EXPIRED => "expired",
        GRANT_OTHER_END_USER => "other_end_user",
        GRANT_NO_INTEGRATION => "no_integration",
        GRANT_READ_ONLY => "read_only",
        GRANT_EXHAUSTED => "exhausted",
        GRANT_NO_PURPOSE => "no_purpose",
        GRANT_POLICY_DENIED => "policy_denied",
        GRANT_POLICY_UNAVAILABLE => "policy_unavailable",
        GRANT_METHOD => "method",
        GRANT_PATH => "path",
        GRANT_TOOL => "tool",
        GRANT_RATE_LIMITED => "rate_limited",
        GRANT_APPROVAL_PENDING => "approval_pending",
        GRANT_APPROVAL_DENIED => "approval_denied",
        GRANT_INVALID_REQUEST => "invalid_request",
        _ => "unknown",
    }
}

/// The OCSF `activity_id` and its name for an HTTP method.
fn activity(method: &str) -> (u32, &'static str) {
    match method.to_ascii_uppercase().as_str() {
        "GET" | "HEAD" | "OPTIONS" => (2, "Read"),
        "POST" => (1, "Create"),
        "PUT" | "PATCH" => (3, "Update"),
        "DELETE" => (4, "Delete"),
        _ => (99, "Other"),
    }
}

const fn severity_name(id: u8) -> &'static str {
    match id {
        OCSF_INFORMATIONAL => "Informational",
        OCSF_LOW => "Low",
        OCSF_MEDIUM => "Medium",
        _ => "Unknown",
    }
}

/// The cursor of a row: base64url of `<nanoseconds>.<id>`. Only the id
/// gives the place in the log. The time stays, so that a cursor of an older
/// server works here, and a cursor of this server works there during an
/// upgrade.
fn encode_cursor(at: DateTime<Utc>, id: Uuid) -> String {
    let nanos = at
        .timestamp_nanos_opt()
        .unwrap_or_else(|| at.timestamp_micros().saturating_mul(1000));
    URL_SAFE_NO_PAD.encode(format!("{nanos}.{id}"))
}

/// The id of the row that `cursor` names.
fn decode_cursor(cursor: &str) -> Result<Uuid> {
    let bad = || invalid("the cursor is not valid");
    let text = URL_SAFE_NO_PAD.decode(cursor).map_err(|_| bad())?;
    let text = String::from_utf8(text).map_err(|_| bad())?;
    let (nanos, id) = text.split_once('.').ok_or_else(bad)?;
    nanos.parse::<i64>().map_err(|_| bad())?;
    Uuid::parse_str(id).map_err(|_| bad())
}

/// Maps one call of the log to an OCSF API Activity event. `grant` adds
/// the end user and the name of the grant, when the grant still exists.
/// The event has no actor chain: [`ocsf_event_in_chain`] adds it.
#[must_use]
pub fn ocsf_event(call: &GrantCallRow, grant: Option<&GrantRow>) -> Value {
    ocsf_event_in_chain(call, grant, &ActChain::default())
}

/// The grants above the grant of a call, root first (ADR 0045).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActChain {
    /// The ids of the grants above the grant of the call, root first.
    pub above: Vec<Uuid>,
    /// `true` when a grant of the chain is no longer in the store, so the
    /// chain lacks the grants above it.
    pub truncated: bool,
}

/// Maps one call of the log to an OCSF API Activity event, with the
/// delegation chain of the call in `unmapped.san_mateo` (ADR 0045).
///
/// `act` is the grant of the call and `actchain` holds the grants above
/// it, root first, in the shape of the transaction token of the call. Its
/// `txn` claim is the `metadata.uid` of the event.
#[must_use]
pub fn ocsf_event_in_chain(
    call: &GrantCallRow,
    grant: Option<&GrantRow>,
    chain: &ActChain,
) -> Value {
    let (activity_id, activity_name) = activity(&call.method);
    let (status_id, severity_id) = ocsf_outcome(
        call.verdict,
        call.status.is_some(),
        call.status.unwrap_or(0),
    );
    let mut actor = json!({"session": {"uid": call.grant_id.to_string()}});
    if let Some(g) = grant {
        actor["user"] = json!({"uid": g.end_user_id, "type_id": 1, "type": "User"});
        actor["app_name"] = json!(g.display_name);
    }
    let mut event = json!({
        "activity_id": activity_id,
        "activity_name": activity_name,
        "category_uid": 6,
        "category_name": "Application Activity",
        "class_uid": OCSF_API_ACTIVITY,
        "class_name": "API Activity",
        "type_uid": OCSF_API_ACTIVITY * 100 + activity_id,
        "type_name": format!("API Activity: {activity_name}"),
        "severity_id": severity_id,
        "severity": severity_name(severity_id),
        "status_id": status_id,
        "status": if status_id == OCSF_SUCCESS { "Success" } else { "Failure" },
        "status_detail": verdict_name(call.verdict),
        "time": call.at.timestamp_millis(),
        "metadata": {
            "version": OCSF_VERSION,
            "uid": call.id.to_string(),
            "log_name": "grant_calls",
            "product": {
                "name": "San Mateo",
                "vendor_name": "San Mateo",
                "version": env!("CARGO_PKG_VERSION"),
            },
        },
        "actor": actor,
        "api": {
            "operation": call.method,
            "service": {"name": call.integration},
            "request": {"uid": call.id.to_string()},
        },
        "http_request": {
            "http_method": call.method,
            "url": {"path": call.path},
        },
        "cloud": {"provider": "self-hosted"},
        "src_endpoint": {},
        "osint": [],
        "unmapped": {
            "san_mateo": {
                "environment": call.environment,
                "verdict": call.verdict,
                "act": {"sub": grant_actor(call.grant_id)},
                "actchain": chain
                    .above
                    .iter()
                    .map(|id| json!({"sub": grant_actor(*id)}))
                    .collect::<Vec<_>>(),
            },
        },
    });
    if chain.truncated {
        event["unmapped"]["san_mateo"]["actchain_truncated"] = json!(true);
    }
    if let Some(code) = call.status {
        event["http_response"] = json!({"code": code});
        event["status_code"] = json!(code.to_string());
    }
    // The texts are untrusted. They go in `data`, never in a field that a
    // SIEM rule reads as a fact, such as `message` or `status_detail`.
    let mut data = serde_json::Map::new();
    if let Some(goal) = &call.goal {
        data.insert("goal".to_owned(), json!(goal));
    }
    if let Some(intent) = &call.intent {
        data.insert("intent".to_owned(), json!(intent));
    }
    if !data.is_empty() {
        event["api"]["request"]["data"] = Value::Object(data);
    }
    if let Some(conn) = &call.connection_id {
        event["resources"] = json!([{
            "type": "connection",
            "uid": conn,
            "name": call.integration,
        }]);
    }
    event
}

impl SanMateo {
    /// Returns one page of the OCSF export of the grant call log of an
    /// environment (`GET /audit/ocsf`). `cursor` is the `next_cursor` of the
    /// page before. `limit` is 1 to [`MAX_AUDIT_PAGE`].
    ///
    /// The events come in the order in which the calls entered the log. So a
    /// call that is still in flight comes after each cursor given out
    /// before it ended.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] for an unknown environment, a bad
    /// cursor, a cursor of a call that is not in the log of `env` or a bad
    /// limit, and store errors.
    pub async fn audit_ocsf(
        &self,
        env: &str,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<AuditPage> {
        self.environment(env)?;
        if limit == 0 || limit > MAX_AUDIT_PAGE {
            return Err(invalid("limit must be 1 to 1000"));
        }
        let after = cursor.map(decode_cursor).transpose()?;
        let mut rows = self
            .inner
            .store
            .list_environment_grant_calls(env, after, limit + 1)
            .await?;
        let more = rows.len() > usize::try_from(limit).unwrap_or(usize::MAX);
        rows.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        let grants = self.grants_and_above(env, &rows).await?;
        let mut chains: HashMap<Uuid, ActChain> = HashMap::new();
        for row in &rows {
            chains
                .entry(row.grant_id)
                .or_insert_with(|| act_chain(row.grant_id, &grants));
        }
        let no_chain = ActChain::default();
        let events = rows
            .iter()
            .map(|r| {
                ocsf_event_in_chain(
                    r,
                    grants.get(&r.grant_id),
                    chains.get(&r.grant_id).unwrap_or(&no_chain),
                )
            })
            .collect();
        let next_cursor = rows
            .last()
            .filter(|_| more)
            .map(|r| encode_cursor(r.at, r.id));
        Ok(AuditPage {
            events,
            next_cursor,
        })
    }
}

impl SanMateo {
    /// The grants of `calls` and each grant above them that [`act_chain`]
    /// reads. A grant that is not in the store has no entry.
    ///
    /// It reads the grants of the calls, then the grants above those, one
    /// level at a time. So a page needs one store call for each level of
    /// its longest chain, and not one for each grant.
    async fn grants_and_above(
        &self,
        env: &str,
        calls: &[GrantCallRow],
    ) -> Result<HashMap<Uuid, GrantRow>> {
        let mut found: HashMap<Uuid, GrantRow> = HashMap::new();
        let mut want: HashSet<Uuid> = calls.iter().map(|c| c.grant_id).collect();
        // The grant itself, then at most MAX_GRANT_DEPTH grants above it.
        for _ in 0..=super::MAX_GRANT_DEPTH {
            if want.is_empty() {
                break;
            }
            let ids: Vec<Uuid> = want.drain().collect();
            let rows = self.inner.store.get_grants(env, &ids).await?;
            want.extend(rows.iter().filter_map(|g| g.parent_id));
            found.extend(rows.into_iter().map(|g| (g.id, g)));
            want.retain(|id| !found.contains_key(id));
        }
        Ok(found)
    }
}

/// The grants above the grant `id`, root first.
fn act_chain(id: Uuid, grants: &HashMap<Uuid, GrantRow>) -> ActChain {
    let mut above = Vec::new();
    let mut truncated = false;
    let mut next = Some(id);
    while let Some(at) = next {
        let Some(row) = grants.get(&at) else {
            // The grant of the call itself can be gone. Then the chain is
            // not known at all.
            truncated = true;
            break;
        };
        if at != id {
            above.push(at);
        }
        // A chain is at most MAX_GRANT_DEPTH long. A longer walk is a loop
        // in the store, so the walk stops.
        if above.len() >= super::MAX_GRANT_DEPTH {
            truncated = true;
            break;
        }
        next = row.parent_id;
    }
    above.reverse();
    ActChain { above, truncated }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone as _;

    fn call(method: &str, verdict: u8, status: Option<u16>) -> GrantCallRow {
        GrantCallRow {
            id: Uuid::from_u128(7),
            environment: "dev".to_owned(),
            grant_id: Uuid::from_u128(9),
            integration: "github".to_owned(),
            connection_id: Some("conn-1".to_owned()),
            method: method.to_owned(),
            path: "/repos/a/b/issues".to_owned(),
            status,
            verdict,
            at: Utc.timestamp_opt(1_700_000_000, 123_456_789).unwrap(),
            goal: None,
            intent: None,
        }
    }

    #[test]
    fn methods_map_to_activities() {
        for (m, id) in [
            ("GET", 2),
            ("head", 2),
            ("OPTIONS", 2),
            ("POST", 1),
            ("PUT", 3),
            ("PATCH", 3),
            ("DELETE", 4),
            ("TRACE", 99),
        ] {
            let e = ocsf_event(&call(m, GRANT_ALLOW, Some(200)), None);
            assert_eq!(e["activity_id"], id, "{m}");
            assert_eq!(e["type_uid"], 600_300 + id, "{m}");
        }
    }

    #[test]
    fn an_allowed_call_is_a_success_and_a_refusal_is_a_failure() {
        let ok = ocsf_event(&call("GET", GRANT_ALLOW, Some(201)), None);
        assert_eq!(ok["status_id"], 1);
        assert_eq!(ok["status"], "Success");
        assert_eq!(ok["severity"], "Informational");
        assert_eq!(ok["status_code"], "201");
        assert_eq!(ok["http_response"]["code"], 201);
        let upstream = ocsf_event(&call("GET", GRANT_ALLOW, Some(503)), None);
        assert_eq!(upstream["status"], "Failure");
        assert_eq!(upstream["severity"], "Low");
        let refused = ocsf_event(&call("POST", GRANT_READ_ONLY, None), None);
        assert_eq!(refused["status"], "Failure");
        assert_eq!(refused["severity"], "Medium");
        assert_eq!(refused["status_detail"], "read_only");
        assert!(refused.get("http_response").is_none());
        assert_eq!(refused["unmapped"]["san_mateo"]["verdict"], GRANT_READ_ONLY);
    }

    #[test]
    fn goal_and_intent_go_in_the_request_data() {
        let bare = ocsf_event(&call("GET", GRANT_ALLOW, Some(200)), None);
        assert!(bare["api"]["request"].get("data").is_none());
        let told = GrantCallRow {
            goal: Some("plan the week".to_owned()),
            intent: Some("read the calendar".to_owned()),
            ..call("GET", GRANT_ALLOW, Some(200))
        };
        let e = ocsf_event(&told, None);
        assert_eq!(e["api"]["request"]["data"]["goal"], "plan the week");
        assert_eq!(e["api"]["request"]["data"]["intent"], "read the calendar");
        assert_eq!(e["api"]["request"]["uid"], told.id.to_string());
        let half = GrantCallRow { goal: None, ..told };
        let e = ocsf_event(&half, None);
        assert!(e["api"]["request"]["data"].get("goal").is_none());
        assert_eq!(e["api"]["request"]["data"]["intent"], "read the calendar");
    }

    #[test]
    fn the_event_names_the_actor_and_its_chain_root_first() {
        let bare = ocsf_event(&call("GET", GRANT_ALLOW, Some(200)), None);
        let sm = &bare["unmapped"]["san_mateo"];
        assert_eq!(sm["act"]["sub"], grant_actor(Uuid::from_u128(9)));
        assert_eq!(sm["actchain"], json!([]));
        assert!(sm.get("actchain_truncated").is_none());
        let chain = ActChain {
            above: vec![Uuid::from_u128(1), Uuid::from_u128(2)],
            truncated: true,
        };
        let e = ocsf_event_in_chain(&call("GET", GRANT_ALLOW, Some(200)), None, &chain);
        let sm = &e["unmapped"]["san_mateo"];
        assert_eq!(
            sm["actchain"],
            json!([
                {"sub": grant_actor(Uuid::from_u128(1))},
                {"sub": grant_actor(Uuid::from_u128(2))},
            ])
        );
        assert_eq!(sm["actchain_truncated"], true);
    }

    #[test]
    fn each_verdict_has_a_name() {
        for v in 0..=GRANT_INVALID_REQUEST {
            assert_ne!(verdict_name(v), "unknown");
        }
        assert_eq!(verdict_name(200), "unknown");
        assert_eq!(severity_name(9), "Unknown");
    }

    #[test]
    fn the_event_has_the_required_objects_and_no_query() {
        let e = ocsf_event(&call("GET", GRANT_ALLOW, Some(200)), None);
        for key in [
            "activity_id",
            "category_uid",
            "class_uid",
            "severity_id",
            "type_uid",
            "metadata",
            "time",
            "actor",
            "api",
            "cloud",
            "osint",
            "src_endpoint",
        ] {
            assert!(e.get(key).is_some(), "{key}");
        }
        assert_eq!(e["time"], 1_700_000_000_123_i64);
        assert_eq!(e["metadata"]["version"], OCSF_VERSION);
        assert_eq!(e["actor"]["session"]["uid"], Uuid::from_u128(9).to_string());
        assert!(e["actor"].get("user").is_none(), "no grant, no user");
        assert_eq!(e["resources"][0]["uid"], "conn-1");
        let mut no_conn = call("GET", GRANT_ALLOW, Some(200));
        no_conn.connection_id = None;
        assert!(ocsf_event(&no_conn, None).get("resources").is_none());
    }

    #[test]
    fn cursors_round_trip_with_nanoseconds() {
        let at = Utc.timestamp_opt(1_700_000_000, 123_456_789).unwrap();
        let id = Uuid::new_v4();
        assert_eq!(decode_cursor(&encode_cursor(at, id)).unwrap(), id);
        for bad in [
            "",
            "!!",
            &URL_SAFE_NO_PAD.encode("x.y"),
            &URL_SAFE_NO_PAD.encode("12"),
        ] {
            assert!(decode_cursor(bad).is_err(), "{bad}");
        }
        let not_utf8 = URL_SAFE_NO_PAD.encode([0xff, 0xfe]);
        assert!(decode_cursor(&not_utf8).is_err());
        let bad_id = URL_SAFE_NO_PAD.encode("12.nope");
        assert!(decode_cursor(&bad_id).is_err());
    }
}
