//! The grants and the grant calls of the grant reads.
//!
//! Each item borrows the grant or the call that it shows, so a list is
//! written with no `serde_json::Value` tree. The fields are in the order of
//! their names: `Value` writes them in that order, and the reply keeps its
//! bytes. See `docs/perf/grant_reads/README.md`.
//!
//! Each `From` names all fields of its source, so a new field does not
//! compile until the reply shows it or leaves it out on purpose.

use serde::Serialize;
use uuid::Uuid;

use super::rfc3339;
use crate::service::{AgentGrant, GRANT_DETAIL_TYPE, Grant, GrantTreeNode, verdict_name};
use crate::store::{ApprovalMode, GrantActor, GrantCallRow, GrantIntegration, RateWindow};

/// A reply with the field `data` only.
#[derive(Serialize)]
pub(super) struct Data<T> {
    pub(super) data: T,
}

/// One grant. The fields that are `Option` with `skip_serializing_if` are
/// there only for a route that adds them.
#[derive(Serialize)]
pub(super) struct GrantItem<'a> {
    actor: Option<&'a GrantActor>,
    approval: ApprovalMode,
    authorization_details: Vec<DetailItem<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    calls_left: Option<CallsLeft>,
    #[serde(skip_serializing_if = "Option::is_none")]
    children: Option<usize>,
    created_at: String,
    decoy: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    depth: Option<usize>,
    display_name: &'a str,
    dpop_jkt: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    effective_calls_left: Option<CallsLeft>,
    #[serde(skip_serializing_if = "Option::is_none")]
    effective_standing: Option<&'static str>,
    end_user_id: &'a str,
    expires_at: String,
    id: Uuid,
    integrations: Vec<IntegrationItem<'a>>,
    last_used_at: Option<String>,
    max_uses: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    oversubscribed: Option<bool>,
    parent_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    promised: Option<u64>,
    require_dpop: bool,
    require_purpose: bool,
    revoked_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    standing: Option<&'static str>,
    uses: u64,
}

/// The calls that a grant has left: a number, or `null` with no limit.
#[derive(Serialize)]
struct CallsLeft(Option<u64>);

/// One integration of a grant, as [`GrantIntegration`] writes it.
#[derive(Serialize)]
struct IntegrationItem<'a> {
    key: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    methods: Option<&'a [String]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    paths: Option<&'a [String]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rate: Option<RateWindow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tools: Option<&'a [String]>,
    write: bool,
}

/// One RFC 9396 authorization detail, as
/// [`crate::service::to_authorization_details`] gives it.
#[derive(Serialize)]
struct DetailItem<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    actions: Option<&'a [String]>,
    identifier: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    paths: Option<&'a [String]>,
    privileges: &'static [&'static str],
    #[serde(skip_serializing_if = "Option::is_none")]
    rate: Option<RateWindow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tools: Option<&'a [String]>,
    #[serde(rename = "type")]
    kind: &'static str,
}

impl<'a> From<&'a GrantIntegration> for IntegrationItem<'a> {
    fn from(i: &'a GrantIntegration) -> Self {
        let GrantIntegration {
            key,
            write,
            methods,
            paths,
            tools,
            rate,
        } = i;
        Self {
            key,
            methods: methods.as_deref(),
            paths: paths.as_deref(),
            rate: *rate,
            tools: tools.as_deref(),
            write: *write,
        }
    }
}

impl<'a> From<&'a GrantIntegration> for DetailItem<'a> {
    fn from(i: &'a GrantIntegration) -> Self {
        let GrantIntegration {
            key,
            write,
            methods,
            paths,
            tools,
            rate,
        } = i;
        Self {
            actions: methods.as_deref(),
            identifier: key,
            paths: paths.as_deref(),
            privileges: if *write {
                &["read", "write"]
            } else {
                &["read"]
            },
            rate: *rate,
            tools: tools.as_deref(),
            kind: GRANT_DETAIL_TYPE,
        }
    }
}

impl<'a> From<&'a Grant> for GrantItem<'a> {
    fn from(g: &'a Grant) -> Self {
        let Grant {
            id,
            parent_id,
            display_name,
            end_user_id,
            integrations,
            expires_at,
            require_purpose,
            approval,
            max_uses,
            uses,
            created_at,
            revoked_at,
            last_used_at,
            require_dpop,
            dpop_jkt,
            actor,
        } = g;
        Self {
            actor: actor.as_ref(),
            approval: *approval,
            authorization_details: integrations.iter().map(DetailItem::from).collect(),
            calls_left: None,
            children: None,
            created_at: rfc3339(*created_at),
            decoy: g.is_decoy(),
            depth: None,
            display_name,
            dpop_jkt: dpop_jkt.as_deref(),
            effective_calls_left: None,
            effective_standing: None,
            end_user_id,
            expires_at: rfc3339(*expires_at),
            id: *id,
            integrations: integrations.iter().map(IntegrationItem::from).collect(),
            last_used_at: last_used_at.map(rfc3339),
            max_uses: *max_uses,
            oversubscribed: None,
            parent_id: *parent_id,
            promised: None,
            require_dpop: *require_dpop,
            require_purpose: *require_purpose,
            revoked_at: revoked_at.map(rfc3339),
            standing: None,
            uses: *uses,
        }
    }
}

/// A grant with its place in the delegation tree (ADR 0039).
impl<'a> From<&'a GrantTreeNode> for GrantItem<'a> {
    fn from(n: &'a GrantTreeNode) -> Self {
        Self {
            calls_left: Some(CallsLeft(n.calls_left)),
            children: Some(n.children),
            depth: Some(n.depth),
            effective_calls_left: Some(CallsLeft(n.effective_calls_left)),
            effective_standing: Some(standing_name(n.effective_standing)),
            oversubscribed: Some(n.oversubscribed()),
            promised: Some(n.promised),
            standing: Some(standing_name(n.standing)),
            ..Self::from(&n.grant)
        }
    }
}

/// A live grant of a person with its calls left (ADR 0060).
impl<'a> From<&'a AgentGrant> for GrantItem<'a> {
    fn from(g: &'a AgentGrant) -> Self {
        Self {
            calls_left: Some(CallsLeft(g.calls_left)),
            ..Self::from(&g.grant)
        }
    }
}

/// The name of a standing: `live`, or the verdict name of the refusal.
pub(super) const fn standing_name(standing: u8) -> &'static str {
    if standing == crate::policy::GRANT_ALLOW {
        "live"
    } else {
        verdict_name(standing)
    }
}

/// The `data` of a tree route.
#[derive(Serialize)]
pub(super) struct TreeItem<'a> {
    pub(super) grants: usize,
    pub(super) live: usize,
    pub(super) nodes: Vec<GrantItem<'a>>,
    pub(super) oversubscribed: usize,
    pub(super) root_id: Uuid,
}

/// The `data` of `GET /grants/access`.
#[derive(Serialize)]
pub(super) struct AccessItem<'a> {
    pub(super) end_user_id: &'a str,
    pub(super) grants: Vec<GrantItem<'a>>,
    pub(super) integrations: Vec<IntegrationAccessItem<'a>>,
}

/// What the grants of a person can do on one integration.
#[derive(Serialize)]
pub(super) struct IntegrationAccessItem<'a> {
    pub(super) access: &'static str,
    pub(super) grant_ids: &'a [Uuid],
    pub(super) integration: &'a str,
}

/// One entry of the call log of a grant.
#[derive(Serialize)]
pub(super) struct CallItem<'a> {
    at: String,
    connection_id: Option<&'a str>,
    goal: Option<&'a str>,
    id: Uuid,
    integration: &'a str,
    intent: Option<&'a str>,
    method: &'a str,
    path: &'a str,
    status: Option<u16>,
    verdict: &'static str,
}

impl<'a> From<&'a GrantCallRow> for CallItem<'a> {
    fn from(c: &'a GrantCallRow) -> Self {
        let GrantCallRow {
            id,
            environment: _,
            grant_id: _,
            integration,
            connection_id,
            method,
            path,
            status,
            verdict,
            at,
            goal,
            intent,
        } = c;
        Self {
            at: rfc3339(*at),
            connection_id: connection_id.as_deref(),
            goal: goal.as_deref(),
            id: *id,
            integration,
            intent: intent.as_deref(),
            method,
            path,
            status: *status,
            verdict: verdict_name(*verdict),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::service::to_authorization_details;

    #[test]
    fn an_integration_and_its_detail_are_those_of_the_library() {
        let texts = |list: &[&str]| Some(list.iter().map(|x| (*x).to_owned()).collect());
        let list = [
            GrantIntegration {
                methods: texts(&["GET", "POST"]),
                paths: texts(&["/v3/**"]),
                tools: texts(&["send"]),
                rate: Some(RateWindow {
                    calls: 5,
                    window_ms: 1_000,
                }),
                ..GrantIntegration::new("crm", true)
            },
            GrantIntegration::new("desk", false),
        ];
        let items: Vec<IntegrationItem<'_>> = list.iter().map(Into::into).collect();
        assert_eq!(json!(items), json!(list));
        let details: Vec<DetailItem<'_>> = list.iter().map(Into::into).collect();
        assert_eq!(json!(details), json!(to_authorization_details(&list)));
    }
}
