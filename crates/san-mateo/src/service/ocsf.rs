//! The JSON text of an OCSF API Activity event (ADR 0022).
//!
//! An event borrows the call and the grant that it shows. A page of the
//! export is thus written with no `serde_json::Value` tree. The fields are
//! in the order of their names: `Value` writes them in that order, and a
//! collector sees the same bytes from the library and from the route. See
//! `docs/perf/audit_export/README.md`.

use serde::{Serialize, Serializer};
use uuid::Uuid;

use super::audit::{ActChain, OCSF_API_ACTIVITY, OCSF_VERSION, severity_name, verdict_name};
use super::txn_token::GRANT_ACTOR_PREFIX;
use crate::policy::{OCSF_SUCCESS, ocsf_outcome};
use crate::store::{GrantCallRow, GrantRow};

/// The activity of an HTTP method.
struct Activity {
    id: u32,
    name: &'static str,
    type_name: &'static str,
}

impl Activity {
    const fn new(id: u32, name: &'static str, type_name: &'static str) -> Self {
        Self {
            id,
            name,
            type_name,
        }
    }

    fn of(method: &str) -> Self {
        let is = |names: &[&str]| names.iter().any(|n| method.eq_ignore_ascii_case(n));
        if is(&["GET", "HEAD", "OPTIONS"]) {
            Self::new(2, "Read", "API Activity: Read")
        } else if is(&["POST"]) {
            Self::new(1, "Create", "API Activity: Create")
        } else if is(&["PUT", "PATCH"]) {
            Self::new(3, "Update", "API Activity: Update")
        } else if is(&["DELETE"]) {
            Self::new(4, "Delete", "API Activity: Delete")
        } else {
            Self::new(99, "Other", "API Activity: Other")
        }
    }
}

/// One OCSF API Activity event.
#[derive(Serialize)]
pub(super) struct OcsfEvent<'a> {
    activity_id: u32,
    activity_name: &'static str,
    actor: Actor<'a>,
    api: Api<'a>,
    category_name: &'static str,
    category_uid: u32,
    class_name: &'static str,
    class_uid: u32,
    cloud: Cloud,
    http_request: HttpRequest<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_response: Option<HttpResponse>,
    metadata: Metadata,
    osint: [(); 0],
    #[serde(skip_serializing_if = "Option::is_none")]
    resources: Option<[Resource<'a>; 1]>,
    severity: &'static str,
    severity_id: u8,
    src_endpoint: Empty,
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    status_code: Option<StatusText>,
    status_detail: &'static str,
    status_id: u8,
    time: i64,
    type_name: &'static str,
    type_uid: u32,
    unmapped: Unmapped<'a>,
}

/// An object with no field.
#[derive(Serialize)]
struct Empty {}

#[derive(Serialize)]
struct Actor<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    app_name: Option<&'a str>,
    session: Uid,
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<User<'a>>,
}

#[derive(Serialize)]
struct Uid {
    uid: Uuid,
}

#[derive(Serialize)]
struct User<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    type_id: u32,
    uid: &'a str,
}

#[derive(Serialize)]
struct Api<'a> {
    operation: &'a str,
    request: Request<'a>,
    service: Service<'a>,
}

#[derive(Serialize)]
struct Request<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<Purpose<'a>>,
    uid: Uuid,
}

/// The goal and the intent. The texts are untrusted. They go in `data`,
/// never in a field that a SIEM rule reads as a fact, such as `message` or
/// `status_detail`.
#[derive(Serialize)]
struct Purpose<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    goal: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    intent: Option<&'a str>,
}

#[derive(Serialize)]
struct Service<'a> {
    name: &'a str,
}

#[derive(Serialize)]
struct Cloud {
    provider: &'static str,
}

#[derive(Serialize)]
struct HttpRequest<'a> {
    http_method: &'a str,
    url: Url<'a>,
}

#[derive(Serialize)]
struct Url<'a> {
    path: &'a str,
}

#[derive(Serialize)]
struct HttpResponse {
    code: u16,
}

#[derive(Serialize)]
struct Metadata {
    log_name: &'static str,
    product: Product,
    uid: Uuid,
    version: &'static str,
}

#[derive(Serialize)]
struct Product {
    name: &'static str,
    vendor_name: &'static str,
    version: &'static str,
}

#[derive(Serialize)]
struct Resource<'a> {
    name: &'a str,
    #[serde(rename = "type")]
    kind: &'static str,
    uid: &'a str,
}

#[derive(Serialize)]
struct Unmapped<'a> {
    san_mateo: Extra<'a>,
}

#[derive(Serialize)]
struct Extra<'a> {
    act: Sub,
    #[serde(serialize_with = "subs")]
    actchain: &'a [Uuid],
    #[serde(skip_serializing_if = "Option::is_none")]
    actchain_truncated: Option<bool>,
    environment: &'a str,
    verdict: u8,
}

/// The actor of a grant: `{"sub": grant_actor(id)}`.
#[derive(Serialize)]
struct Sub {
    #[serde(serialize_with = "actor_name")]
    sub: Uuid,
}

/// Writes the text of [`super::grant_actor`].
#[allow(clippy::trivially_copy_pass_by_ref)] // serde gives a reference.
fn actor_name<S: Serializer>(id: &Uuid, s: S) -> Result<S::Ok, S::Error> {
    s.collect_str(&format_args!("{GRANT_ACTOR_PREFIX}{id}"))
}

fn subs<S: Serializer>(ids: &[Uuid], s: S) -> Result<S::Ok, S::Error> {
    s.collect_seq(ids.iter().map(|id| Sub { sub: *id }))
}

/// An HTTP status as a JSON text.
struct StatusText(u16);

impl Serialize for StatusText {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&self.0)
    }
}

impl<'a> OcsfEvent<'a> {
    /// The event of `call`. `grant` gives the end user and the name of the
    /// grant, and `chain` the grants above it.
    pub(super) fn new(
        call: &'a GrantCallRow,
        grant: Option<&'a GrantRow>,
        chain: &'a ActChain,
    ) -> Self {
        let activity = Activity::of(&call.method);
        let (status_id, severity_id) = ocsf_outcome(
            call.verdict,
            call.status.is_some(),
            call.status.unwrap_or(0),
        );
        let purpose = Purpose {
            goal: call.goal.as_deref(),
            intent: call.intent.as_deref(),
        };
        Self {
            activity_id: activity.id,
            activity_name: activity.name,
            actor: Actor {
                app_name: grant.map(|g| g.display_name.as_str()),
                session: Uid { uid: call.grant_id },
                user: grant.map(|g| User {
                    kind: "User",
                    type_id: 1,
                    uid: &g.end_user_id,
                }),
            },
            api: Api {
                operation: &call.method,
                request: Request {
                    data: (purpose.goal.is_some() || purpose.intent.is_some()).then_some(purpose),
                    uid: call.id,
                },
                service: Service {
                    name: &call.integration,
                },
            },
            category_name: "Application Activity",
            category_uid: 6,
            class_name: "API Activity",
            class_uid: OCSF_API_ACTIVITY,
            cloud: Cloud {
                provider: "self-hosted",
            },
            http_request: HttpRequest {
                http_method: &call.method,
                url: Url { path: &call.path },
            },
            http_response: call.status.map(|code| HttpResponse { code }),
            metadata: Metadata {
                log_name: "grant_calls",
                product: Product {
                    name: "San Mateo",
                    vendor_name: "San Mateo",
                    version: env!("CARGO_PKG_VERSION"),
                },
                uid: call.id,
                version: OCSF_VERSION,
            },
            osint: [],
            resources: call.connection_id.as_deref().map(|uid| {
                [Resource {
                    name: &call.integration,
                    kind: "connection",
                    uid,
                }]
            }),
            severity: severity_name(severity_id),
            severity_id,
            src_endpoint: Empty {},
            status: if status_id == OCSF_SUCCESS {
                "Success"
            } else {
                "Failure"
            },
            status_code: call.status.map(StatusText),
            status_detail: verdict_name(call.verdict),
            status_id,
            time: call.at.timestamp_millis(),
            type_name: activity.type_name,
            type_uid: OCSF_API_ACTIVITY * 100 + activity.id,
            unmapped: Unmapped {
                san_mateo: Extra {
                    act: Sub { sub: call.grant_id },
                    actchain: &chain.above,
                    actchain_truncated: chain.truncated.then_some(true),
                    environment: &call.environment,
                    verdict: call.verdict,
                },
            },
        }
    }
}
