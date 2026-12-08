# ADR 0022: OCSF export of the grant call log

- Status: Accepted
- Date: 2026-12-08

## Context

Each call through a grant writes one row to the grant call log (ADR 0014):
the grant, the integration, the connection, the method, the path, the
status of the provider and the verdict of `policy::grant_check`. The log
holds no body and no query string. Today an operator reads it one grant at
a time (`GET /grants/{id}/calls`).

A security team reads audit data in its SIEM. The Open Cybersecurity
Schema Framework (OCSF) is the shared format of the SIEMs and data lakes
(Splunk, Amazon Security Lake, Microsoft Sentinel, Google SecOps). The
roadmap (Phase 3, theme 5) asks for the audit as OCSF events.

## Decision

`GET /audit/ocsf` (scope `environment:audit:read`) returns the grant call
log of the environment as OCSF 1.3.0 events of the class API Activity
(`class_uid` 6003, category Application Activity 6).

- **Order and paging.** The events come in the order `(at, id)`, oldest
  first. The reply has `next_cursor` when more rows exist. The cursor is
  opaque: it holds the `(at, id)` of the last row. A collector stores the
  cursor and asks again later. Because the order is strict, a page never
  repeats or skips a row that was written before the request. A row can be
  written with an `at` before a cursor that a collector holds, when two
  calls end at the same time on two servers. Such a row is missed. The
  export is at least once only inside one store order. Do not claim more.
- **Store.** `Store::list_environment_grant_calls(env, after, limit)`, with
  a conformance case. Both database stores get an index on
  `(environment, at, id)`.
- **Mapping.** One event for each call.
  - `activity_id` from the method: `GET`, `HEAD`, `OPTIONS` are Read (2),
    `POST` is Create (1), `PUT` and `PATCH` are Update (3), `DELETE` is
    Delete (4), others are Other (99). `type_uid` is `600300 +
    activity_id`.
  - `status_id`, `severity_id` and `disposition` come from
    `policy::ocsf_outcome(verdict, status)`. A call is a Success (1,
    Informational) only when the grant allowed it and the provider replied
    below 400. A provider error or a call with no reply is a Failure (2,
    Low). A call that the grant refused is a Failure (2, Medium). Verus
    proves that a refused call is never a Success.
  - `actor.user.uid` is the end user of the grant. `actor.app_name` is the
    name of the grant (the agent). `actor.session.uid` is the grant id.
  - `api.operation` is the method, `api.service.name` is the integration,
    `api.request.uid` is the call id. `http_request` has the method and the
    path. `http_response.code` is the status of the provider.
    `resources` has the connection, when the call found one.
  - `status_detail` names the verdict, for example `read_only`.
  - `metadata` has `version` `1.3.0`, `product` San Mateo with the crate
    version, `uid` (the call id) and `log_name` `grant_calls`.
  - `cloud.provider` is `self-hosted` and `src_endpoint` is empty: the log
    has no network data. OCSF requires both objects.
  - `unmapped.san_mateo` has the environment and the verdict code.
- **No new data.** The export reads the log. It adds no body, no query
  string and no token to an event.

## Consequences

- A SIEM pulls the agent calls of an environment with one API key.
- Sign-in events (MCP sign-in, ID-JAG) have no log yet. A later change adds
  an Authentication (3002) log for them, with the user goal and the agent
  intent of each tool call.
- A push to a collector (webhook or a camel route) is later work. A pull
  with a cursor needs no new delivery state.
