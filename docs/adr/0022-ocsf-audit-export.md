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

- **Order and paging.** The events come in the order in which the calls
  entered the log. A call enters the log when it ends. The reply has
  `next_cursor` when more rows exist. The cursor is opaque: it names the
  last row. A collector stores the cursor and asks again later. A new row
  always goes after each row that a reader can see, so a page never repeats
  or skips a row. See the amendment below for the reason.
- **Store.** `Store::list_environment_grant_calls(env, after, limit)`, with
  a conformance case. Both database stores have a column `seq` and a unique
  index on `(environment, seq)`.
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

## Amendment 1 (2026-12-24): the order of the log, not of the start times

The first version paged in the order `(at, id)`. `at` is the start of the
call, but the row is written after the provider replied. So a slow call got
a place before a cursor that the collector already had, and the collector
never saw it (issue 164). One server and one slow call were enough.

- **Decision.** Each row has a `seq`, one series for each environment. The
  export pages on it.
- **Postgres.** A trigger takes the next `seq` from the row of the
  environment in `sm_grant_call_seqs`. The insert keeps the lock of that row
  until its commit, so the rows become visible in the order of `seq`. A
  Postgres sequence does not do: it gives out a number before the commit,
  and the lower of two numbers can become visible last. The trigger also
  numbers the rows of an older server during a rolling upgrade.
- **SQLite and Durable Objects.** The insert takes `MAX(seq) + 1`. Only one
  writer runs at a time.
- **Cost.** On Postgres, the log inserts of one environment wait for each
  other, one commit each. Environments do not wait for each other.
- **Old cursors.** The migration numbers the old rows in the order
  `(at, id)`, and the form of the cursor does not change. A stored cursor
  points at the same place as before.
- **An unknown cursor is an error.** The store looks up the row of the
  cursor. When it is not in the log of the environment, the reply is 400. An
  empty page would hide the loss. A later change that deletes old rows must
  keep the row of the last `seq` on SQLite, and must decide what an old
  cursor gets.

Rejected:

- **Write the row at the start and complete it at the end.** The log is
  append-only, and a collector would get a call with no result.
- **Stop each page before a safe time.** A call with retries has no short
  upper bound, so each event would come late, and a longer call would still
  be missed.

A row that San Mateo never writes is still missing: the process stopped
during the call, or the store refused the insert (a warning in the server
log).
