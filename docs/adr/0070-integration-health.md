# ADR 0070: The health of the integrations

- Status: Accepted
- Date: 2027-01-02

## Context

A call through a grant fails with a 401 or a 503. Is it this user, our app,
or the provider? Each answer asks for a different step: send one reconnect
link, fix the app at the provider, or wait. The wrong step costs much. A
product that sends a reconnect link to each user during an outage loses
their trust, and the links do not help.

The health report (ADR 0033) and the connection check (ADR 0062) look at
one connection at a time, so they cannot tell. But the grant call log holds
the provider status of each call of each connection. The other connections
of the same integration are the control group.

## Decision

- `GET /health/integrations` and `SanMateo::integration_health` compare the
  connections of each integration over a window (`window_ms`, one minute to
  seven days, default one hour).
- The newest reply of a connection gives its state. `policy::reply_class`
  knows three faults: `unauthorized` (401), `rate_limited` (429) and
  `server_error` (5xx). Each other status is an answer. A 403 or a 404 tells
  about the request.
- `policy::fault_scope(seen, hit)` gives how many connections have a fault:
  `most` (more than half of two or more), `some` (at least as many do not
  have it) or `unsure` (only one connection made calls). The Verus spec
  proves:
  - `most` needs two or more connections with the fault. So one user who
    revoked the access never looks like an outage.
  - `some` always has a connection without the fault.
  - One more connection with the fault never lowers the scope.
  - Two faults of one integration are never both `most`.
- The fault and its scope give the next step:

  | Fault | `unsure` | `some` | `most` |
  |---|---|---|---|
  | `unauthorized` | `check_connection` | `reconnect` | `check_integration` |
  | `rate_limited` | `slow_down` | `slow_down` | `slow_down` |
  | `server_error` | `wait` | `review_calls` | `wait` |

- The newest reply is the last one that entered the log. A call enters the
  log when it ends, so a slow call that failed last counts last. An outage
  that ended shows no fault after one good reply of each connection.
- A call that the grant refused does not count: it did not go out. A tool
  call does not count: its status tells about the code of the app.
- A call with no final reply is a network failure or a caller that went
  away. The log does not tell the two apart, so the report gives only their
  number (`no_reply`) and makes no fault of it.
- The scope is `environment:audit:read`. The reply holds data of the call
  log, which `GET /audit/ocsf` gives for that scope.
- A new `Store` method, `list_newest_environment_grant_calls`, reads the log
  from its end. The index of ADR 0022 on `(environment, seq)` serves it, so
  there is no migration. The report reads at most 5,000 entries, and
  `complete` is `false` when the window holds more.

## Consequences

- An operator knows from one call whom to ask: the user, the own team or the
  provider. It opens no credentials, calls no provider and writes nothing.
- Only calls through a grant are in the log. A call of `/proxy` with a
  secret key is not in the report.
- A connection that the user connected again keeps its old fault until its
  next call. `at` tells when the call was: compare it with the time of the
  reconnect.
- A partial outage that hits at most half of the connections shows as
  `some`.
- An app with its own `Store` must add the new method.
- There is no webhook and no MCP tool. They can come with demand.
