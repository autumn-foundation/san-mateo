# ADR 0033: The health of the connections

- Status: Accepted. Amended on 2026-12-28: the state `lapsed`.
- Date: 2026-12-12

## Context

San Mateo keeps the refresh state of each connection: the failed days
(`refresh_attempts`), `refresh_exhausted`, the last refresh success and
failure, the token expiry and the last read (`last_fetched_at`).
`GET /connections` shows only `refresh_exhausted`. The refresh webhooks
tell the app about each failure, one at a time, and only when the app
keeps them.

So an operator cannot ask one question: which connections are about to
break, and what must I do for each? A connection that fails its refresh
on four days is exhausted (`MAX_FAILED_REFRESH_DAYS`). Until then, a
reconnect link to the end user prevents the outage. After it, each call
for that end user fails.

## Decision

- `policy::connection_health(exhausted, attempts, expired, refreshable,
  idle)` gives the state of one connection. The worst fact wins:
  `HEALTH_EXHAUSTED`, then `HEALTH_LAPSED` (expired and not refreshable),
  then `HEALTH_FAILING` (attempts above zero), then `HEALTH_EXPIRED`,
  then `HEALTH_IDLE`, else `HEALTH_OK`.
  `policy::failure_days_left(attempts, max_days)` gives the days of
  failed refresh before the connection is exhausted. The Verus spec
  proves that `HEALTH_OK` comes only when no fact is true, that
  `HEALTH_EXHAUSTED` comes exactly for an exhausted connection, that a
  failed refresh is never healthy, and that the days left are zero
  exactly when `record_failure` marks the connection exhausted.
- `SanMateo::connection_health(env, &HealthQuery)` reads the connections
  of the environment (optional integration filter) and gives
  `ConnectionHealth { checked_at, idle_after, counts, attention }`.
  `attention` holds only the connections that are not healthy: the
  worst state first, then the fewest days left, then the connection id.
  Each item has a `next_step`: `reconnect`, `watch`, `refresh` or
  `review`.
- A token with an expiry and no refresh token is `lapsed` when it expires:
  no read and no sweep can renew it. Its next step is `reconnect`. It
  comes before `failing`, because a failing refresh can still work. The
  fact is `ConnectionRow::refreshable` (ADR 0059), so the report still
  opens no credentials. The Verus spec proves that `HEALTH_EXPIRED` comes
  only for a refreshable connection, so its next step, `refresh`, can
  work. (#216)
- A token is expired when `credentials_expires_at` is at or before now
  (`token_expired` with a zero buffer). A connection is idle when no
  caller read it for the idle time (default 30 days). For a connection
  with no read, the idle time starts at its creation. `idle_days=0`
  turns the idle check off.
- A reconnect is not a read. It keeps `last_fetched_at`, so the report
  after a reconnect still counts from the last read. In each `Store`, only
  `touch_connection` changes the read time of a stored connection.
- `GET /health/connections` gives it as JSON, with `idle_days` and
  `integrationId` (or `provider_config_key`). The scope is
  `environment:connections:list`: the reply names connection ids and
  times, which that scope already shows. The path is under `/health`, not
  `/connections/health`, so that it does not hide a connection with the
  id `health` from `GET /connections/{id}`.
- The MCP tool `connections_health` calls the route as the caller.
- No new `Store` method and no migration: the report uses
  `Store::list_connections` and only the refresh columns of the row. It
  opens no credentials, calls no provider and writes nothing.

## Consequences

- An operator or an agent sees the connections to fix before the end
  users see failures, and the next step for each.
- Like `GET /connections`, the report reads each connection of the
  environment. There is no page. A page or a store-side count can come
  later for an environment with very many connections.
- `expired` is advice. A provider mode that makes a new token on each
  read (TWO_STEP, JWT) is often expired between reads, and the next read
  fixes it. The state tells the operator that the refresh sweep did not
  run for it.
- A row from before the `refreshable` column says that a refresh can renew
  it. The report shows it as `expired` until the refresh sweep corrects
  the row (ADR 0059).
- The key reach of ADR 0025 shows the new route and the new tool for a
  key with `environment:connections:list`, from `ROUTES`, with no other
  change.
