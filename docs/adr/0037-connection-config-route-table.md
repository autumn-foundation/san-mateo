# ADR 0037: The route table of inbound webhook routing

- Status: Accepted. Filed first as ADR 0033, a number that ADR 0033
  (connection health) also has. Renumbered on 2026-12-14.
- Date: 2026-12-12

## Context

ADR 0010 routes an inbound webhook to its connections by one top-level
value of their connection config: the provider names the key (GitHub App
`installation_id`, Slack `team.id`) and the webhook body gives the value.
`Store::list_connections` with `ConnectionFilter::connection_config` did
the lookup. No index covered it, so each webhook read all connections of
the integration and checked the value of each row.

The ledger profile (`docs/perf/ledger/webhooks-baseline/`, 72 webhooks,
8,000 connections) shows the cost: 99.7 % of the Postgres buffers and
99.6 % of the SQLite VM steps of the workload, and it grows with the
integration. On SQLite, 72 webhooks did 2.5 times the work of one full
background tick.

The key is not fixed. Each provider names its own, and a custom provider
can name any key. An expression index on one key does not work. A
Postgres GIN index on `connection_config` works for Postgres only:
SQLite and the Durable Object store have no such index.

## Decision

- A new table `sm_connection_routes (connection, key, value)` in each
  database store (`PgStore`, `SqliteStore`, `DoStore`). It has one row
  for each top-level string or number value of each object connection
  config, with the text that the lookup compares: `->>` on Postgres,
  `CAST(value AS TEXT)` on SQLite. A config that is not an object has no
  rows. `connection` refers to `sm_connections (id)` with `ON DELETE
  CASCADE`.
- Triggers keep the table, in the transaction of each write: after an
  insert of a connection, and after an update that changes
  `connection_config`. A token refresh or a read time does not touch the
  table. The store code does not write the table. The SQLite and Durable
  Object stores also delete the routes in `delete_connections`, as they
  do for records and sync states.
- The migration `20261212120000_connection_routes` (the same version in
  both stores) fills the table for the connections that exist.
- The lookup reads the route table first, then each connection by its
  primary key. It keeps the old exact check of each row, so the result is
  the same row set in the same order. SQLite uses `CROSS JOIN` to fix the
  join order. The Postgres index holds the first 200 characters of the
  key and of the value (`left(key, 200), left(value, 200)`), so a long
  value fits in a B-tree entry, and the lookup also compares the full
  text. SQLite has no such limit and indexes `(key, value)`.
- `MemoryStore` does not change.

## Consequences

- A routed webhook reads a few rows at each size: Postgres 23,448 -> 464
  buffers and SQLite 1,008,996 -> 10,384 VM steps for 72 webhooks at
  8,000 connections (`docs/perf/ledger/webhooks-after/`).
- A connection insert writes one route row for each top-level string or
  number value: on Postgres about 80 % more WAL for each insert, and
  about 40 % more for an update that changes the config. A token refresh
  or a read time writes no route row. On SQLite, an import costs about
  40 more VM steps.
- The table copies data of `sm_connections`. The triggers are its only
  writer, so they keep it the same, also for a direct SQL write to
  `sm_connections`. A write with the triggers disabled does not.
- The table holds config values in clear text, as `connection_config`
  does. It holds no credential.
- A new route key needs no schema change.
