# ADR 0061: Sync rehearsal

- Status: Accepted
- Date: 2026-12-28

## Context

A sync is code that writes to the record store on a schedule. The author
finds a mistake only after the run: a wrong mapping updates each record, a
wrong delete marks records as gone, and the product backend reads those
changes with its cursor and gets a `sync` webhook. There is no undo.

A unit test with a fake provider does not find this kind of mistake. The
cause is often the real data of the provider.

San Mateo already has the parts. `SyncContext` is the only door of a sync
function to the proxy and the store, and `records::classify_upsert` tells
what a write changes before the write.

## Decision

- `POST /sync/rehearse`, `SanMateo::rehearse_sync` and the MCP tool
  `syncs_rehearse` run the registered function for one connection, with a
  context that writes nothing.
- A save or a delete compares with the stored records and with the earlier
  writes of the same rehearsal. It gives the function the outcome that a run
  gives. A checkpoint stays in memory.
- Only calls that read go to the provider: `GET`, `HEAD` and `OPTIONS` with
  no method override, as for a read grant. Another call gives the function
  an error and goes in `blocked`, with no query.
- A rehearsal makes at most `max_calls` calls: 100 by default, at most
  1,000. The next call gives an error.
- `complete` is `false` when the function failed or a call was refused.
- `policy::rehearsal_call` decides each call. The Verus spec proves, for
  each list of calls: no call that can change something goes out, at most
  `max_calls` calls go out, and a sync that only reads, within the limit,
  gets each call.
- `changes` lists the first 100 changes: the model, the external id, and for
  an update the names of the top-level fields that differ. It has no value.
- The scope is `environment:syncs:execute`: the route runs the code of the
  sync with the credentials of the connection. `changes` also needs
  `environment:records:read`, because it has record ids. Otherwise it is
  `null`.
- It takes no sync lease and stores no sync state: a rehearsal does not stop
  or delay a scheduled run. No `Store` change and no migration.

## Consequences

- The author sees "240 updated, field `updated_at`" before the product
  backend does.
- The sync function is Rust code of the app. San Mateo cannot stop a write
  that does not go through the context. `SyncContext::is_rehearsal` lets the
  function skip it. A WASM function has only the context.
- A provider call has its usual effects on the connection: `last_fetched_at`
  moves, and a token that expired is refreshed and stored, with its webhook
  on a failure.
- A provider with a `POST` search or a GraphQL API gives `blocked` calls.
  The rehearsal of such a sync is not complete.
- A real run at the same time can change the records between two reads of
  the rehearsal.
- The route waits for the function, as `POST /action/trigger` does. When
  the client hangs up, the rehearsal stops.

## Alternatives

- A run in a store transaction with a rollback. Rejected: a transaction
  across provider calls holds locks for minutes, and `Store` has no such
  method.
- A copy of the service on an empty `MemoryStore`. Rejected: each record is
  then new, and the changes are the question.
- A `dry_run` option on `POST /sync/trigger`. Rejected: that route starts
  runs for many connections and gives no result. A client that spells the
  option wrong would start a real run.
- Send each call, as a run does. Rejected: a rehearsal that changes the
  provider is not a rehearsal.
