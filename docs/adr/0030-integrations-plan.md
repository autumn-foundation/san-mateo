# ADR 0030: The integrations plan

- Status: Accepted
- Date: 2026-12-10

## Context

ADR 0017 lets an app, the server and a client declare integrations in a
`[san_mateo]` table. `apply_integrations` adds the new integrations and
updates the others at each start. An operator who changes the table
cannot see the result before the start:

- A changed `client_id` or a rotated secret goes live at once.
- A new scope changes the next consent only. The connections that exist
  keep the scopes that the provider granted. Calls that need the new
  scope fail for them until the end user connects again. The operator
  learns this from provider errors.
- A provider conflict or a missing variable makes the start fail.
- An integration that someone made through the API, and that the table
  does not hold, stays. Apply never deletes. The operator does not know
  that it is there.

The data to answer each of these is in the store: the integration rows,
the sealed client secret, and the token reply of each `OAUTH2`
connection, which keeps the `scope` that the provider granted.

## Decision

`SanMateo::plan_integrations(env, settings, secret)` takes the
arguments of `apply_integrations` and returns an `IntegrationsPlan`. It
only reads.

- **Action.** For each integration of the table, in table order:
  `Create`, `Update`, `Unchanged`, `ProviderConflict { stored }` or
  `UnknownProvider`. `Update` is when apply writes a new value: the
  client id, the scope list (order too, because apply writes the list),
  or the secret.
- **Secret.** `Keep` (no variable), `Same` (the variable holds the
  stored secret), `Write`, or `Missing(var)` (unset or blank, the same
  rule as apply). The plan compares the secret with the stored secret
  after it opens it with its row AAD. The plan holds no secret value.
- **Scope gaps.** For a stored integration, the plan opens the
  credentials of each connection. For an `OAUTH2` connection with a
  string `scope` in the token reply, it splits the value on spaces and
  commas (RFC 6749 uses spaces, some providers use commas). A connection
  that lacks a scope of the table is in `short`, with the missing
  scopes. An `OAUTH2` connection with no `scope` is in `unknown`. Other
  auth modes have no granted scopes and are not counted in either.
- **Unmanaged.** The stored integrations that the table does not hold.
- **Errors.** A fact that makes apply fail is in the plan, not an error,
  so one plan shows all of them. `can_apply()` is `false` when there is
  one. An unknown environment and store errors are errors.
- **Text.** `Display` gives one line for each integration (`+`, `~`,
  `=`, `!`), the scope gaps with at most `PLAN_SHOWN_CONNECTIONS`
  connection ids, the unmanaged keys and the counts.
- **Server.** `san-mateo plan` reads the variables of the server, opens
  the store without migrations, and writes the text to stdout. Exit
  codes: 0 can apply, 3 apply would fail, 1 the plan failed, 2 bad
  settings or no `SAN_MATEO_CONFIG`.
- **No database yet.** The next start makes a missing SQLite file and the
  missing tables. So the plan of a SQLite or Postgres database with no
  San Mateo tables is the plan of an empty store: each integration is
  `Create`. A warning on stderr names the missing file, because the cause
  can also be a wrong path. When the directory of the file does not
  exist, the start would fail, so the plan fails too (exit code 1).
- **SQLite file.** The plan opens the file with
  `SqliteStore::open_read_only`. It makes no file, sets no journal mode
  and runs no checkpoint. A read-only directory is sufficient when no
  server has the file open.

The plan is not a new route and not a new `Store` method. It uses
`list_integrations` and `list_connections`. No change to `policy.rs`:
the plan makes no access decision.

## Consequences

- An operator can run `san-mateo plan` in CI on a change to the table,
  and see the effect on the live store before the deploy.
- A scope change shows its cost: the connections that must reconnect.
  An app can use `ScopeGaps::short` to send those end users a reconnect
  link (`POST /connect/sessions/reconnect`).
- The plan reads each connection of a changed integration and opens its
  credentials. On a store with many connections it is slow. It is a
  command for an operator, not for a request path.
- The plan is advice. A write between the plan and the start can change
  the result. Apply decides again.
- A provider that does not return `scope` in the token reply gives
  `unknown`, not a false `short`.
