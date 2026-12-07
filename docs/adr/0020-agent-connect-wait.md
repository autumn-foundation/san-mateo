# ADR 0020: An agent tool that waits while the end user connects

- Status: Accepted
- Date: 2026-12-07

## Context

An agent acts for one end user and calls providers through the grant of
that user (ADR 0014). The user may not have connected the account yet.
The grant MCP server answers that case with a URL elicitation (ADR 0016).
An agent on autumn-harvest-agent has no MCP client between it and the
user. Its tool must stop, show the link, and go on after the user
connects, even when that takes an hour and the worker restarts.

autumn-harvest-agent now has that wait (autumn-harvest #2954, ADR 0022
there). A run names its end user in `AgentTask::principal`. A tool returns
`AgentError::authorization_required` with a connect link. The loop parks
the call on a durable signal, sends a notice, and runs the call again
after a `connected` answer. autumn-harvest #2965 lists the open waits by
run and by end user.

## Decision

- **A feature, not a crate.** The `agent` feature of `san-mateo-harvest`
  adds the module `agent`. An app without agents does not build
  autumn-harvest-agent.
- **`ProviderCaller::connect_link`.** The caller gives the connect page of
  one integration: `GrantCaller` from `SanMateo::grant_view`, and
  `RemoteClient` from `GET /grant`. It is `Some` only when the grant lists
  the integration, the user has no working connection, the grant chain is
  active, and the environment has a grant connect URL. The grant check
  still gives one code for a missing integration and a missing
  connection. `needs_connection` names that code.
- **`GrantTool`.** The tool reads the principal of the run. It asks the
  app for the grant of that user through `GrantSource`, then calls the
  provider. `GrantTool::read` sends `GET`, `HEAD` and `OPTIONS` only and
  has the effect `ReadOnly`. `GrantTool::write` sends any method and has
  the effect `Write`, so the tool policy can gate it. A run for nobody,
  and a user with no grant, get a plain tool error.
- **Ask, or refuse.** When the call needs a connection and the caller has
  a connect link, the tool returns `authorization_required` with the
  integration and the link. With no link, it returns a plain error with
  the code. Each other refusal is a plain error with its code.
- **Tests on Postgres.** SQLite comes only with the store crate
  (ADR 0007), so the durable test runs on the Postgres agent runtime.
- **Answer.** `answer_connected(pg, end_user, integration)` answers
  `connected` to each open wait of that user for that integration. Call it
  from the `auth` webhook of a new connection. On SQLite, filter
  `sqlite::waiting_authorizations` with `waits_for` and send each answer
  with `sqlite::authorize`.

## Consequences

- The resume runs the grant check again. A false `connected` answer costs
  one more ask, never a call without a credential.
- The link goes into workflow history and to the app notice. It holds the
  integration and the grant id only, never a token (ADR 0016).
- Webhooks are at least once. A second `answer_connected` finds no open
  wait, and an answer to an ended wait stays unread.
- Until the next autumn-harvest release, the workspace pins
  autumn-harvest and autumn-harvest-agent to a git commit in
  `[patch.crates-io]`. `san-mateo-harvest` cannot publish
  before that release. Replace the table with the released version.
- A custom `ProviderCaller` must add `connect_link`.
