# ADR 0041: Holder grant tree

- Status: Accepted
- Date: 2026-12-18

## Context

The grant tree (ADR 0039) shows the standing and the calls left of each
grant below a grant, and the calls that the children share. Only the
owner can read it: `GET /grants/{id}/tree` needs a secret key with
`environment:grants:read`.

The agent that needs the tree most does not have a secret key. An
orchestrator narrows its grant for its sub-agents (`POST /grants/narrow`)
and can end one of them (`POST /grant/release`, ADR 0040). But it cannot
see:

- which sub-agents are still live, and which are exhausted or expired;
- how many calls each sub-agent has left;
- that its children were promised more calls than it has left
  (`oversubscribed`), so that a sub-agent will get `grant_exhausted`
  before its own limit.

Thus the orchestrator releases or narrows with no data, or it asks the
owner. `GET /grant` shows only the grant of the token.

## Decision

`GET /grant/tree` with the grant token as `Authorization: Bearer`. The
query is optional: `?grant_id=...`.

- With no `grant_id`, the reply is the tree of the grant of the token.
- With `grant_id`, it is the tree of that grant. The holder reaches a
  grant only when the chain of that grant holds the grant of the token.
  This is the reach of the release: `policy::grant_release_reaches`.
  Each grant of the tree is below the top of the tree, so each one is in
  the reach of the holder. The Verus lemma
  `lemma_release_reaches_self_and_below` proves this, and
  `lemma_release_never_reaches_up` proves that the tree never holds a
  grant above the holder.
- A grant out of reach, an id that is no grant and a value that is not
  an id give the same 404 `unknown_grant`.
- Another query parameter gives 400.
- The reply has the shape of `GET /grants/{id}/tree`. Both routes use one
  JSON function, and the OpenAPI document has one `GrantTree` schema.
- The holder of a grant that is revoked, expired or exhausted still sees
  its tree. A tree only shows why calls are refused. It gives no right.
- The read writes nothing and holds no token.
- The grant MCP server has a `grant_tree` tool. It calls
  `GET /grant/tree` with the grant token of the caller. Only a grant id
  goes into the query.

`SanMateo::holder_reach` finds the grant of the token and checks the
reach. `release_grant` and `holder_grant_tree` both use it, so the two
routes cannot have a different reach.

No config switch. The route is new and gives no right.

## Consequences

- An orchestrator sees the state of its sub-agents with its own token.
  It can then release one (ADR 0040) or narrow a new one with the calls
  that are left.
- The holder sees `effective_standing` and `effective_calls_left`. These
  come from the grants above it. The holder already gets the same facts
  from the refusals of the grant proxy, and `GET /grant` shows its
  `parent_id`. The reply shows no other field of a grant above it.
- A leaked token of an ended grant shows the names, integrations and
  limits of the grants below it. These are rights that the token gave,
  and that the grant proxy now refuses.
