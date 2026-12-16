# ADR 0039: Grant tree

- Status: Accepted
- Date: 2026-12-16

## Context

An agent narrows its grant (ADR 0014) into child grants for its
sub-agents, and a sub-agent can narrow again. The owner sees a flat list
of grants (`GET /grants`). Each row shows its own state only.

The grant proxy checks the full chain of a grant, root first, and charges
each call to each grant of the chain. Thus:

- The children of a grant share the calls that their parent has left. At
  narrowing, each child gets at most the calls that the parent has left
  then. Two children of a parent with 5 calls left can each get 4. The
  first calls win. The other child gets `grant_exhausted` before its own
  limit.
- A child with calls left refuses each call when an ancestor has run out.
  Its row says nothing about this.

The owner cannot see this without a walk of the chain by hand.

## Decision

- `crate::policy::grant_standing(revoked, now, expires_at, uses,
  max_uses)` gives the standing of one grant: the gates of `grant_check`
  that do not look at the call, in the same order (`GRANT_REVOKED`,
  `GRANT_EXPIRED`, `GRANT_EXHAUSTED`, else `GRANT_ALLOW`).
  `grant_chain_standing(parent, own)` folds a chain root first, as the
  grant proxy does. `verus/policy.rs` proves:
  - `lemma_standing_refusal_refuses_each_call`: a grant that does not
    stand refuses each call;
  - `lemma_standing_allows_each_listed_call`: a grant that stands allows
    each call of its end user that its own list allows;
  - `lemma_chain_live_iff_each_live`: a chain stands only when each grant
    of it stands. Thus the tree never shows a grant as live under a
    grant that refuses each call.
- `SanMateo::grant_tree(env, id)` gives `GrantTree`: the grant and each
  grant that was narrowed from it, depth first, the children in the
  order of their creation. Each `GrantTreeNode` has its own standing and
  calls left, and the effective standing and calls left in the full
  chain. The full chain includes the ancestors above the grant `id`.
  `promised` is the sum of the own calls left of the children that are
  live and have a limit. `oversubscribed()` is true when that sum is more
  than the effective calls left.
- `GET /grants/{id}/tree` gives it as JSON, with the scope
  `environment:grants:read`, the scope of `GET /grants/{id}` and
  `GET /grants/{id}/fit`. The reply holds what `GET /grants/{id}` holds
  for each grant, with no token and no call log.
- No new `Store` method and no migration. The tree reads `list_grants`
  once, the same read as `GET /grants/{id}/fit`.

## Consequences

- The owner can see which sub-agents still work, and why the others do
  not, before an agent reports a refusal.
- The calls left are a snapshot. Another call can change them at once.
  The proxy decides again at each call.
- An oversubscribed grant is not an error. The narrowing limits stay as
  they are (ADR 0014). The owner can revoke a child to keep the calls
  for the others.
- The cost grows with the number of grants in the environment: one
  `list_grants` read.
- Out of scope: an MCP tool, a Python binding, and a tree for the holder
  of a grant token.
