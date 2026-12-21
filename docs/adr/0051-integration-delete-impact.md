# ADR 0051: Integration delete impact

- Status: Accepted
- Date: 2026-12-21

## Context

`DELETE /integrations/{key}` removes the integration, each of its
connections, and the records and sync states of these connections. The
end users must connect again, and the records come back only after a
full sync. The delete does not change a grant row. But a grant that
lists the integration can make no call to it after the delete. A grant
that lists only the integration refuses each call, and the agent that
holds it gets `no_integration` in the middle of its work.

The delete has no undo. Today the owner can count the connections with
`GET /connections`, but nothing tells which grants lose the
integration, or which of them stop. The owner must read each grant and
compare the lists by hand. The MCP tool `integrations_delete` lets an
agent send the delete with no look first.

## Decision

The delete impact: what the delete ends, before the owner sends it.

- `GET /integrations/{key}/delete-impact` and
  `SanMateo::integration_delete_impact`. The reply has the
  connections that the delete removes, the number of their end users,
  the registered syncs and actions of the integration, and each live
  grant that loses the integration.
- The route has the scope of the delete,
  `environment:integrations:delete`. The preview tells what the act
  ends, so it needs the right to do the act. This is the rule of
  `/explain/proxy` (ADR 0034). A key that can only read gets 403.
- A grant is live when its full chain stands
  (`policy::grant_chain_standing`, ADR 0039). A revoked, expired or
  exhausted grant does not lose anything, so it is not in the list.
- `policy::integration_loss(lists_key, other_keys)` gives the loss of
  one grant: `narrowed` when it keeps other integrations (in `keeps`),
  `dead` when it keeps none. `connected` tells whether the end user of
  the grant has a connection of the integration now.
- `policy::delete_impact(connections, grants)` gives the verdict:
  `breaks_grants` when a live grant loses, else `ends_connections`
  when there is a connection, else `none`.
- Dead grants come first. The list holds at most 100 grants.
  `grants_total` counts all of them, and the verdict uses the total.
- The management MCP server has an `integrations_delete_impact` tool.
  It calls the route as the caller.
- The read writes nothing. It holds no credential value and no grant
  token. No `Store` change: it uses `list_connections` and
  `list_grants`. No config switch: the route is new.

### What the Verus spec proves

`verus/policy.rs` has `spec_integration_loss`, `spec_delete_impact`
and these lemmas:

- `lemma_dead_grant_refuses_each_call`: after the delete, a `dead`
  grant refuses each call (`spec_grant_allows` is false), whatever the
  other gates say.
- `lemma_untouched_grant_keeps_each_call`: a grant that does not list
  the integration allows the same calls after the delete.
- `lemma_delete_impact_is_monotonic`: more connections or more losing
  grants never give a milder verdict.
- The `ensures` of `delete_impact`: the verdict is `none` only when
  nothing uses the integration, and `breaks_grants` exactly when a
  grant loses.

## Consequences

- The owner, a deploy script or an agent sees the cost of a delete in
  one call, and can revoke or narrow each grant first.
- The preview can go stale. A grant that is made after the preview and
  before the delete is not in it. The delete does not check the
  preview.
- The registered syncs and actions come from the `Registry` of the
  process that answers. Another process can register other functions.
- Not done: a delete that refuses while a live grant loses (a
  `?if_unused=true` switch). This changes the behavior of an existing
  route, so it needs its own decision.
