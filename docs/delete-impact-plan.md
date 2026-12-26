# Delete impact plan

What a delete of an integration ends, before the owner sends it. See
ADR 0051.

## Goal

Before `DELETE /integrations/{key}`, see the connections, the end
users, the syncs, the actions and the live grants that it ends, in one
call, with no write.

## Steps

1. SPEC and PROOF: `policy::integration_loss` and
   `policy::delete_impact` in `crates/san-mateo/src/policy.rs` and
   `verus/policy.rs`, with the lemmas of ADR 0051. `cargo xtask verus`.
2. RED: `crates/san-mateo/tests/delete_impact.rs`. A busy integration
   (three connections, two end users, a sync, an action, a dead grant,
   a narrowed grant, an untouched grant, a revoked grant and a child
   grant), an unused integration, connections with no live grant, the
   delete removes what the preview counted, an unknown integration or
   environment, the JSON of the route, its scope, and the MCP tool.
3. GREEN: `crates/san-mateo/src/service/delete_impact.rs`.
   `SanMateo::integration_delete_impact`, `DeleteImpact` and
   `GrantLoss`. It uses the chain standing of `service/grant_tree.rs`.
4. GREEN: the route `GET /integrations/{key}/delete-impact` in
   `api::ROUTES` and the router, and in `openapi.yaml` with the same
   `x-scope`. The MCP tool `integrations_delete_impact`.
5. Docs: README, CHANGELOG, `docs/plan.md`, ADR 0051.

## Out of scope

- A delete that refuses while a live grant loses. It changes an
  existing route.
- A revoke or a narrow of the losing grants in one call.
- A Python binding.
