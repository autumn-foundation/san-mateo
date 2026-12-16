# Grant tree plan

The delegation tree of a grant, with the calls that the children share.
See ADR 0039.

## Goal

Tell the owner of a grant which grants an agent narrowed from it, which
of them the grant proxy still allows, and how many calls each really has
left. A child row shows only its own limit. The children share the calls
of their parent, so the own limit can be wrong.

## Steps

1. SPEC and PROOF: `grant_standing`, `grant_chain_standing` and
   `spec_chain_standing` in `verus/policy.rs`, with
   `lemma_standing_refusal_refuses_each_call`,
   `lemma_standing_allows_each_listed_call`, `lemma_chain_standing_step`
   and `lemma_chain_live_iff_each_live`. `cargo xtask verus`.
2. RED: `grant_standing_rules`, the proptests
   `grant_standing_is_the_verdict_of_each_listed_call` and
   `a_grant_that_does_not_stand_refuses_each_call` in `policy.rs`, and
   `verus_bodies_match` with the two names. The HTTP tests in
   `crates/san-mateo/tests/grants.rs`: the order and depth, the shared
   budget and `oversubscribed`, a root that runs out under live
   children, the tree of a child with an exhausted ancestor, a revoked
   branch, the expiry, no limit, a 404, the scope and no token in the
   reply.
3. GREEN: the two functions in `policy.rs`. `SanMateo::grant_tree`,
   `GrantTree` and `GrantTreeNode` in
   `crates/san-mateo/src/service/grant_tree.rs`.
4. GREEN: the route `GET /grants/{id}/tree` in `api::ROUTES` and the
   router, and in `openapi.yaml` with the same `x-scope`.
5. Docs: README, CHANGELOG, `docs/plan.md`, CLAUDE.md, ADR 0039.

## Out of scope

- An MCP tool and a Python binding.
- A tree for the holder of a grant token.
- A change to the limits at narrowing. A child can still ask for more
  calls than its siblings leave. The tree shows it, and does not refuse it.
