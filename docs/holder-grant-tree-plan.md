# Holder grant tree plan

The holder of a grant token reads the delegation tree below its own
grant. See ADR 0041.

## Goal

Let an orchestrator see the standing and the calls left of its
sub-agents, and the calls that they share, with no secret key. Then it
can release a sub-agent (ADR 0040) or narrow a new one with data.

## Steps

1. SPEC and PROOF: no new policy function. The reach is
   `grant_release_reaches`, and the lemmas of ADR 0040 cover the tree:
   each grant below a reached grant is reached, and no grant above the
   holder is.
2. RED: `crates/san-mateo/tests/grant_holder_tree.rs`: the holder tree
   is the owner tree, a sub-agent sees only its branch, `grant_id` gives
   one branch, no reach above or beside, an unknown id and a value that
   is not an id, the token, an unknown query parameter, a read that
   writes nothing, a tree after a release. The MCP test in
   `crates/san-mateo/tests/grant_mcp.rs` and the unit test of `tree_uri`.
3. GREEN: `SanMateo::holder_reach` (used by the release too) and
   `SanMateo::holder_grant_tree`.
4. GREEN: the route `GET /grant/tree` in `api::ROUTES`, the router and
   `openapi.yaml` (one `GrantTree` schema for both tree routes). The
   `grant_tree` tool of the grant MCP server.
5. Docs: README, CHANGELOG, `docs/plan.md`, CLAUDE.md, ADR 0041.

## Out of scope

- A new `Store` method or a policy function.
- The tree in the harvest `GrantTool`, the remote caller or the Python
  bindings.
- The fields of a grant that the owner tree does not show either.
