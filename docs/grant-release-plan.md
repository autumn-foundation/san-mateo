# Grant release plan

The holder of a grant token ends its own grant, or a grant that it
narrowed for a sub-agent. See ADR 0040.

## Goal

Let an agent give its rights back when its work is done, and take back
the rights that it gave to a sub-agent. Today only the owner, with a
secret key, can revoke a grant. Thus a token that an agent no longer
needs stays live until it expires, and an orchestrator cannot stop a
sub-agent that goes wrong.

## Steps

1. SPEC and PROOF: `grant_release_reaches` and `spec_release_reaches` in
   `verus/policy.rs`, with `lemma_release_reaches_self_and_below` and
   `lemma_release_never_reaches_up`. `cargo xtask verus`.
2. RED: `grant_release_reaches_the_holder_and_below_only` and the
   proptest `release_reaches_each_extension_and_no_strict_prefix` in
   `policy.rs`, and `verus_bodies_match` with the name. The HTTP tests in
   `crates/san-mateo/tests/grant_release.rs`: a release of the own grant,
   a second release, a release of one branch, no reach above or beside,
   an unknown id, the token and the body. The MCP test in
   `crates/san-mateo/tests/grant_mcp.rs`.
3. GREEN: the function in `policy.rs`. `SanMateo::release_grant` and
   `GrantRelease` in `crates/san-mateo/src/service/grant_release.rs`.
4. GREEN: the route `POST /grant/release` in `api::ROUTES` and the
   router, and in `openapi.yaml`. The `grant_release` tool of the grant
   MCP server.
5. Docs: README, CHANGELOG, `docs/plan.md`, CLAUDE.md, ADR 0040.

## Out of scope

- A new `Store` method. The release uses `revoke_grant`, `get_grant` and
  `list_grants`.
- A release in the harvest `GrantTool`, the remote caller or the Python
  bindings.
- An entry in the grant call log or the OCSF export for a release. The
  owner sees `revoked_at` on the grant.
- A release that gives the unused calls of a child back to its parent.
  A parent is charged only for calls that were made, so there is nothing
  to give back.
