# ADR 0040: Grant release

- Status: Accepted
- Date: 2026-12-17

## Context

A grant (ADR 0014) lives until it expires, uses its last call, or the
owner revokes it with a secret key. The agent that holds the grant token
cannot end it. Thus:

- An agent that finishes its task in two minutes holds a live token for
  the rest of the day. The token is in its context, its logs and its
  transcripts. Each of them can leak it.
- An orchestrator narrows a grant for a sub-agent (`POST /grants/narrow`).
  When the sub-agent goes wrong, the orchestrator cannot take the grant
  back. It must ask the owner, who has the secret key.
- The grant tree (ADR 0039) shows the owner live children that nobody
  uses any more. Nothing ends them before their expiry.

OAuth has token revocation (RFC 7009) for the same reason: the client
ends a token that it no longer needs. San Mateo has it for MCP sign-in
(`/oauth2/{env}/revoke`, ADR 0018), but not for grants.

## Decision

`POST /grant/release` with the grant token as `Authorization: Bearer`.
The body is optional: `{"grant_id": "..."}`.

- With no `grant_id`, the release ends the grant of the token.
- With `grant_id`, it ends that grant. The holder reaches a grant only
  when the chain of that grant holds the grant of the token: its own
  grant and each grant narrowed from it, at any depth.
- The release is the revocation of the owner (`revoke_grant` of the
  store). The grants below the released grant end with it, because the
  grant proxy checks the full chain.
- A grant out of reach and an id that is no grant give the same 404
  `unknown_grant`. A holder learns nothing about other grants.
- A second release is not an error. It keeps the first `revoked_at`.
- The reply is the grant with no token, and `ended`: the number of
  grants that the grant proxy allowed before the release and refuses
  now. It comes from the grant tree.
- The holder of a grant that is revoked, expired or exhausted can still
  release. A release only takes rights away.
- The body must be a JSON object or empty. A release cannot be undone, so
  a JSON array does not release. A `null` body and `{"grant_id": null}`
  give 400 `invalid_body` too. An agent often sends `null` for an id that
  is not set. It means to end a child, and must not end itself.
- The grant MCP server has a `grant_release` tool. It calls
  `POST /grant/release` with the grant token of the caller.

`policy::grant_release_reaches(target_chain, holder)` decides the reach.
The Verus spec proves that a holder reaches its own grant and each grant
below it (`lemma_release_reaches_self_and_below`), and never a grant
above it (`lemma_release_never_reaches_up`). A grant beside the holder
is not in the chain of the holder's descendants, because each grant has
one parent.

No config switch. A release never gives a right, and each grant that a
holder reaches was made with its token or with the token of a grant
below it.

## Consequences

- An agent can end its token when its work is done. A leaked token then
  gives nothing.
- An orchestrator can stop a sub-agent with no secret key.
- A holder can end its own grant early by mistake. This is the same risk
  as a holder that uses all of its calls. The owner makes a new grant.
- The call log and the OCSF export have no release entry. The owner sees
  `revoked_at`, and the server log has the ids of the released grant and
  of the holder.
