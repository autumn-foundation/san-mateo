# ADR 0045: Token exchange and workload identity

- Status: Accepted
- Date: 2026-12-20

## Context

An agent gets a grant from a person (ADR 0014), an MCP sign-in (ADR 0018)
or an ID-JAG (ADR 0021). Each of these starts from a person. Two cases
have no person:

- A workload has its own identity and wants its own grant. Examples: an
  agent with a SPIFFE JWT-SVID from SPIRE, a CI job with an OIDC token,
  a pod with a cloud workload token. The MCP workload identity federation
  extension (SEP-1933) and the Workload Authorization Grant draft
  (draft-carleton-workload-authz-grant) send this token with the JWT
  bearer grant (RFC 7523), with no client secret.
- An agent with a grant hands part of it to a sub-agent. `POST
  /grants/narrow` does this, but the child grant does not say who holds
  it. The owner and a downstream service see a chain of grant ids and
  no workload.

OAuth token exchange (RFC 8693) is the standard form for the second case.
It takes a `subject_token` (what is delegated) and an optional
`actor_token` (who acts).

## Decision

### Trusted workload issuers

An environment lists the workload issuers that it trusts
(`EnvironmentConfig::trusted_workloads`, `[[san_mateo.trusted_workload]]`
in TOML). Each has:

- the exact `iss`, and its keys: `jwks_uri` or an inline `jwks`;
- an optional SPIFFE `trust_domain`. Then each `sub` must be
  `spiffe://<trust_domain>/<path>`, with a path that has no empty, `.` or
  `..` segment;
- an optional list of exact `subjects`. An empty list allows each subject
  of the issuer. The match is exact: the draft tells the resource server
  not to parse an agent id;
- the most access that its workloads can get: `mcp_scopes` for `/mcp`
  and `integrations` for grants;
- `end_user_id` for each root grant, or the `sub` after
  `end_user_prefix`;
- `expires_in_ms`, `max_uses` and `require_purpose` of each grant;
- `max_assertion_life_ms` (default 10 minutes, at most 24 hours) and
  `single_use` (default `true`). A single-use issuer needs a `jti`, and
  each `jti` works one time. A SPIFFE JWT-SVID can have no `jti` and is
  reused until it expires: set `single_use = false` for it.

An environment with a trusted workload issuer has a token endpoint, also
with no login page.

### Checks of a workload assertion

- `typ` is missing or `JWT`. A typed token of another kind (an ID-JAG, an
  `at+jwt` access token, a Txn-Token) is refused, so it cannot pass as a
  workload assertion. `alg` is RS256 or ES256, and a key of the issuer
  signs it.
- `aud` holds the issuer of the environment or its token endpoint. The
  draft asks the server to accept either.
- `sub` passes the trust domain and the subject list.
- `exp` is in the future, `iat` (or `now` when it is missing) is at most
  60 seconds ahead, and `exp - iat` is at most `max_assertion_life_ms`.
- An assertion with `cnf` is refused: San Mateo cannot check the proof.

`policy::assertion_check` (ADR 0021) holds the order and the time rules.
The subject check takes the place of the client check. The proofs of ADR
0021 cover it: an accept needs each condition, and no assertion is
accepted at or after its expiry, so a purged `jti` cannot come back.

### The JWT bearer grant with a workload assertion

The token endpoint routes a JWT bearer request by its assertion. A `typ`
of `oauth-id-jag+jwt` is an ID-JAG (ADR 0021). Another assertion whose
`iss` is a trusted workload issuer is a workload assertion. It needs no
client authentication.

`resource` (the parameter or the claim) names `/mcp` or `/grant/mcp`. For
`/grant/mcp` the token is a root grant with the integrations of the
issuer, narrowed by `scope` (the parameter, else the claim). For `/mcp`
it is an API key with the scopes of the issuer that `scope` asks for. A
bad assertion is `invalid_grant`. A good one with no access is
`access_denied`.

### Token exchange

`grant_type=urn:ietf:params:oauth:grant-type:token-exchange` is on at
each token endpoint.

- **Grant subject.** `subject_token` is a grant token of the same
  environment, with `subject_token_type`
  `urn:ietf:params:oauth:token-type:access_token`. The result is a child
  grant, made by the same code as `POST /grants/narrow`: the chain checks,
  the depth limit, the expiry and the calls left of the parent all apply.
- **Actor.** An optional `actor_token`, with `actor_token_type`
  `urn:ietf:params:oauth:token-type:jwt`, is a workload assertion. The
  child then records the workload as its `actor` (`issuer` and
  `subject`), takes `expires_in_ms`, `max_uses` and `require_purpose` from
  the issuer, and takes the `sub` as its name.
- **Access.** Each integration of the child gets
  `policy::exchange_access(parent, actor, asked)`: the lowest class of the
  parent grant, the trust of the actor issuer and the `scope` parameter.
  A missing actor or `scope` limits nothing. `verus/policy.rs` proves that
  the result is at most each side, that write needs write on all three,
  and (`lemma_exchange_never_widens`) that each call that the child allows,
  the parent allows, and so does a grant with the trust of the actor.
  Thus a token exchange never widens the parent or the trust of the actor.
- **No actor.** The holder of the subject narrows for itself. The child
  has no `actor`, and lives 1 hour or until the parent expires.
- **Workload subject.** `subject_token_type`
  `urn:ietf:params:oauth:token-type:jwt` with a workload assertion and no
  actor gives the same result as the JWT bearer grant. This is the shape
  of cloud security token services.
- **No client authentication.** The subject token is the proof, as it is
  for `POST /grants/narrow`. A client can still send one: it is not read.
- **Target.** `resource` and `audience` name the same thing. A grant
  subject can only give a token for `/grant/mcp` (`invalid_target`
  otherwise).
- **Reply.** `access_token`, `issued_token_type`
  (`urn:ietf:params:oauth:token-type:access_token`), `token_type`
  `Bearer`, `expires_in` and `scope`. No refresh token.
- **Errors.** A bad subject or actor token, or a bad token type, is
  `invalid_request`, as RFC 8693 section 2.2.2 says. A `scope` that keeps
  nothing is `invalid_scope`. An actor with no access to the parent
  integrations is `access_denied`.
- **Replay.** The actor `jti` of a single-use issuer is recorded with
  `Store::use_assertion` after the checks of the tokens, the target and
  the access pass, and before the child is stored. So a request that
  these checks refuse spends no `jti`, and two requests with one `jti`
  never both make a child.
- **Discovery.** The server metadata lists the token exchange grant at
  each token endpoint, and the JWT bearer grant when the environment has a
  trusted issuer or a trusted workload issuer. A trusted workload issuer
  adds `none` to `token_endpoint_auth_methods_supported`.

### The actor of a grant

`GrantRow::actor` and `Grant::actor` hold the workload: `GrantActor {
issuer, subject }`. Migration `20261220053551_grant_actor` adds
`actor_issuer` and `actor_subject` to `sm_grants` in both database stores
(Postgres checks that both are set or neither). `DoStore` uses the SQLite
migration. A root grant from a workload assertion and a child from a
token exchange with an actor record it. Each other grant has none. The
proxy does not check it. `GET /grants`, `GET /grants/{id}` and the grant
tree show it, so a delegation chain names each workload by walking
`parent_id`.

## Consequences

- An agent platform with SPIFFE or OIDC workload identity gets grants
  with no stored secret, and hands parts of them to sub-agents that each
  prove who they are.
- A trusted workload issuer can name any subject in its trust domain.
  Use `subjects` to name the workloads, and give the issuer only the
  access that each of them needs.
- A reusable assertion (`single_use = false`) can be replayed until it
  expires. Keep `max_assertion_life_ms` short.
- `may_act` (a grant that names the actors that can exchange it), DPoP
  binding of the child (`cnf`), and SAML or opaque subject tokens are
  later work.
