# ADR 0045: A delegation chain that downstream services can read

- Status: Accepted
- Date: 2026-12-20

## Context

An agent narrows its grant for its sub-agents (ADR 0014), and a sub-agent
can narrow again. San Mateo checks the whole chain at each call and logs
the call (ADR 0022, ADR 0023). The chain stops at San Mateo:

- The upstream sees the credential of the end user and nothing more. It
  cannot tell an agent call from a call of the person, which agent made
  it, or through which grants.
- The OCSF export names the grant of a call in `actor.session.uid`, but
  not the grants above it. A SIEM cannot follow a call back to the agent
  that delegated it.

OAuth Transaction Tokens (`draft-ietf-oauth-transaction-tokens`) give a
short signed JWT that carries the context of a call inside a trust
domain, in the `Txn-Token` header. Transaction Tokens for Agents
(`draft-oauth-transaction-tokens-for-agents`) adds `act` (the current
actor), `actchain` (the actors before it, oldest first) and
`agentic_ctx.intent`. These are the grant chain and the intent of ADR
0023, in a wire format.

## Decision

### The transaction token

An environment can sign a transaction token on the grant calls to some of
its integrations: `EnvironmentConfig::txn_tokens`, or the
`[san_mateo.txn_token]` table of the server config. The owner names each
integration and its audience, because the upstream asks for the token. An
integration that is not listed gets no token.

The grant proxy makes the token after the chain allows the call and
before the charge. It removes each `Txn-Token` header of the agent first,
so only San Mateo signs the header that goes upstream. The token is a JWT:

- header: `alg` RS256, `typ` `txntoken+jwt`, `kid` of the key;
- `iss`: `<server_url>/txn-token/{env}`;
- `aud`: the audience of the integration;
- `iat`, `exp`: see the proof below;
- `txn`: the id of the call log entry. It is also the `metadata.uid` of
  the OCSF event of the call. A downstream log joins the log of San Mateo
  on it;
- `sub`: the end user of the grant;
- `scope`: `<integration>:read` or `<integration>:write`, the access
  class that the call uses;
- `req_wl`: `san-mateo-grant-proxy`;
- `tctx`: the integration, the method and the path, with no query string;
- `act`: `{"sub": "urn:san-mateo:grant:<id>"}`, the grant of the call;
- `actchain`: the grants above it, root first, each with `sub`, `iss` and
  `iat` (its creation time). The actor is not in its own chain, as the
  draft says;
- `agentic_ctx.intent`: the intent of the call, only when the owner sets
  `intent = true`.

The intent is untrusted text of the agent, and ADR 0023 keeps it out of
upstream calls. The owner can send it to an upstream that it trusts. It
stays off by default. The goal never goes upstream.

`GET /txn-token/{env}/jwks` gives the public key as a JWK Set. The route
is open. An unknown environment and one with no transaction tokens give
the same 404 `unknown_txn_token_issuer`.

The build of the service checks the configuration: an RSA PEM key of 2048
to 8192 bits, a `kid`, a life of 1 to 300 seconds, at least one
integration, and no integration twice. `sig::rs256_public` gives the
public key on both signature backends.

### The proof

`policy::txn_token_expiry_ms(now, ttl, chain_expiry)` gives the expiry.
`chain_expiry` is the earliest expiry of a grant of the chain. The Verus
spec proves:

- `lemma_txn_token_never_outlives_the_chain`: a downstream never holds a
  live token of an expired grant;
- `lemma_txn_token_is_short`: a token never lives longer than
  `MAX_TXN_TOKEN_TTL_MS` (5 minutes), whatever the configuration asks;
- `lemma_txn_token_live_while_the_chain_is_live`: a new token of a live
  chain expires later than it is made, in milliseconds.

The `exp` claim has whole seconds, so a token ends at the start of the
second of its expiry. `policy::txn_token_live(now, expiry)` checks that,
and the grant proxy asks it before each send. The Verus spec proves:

- `lemma_new_txn_token_is_live_to_the_last_second`: a new token is live
  exactly while `now` is before the last whole second of the chain;
- `lemma_live_txn_token_has_a_live_chain`: a token that passes the check
  has a live chain.

### One token for each send

A wait can be longer than the life of a token: the proxy obeys a
`Retry-After` of up to 60 seconds, and the default life is 60 seconds.
Thus each retry, and the send after a token refresh, carries a new token
with a new `iat` and `exp`. The other claims do not change: `txn` still
names the one call log entry. The first send gets a new token too when the
policy hook or the read of the connection took longer than the token
lives.

When the chain ends before the next whole second, no token can be live:

- a new call is refused as `grant_expired`, before the approval and the
  charge, and the preflight says the same;
- a retry is not sent and not charged. The agent gets the last reply, for
  example the 429.

We did not limit the wait of a retry to the life of the token. A provider
that asks for a long wait would then refuse calls that can go through, and
a short `ttl_ms` would turn the retries off.

### The OCSF export

Each API Activity event has `unmapped.san_mateo.act` and
`unmapped.san_mateo.actchain`, in the shape of the token. OCSF 1.3 has no
field for a delegation chain, so the chain goes in `unmapped`. When a
grant of the chain is no longer in the store, the event has
`actchain_truncated: true`, as the draft asks of a cut chain. The export
reads each grant of a page one time.

`ocsf_event` keeps its signature. `ocsf_event_in_chain` adds the chain.

No `Store` method and no migration. The chain is the walk of `parent_id`.

## Consequences

- An upstream that trusts the issuer sees which grant made a call, the
  grants above it, the end user and the call, and can refuse or log on
  them. It can also refuse a call with no token.
- A token is a bearer token. It is bound to one audience, one path and
  one method, and lives at most 5 minutes. A retry of the same call has a
  new token with the same `txn`, so an upstream must not refuse a second
  token of one `txn` as a replay.
- For an integration with transaction tokens, a grant ends up to 1 second
  before its `expires_at`: at its last whole second.
- The token names grants by id. The owner reads the names with
  `GET /grants/{id}`. When a grant gets a workload actor (token exchange,
  RFC 8693), each entry can carry it as `iss` and `sub`.
- The key comes from the environment and does not rotate by itself. A
  rotation is a restart with a new key and a new `kid`. An upstream that
  caches the key set for 5 minutes then refuses tokens of the old key for
  up to 5 minutes. A key set with the next key is a follow-up.
- Out of scope: the OCSF Authentication class (3002) for sign-ins, a push
  of the OCSF stream as webhooks, and tokens for the secret-key proxy.
