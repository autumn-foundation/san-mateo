# ADR 0046: DPoP on grant tokens and sign-in tokens

- Status: Accepted
- Date: 2026-12-20

## Context

A grant token (`smg_...`, ADR 0014) is a bearer token. The holder sends
it as `Authorization: Bearer`, and whoever has the token can use the
grant until it expires, is revoked or has no calls left. An agent keeps
its token in memory, in a log line or in a config file. A stolen agent
token is the most likely real attack on a hosted San Mateo.

DPoP (RFC 9449) binds a token to a key of its holder. Each request
carries a proof: a short JWT signed with the private key, which names
the method, the URL, the time and the token. A thief with the token and
no key cannot use it. DPoP is the first deliverable of the MCP Agent
Identity working group (SEP-1932), and MCP SDKs ship it.

## Decision

- **A grant can require DPoP.** A grant has two new fields:
  `require_dpop` and `dpop_jkt`, the JWK SHA-256 thumbprint (RFC 7638) of
  the key of the holder. `POST /grants` takes both. A `dpop_jkt` implies
  `require_dpop`. With `require_dpop` and no `dpop_jkt`, the first good
  proof binds the grant to its key. The store binds it with a
  compare-and-swap (`Store::bind_grant_key`), so the first bind wins and
  a bound key never changes.
- **The proof.** A proof is a JWT with `typ` `dpop+jwt`, `alg` ES256 or
  RS256, and the public key in its `jwk` header. A key with a private
  member is refused. Its claims are `jti`, `htm`, `htu`, `iat` and `ath`.
  `htu` is compared with no query and no fragment, with a lower-case
  scheme and host and no default port. `ath` is the base64url SHA-256 of
  the token. The request has exactly one `DPoP` header.
- **The URL.** San Mateo compares `htu` with two URLs of the request: the
  path under the configured `server_url`, and the path that the client
  sent on the origin of `server_url`. The second URL covers an app that
  nests the router under a prefix (the autumn plugin). A proof for
  another host never passes.
- **Times and replay.** A proof is good from `iat - 30 s` to `iat + 2 min`
  (`DPOP_SKEW_MS`, `DPOP_MAX_AGE_MS`). The store keeps each `jti`, keyed
  by the thumbprint, until `iat + 2 min`, with the assertion use table of
  ADR 0021 (`Store::use_assertion`). So the replay check works on each
  store: Postgres, SQLite and a Durable Object. There is no server nonce
  yet.
- **The sender check.** `SanMateo::grant_sender` runs before each holder
  route: `/grant`, `/grant/check`, `/grant/release`, `/grant/tree`,
  `/grant/runway`, `/grants/narrow`, `/grant/proxy` and `/grant/mcp`. The
  routes take the token through one axum extractor, `GrantHolder`, so a
  new holder route gets the check by its signature. A grant with
  `require_dpop` takes only `Authorization: DPoP` with a good proof of its
  key. A grant without it takes only `Authorization: Bearer`.
  A tool of `/grant/mcp` sends an inner request to a holder route. That
  request has no proof of its own. It carries a request extension that
  says the outer request passed the check with the same token. A client
  cannot send an extension.
- **Errors.** A failed check is 401 with a new error,
  `Error::DpopRefused`: `dpop_required`, `invalid_dpop_proof`,
  `dpop_wrong_key` or `dpop_not_required`. The reply has
  `WWW-Authenticate: DPoP algs="ES256 RS256"`, with
  `error="invalid_dpop_proof"` or `error="invalid_token"` (RFC 9449,
  section 7.1). The protected resource metadata of `/grant/mcp` lists
  `dpop_signing_alg_values_supported` (RFC 9728).
- **Narrowing.** A child of a grant that requires DPoP requires it too
  (`policy::grant_narrow_dpop`). The child keeps the key of its parent,
  or takes the `dpop_jkt` of the narrow request, for a sub-agent with its
  own key. A narrow request is a holder request, so it needs a proof of
  the parent key. A bearer grant can make a DPoP child.
- **The client.** `dpop::DpopKey` makes proofs from an RSA PEM key with
  RS256, the only algorithm that `sig` can sign in both backends.
  `RemoteClient::with_dpop` sends a new proof with each request. A child
  from `RemoteClient::narrow` keeps the key.
- **In process.** `GrantCaller` calls the service in the same process. It
  has no network sender to prove, so it does not check DPoP.
- **The token endpoint.** `POST /oauth2/{env}/token` takes a `DPoP`
  header (RFC 9449, section 5). The proof names `POST` and the token
  endpoint, and has no `ath`. Its `jti` goes to the same replay table. A
  bad proof is `invalid_dpop_proof`, before the code or the refresh token
  is used. A good proof binds the new tokens to its key, and the reply
  has `token_type` `DPoP`. The server metadata lists
  `dpop_signing_alg_values_supported`.
- **Sign-in API keys.** An API key from a bound sign-in to `/mcp` has
  `dpop_jkt` (`ApiKeyRow`). `SanMateo::authorize_sender` finds the caller
  of each route that takes a secret key, `/mcp` included, and runs the
  same `policy::sender_check`. A bound key takes only DPoP requests with a
  proof of its key. Every other secret key takes only bearer requests.
  `SanMateo::authorize` refuses a bound key, because it has no proof to
  check. The protected resource metadata of `/mcp` lists the algorithms.
- **Sign-in grants.** A bound sign-in to `/grant/mcp` makes a grant with
  `require_dpop` and the key of the proof. The grant checks above apply.
- **Refresh tokens.** The refresh family of a bound sign-in keeps the key
  (`McpRefreshFamilyRow::dpop_jkt`). A refresh needs a proof of that key.
  A refresh with no proof or another key revokes the sign-in, as a
  refresh from another client does: the refresh token has already
  rotated, and a sender without the key is a thief. A bearer sign-in with
  a proof gets a bound access token, and its refresh token stays a bearer
  token (RFC 9449, section 5).
- **Token exchange (ADR 0048).** A proof at the token endpoint binds the
  token of a workload assertion or of a token exchange too. A subject
  grant that requires DPoP needs a proof of its key, else the exchange is
  `invalid_dpop_proof`, so a stolen bound token does not become an
  unbound child. A subject grant that requires DPoP and has no key is
  bound to the key of the proof, as on a holder route. The child is bound
  to the key of the proof too.
- **ID-JAG `cnf`.** An ID-JAG with `cnf.jkt` (ADR 0021) needs a proof of
  that key at the token endpoint. A `cnf` with no `jkt` is refused. The
  new token is bound to the key.

## Proofs

`policy::dpop_proof_check`, `policy::sender_check` and
`policy::grant_narrow_dpop` have Verus mirrors.

- A proof with a bad signature, for another request or for another token
  is never accepted.
- An accepted proof is younger than `iat + max_age`, and once a proof is
  too old no later time accepts it. So the store can drop a `jti` at
  that time: a replay after it fails the age check.
- A grant that requires DPoP never takes a bearer request.
- Each pass of such a grant needs a good proof with the key of the grant,
  and a bound grant never binds again.
- A bind needs a good proof and a grant with no key.
- A grant that does not require DPoP takes bearer requests only.
- A child of a grant that requires DPoP takes no bearer request,
  whatever it asks.

## Consequences

- `GrantRow`, `GrantSpec`, `NarrowSpec` and `Grant` have `require_dpop`
  and `dpop_jkt`. Code that builds them with a struct literal must set
  them. `Store` has the new method `bind_grant_key`, so an outside store
  must add it. The database stores add the migration `20261220054626_dpop`,
  which also adds `dpop_jkt` to `sm_api_keys` and
  `sm_mcp_refresh_families`. `ApiKeyRow`, `McpRefreshFamilyRow`,
  `McpToken` and `McpTokenRequest` have new fields.
- The authorization endpoint does not take `dpop_jkt` (RFC 9449, section
  10), so a code is not bound to a key. PKCE already binds the code to
  its client.
- A first-use bind has a window: whoever sends the first good proof owns
  the grant. Give `dpop_jkt` at creation when the key is known.
- Each good proof writes one row to the assertion use table. The purge
  deletes the rows after their time.
- A server nonce (RFC 9449, section 8) would limit proofs made in advance.
  It is left for later.
