# ADR 0021: Enterprise sign-in with an ID-JAG

- Status: Accepted
- Date: 2026-12-07

## Context

ADR 0018 makes San Mateo the OAuth server of `/mcp` and `/grant/mcp`. The
app signs in each person and approves each sign-in. A company wants its
identity provider (IdP) to decide which agent reaches which integration,
with no consent page for each person and each server.

The Identity Assertion JWT Authorization Grant (ID-JAG,
draft-ietf-oauth-identity-assertion-authz-grant-06) does this. The MCP
client signs in the person at the IdP. It changes the ID token at the IdP
for an ID-JAG (RFC 8693 token exchange). The IdP applies its policy. The
client then sends the ID-JAG to the token endpoint of San Mateo with the
JWT bearer grant (RFC 7523). The MCP extension
`io.modelcontextprotocol/enterprise-managed-authorization` uses this flow.

## Decision

The token endpoint of each sign-in environment accepts
`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` with an ID-JAG in
`assertion`.

- **Trust.** An environment lists its trusted issuers
  (`EnvironmentConfig::trusted_issuers`, `[[san_mateo.trusted_issuer]]` in
  TOML). Each issuer has the exact `iss`, its keys (`jwks_uri`, or an
  inline `jwks`), an optional `tenant`, an optional list of `clients`, and
  the most access that it can give: `mcp_scopes` for `/mcp` and
  `integrations` for `/grant/mcp`. An empty list gives no access to that
  endpoint. An environment with a trusted issuer is a sign-in environment,
  also with no login page.
- **Client authentication.** The draft tells the server to reject a
  request with no client authentication. Clients are CIMD URLs (ADR
  0018), so the client authenticates with `private_key_jwt` (RFC 7523,
  section 2.2). The keys come from `jwks` or `jwks_uri` of its metadata
  document. `iss` and `sub` are the client id, and `aud` is the issuer of
  the environment or its token endpoint.
- **Checks.** The ID-JAG has `typ` `oauth-id-jag+jwt` and `alg` RS256 or
  ES256. The `iss` is a trusted issuer, and a key of that issuer signs it.
  The `aud` is the issuer of the environment: one string, or an array with
  one item. The `client_id` is the authenticated client, and it is in
  `clients` when that list is not empty. A `tenant` issuer needs the same
  `tenant` claim. `iat` is at most 60 seconds in the future, `exp` is in
  the future, and `exp - iat` is at most 10 minutes. The same checks, with
  the client id as `iss`, apply to the client assertion.
  `policy::assertion_check` holds the order and the time rules. Verus
  proves that an accept needs each condition, that expiry is final, and
  that an accepted assertion expires before `now + skew + max_life`.
- **Replay.** Each `jti` works one time. The store keeps the lookup hash
  of the issuer and the `jti` until `exp` (`Store::use_assertion`). The
  expiry lemma shows that an assertion is not accepted after that time, so
  the purge cannot open a replay.
- **Resource.** The `resource` claim, or the `resource` parameter, names
  one MCP endpoint. When both are present they must be the same. The
  access token works only on that endpoint, as in ADR 0018.
- **Access.** For `/mcp` the token is an API key with each scope of the
  `scope` claim that `mcp_scopes` covers (all of `mcp_scopes` when the
  claim is missing). It must include `environment:mcp`. For `/grant/mcp`
  the token is a root grant. Its end user is the claim that `end_user`
  names (`sub`, `aud_sub` or `email`), after `end_user_prefix`. Its
  integrations are the `integrations` of the issuer, narrowed by scopes
  `integration:<key>:read` and `integration:<key>:write` when the `scope`
  claim is present. Write needs write on both sides. So an ID-JAG can
  narrow the trust of its issuer and never widen it.
- **Token reply.** `scope` names the access that the token has. No
  refresh token: the draft says the server should not return one. The
  client gets a new ID-JAG from the IdP.
- **Errors.** A bad ID-JAG is `invalid_grant`. A good ID-JAG that gives no
  access is `access_denied`. A missing or bad client assertion is
  `invalid_client`. An unknown resource is `invalid_target`.
- **Discovery.** The server metadata of an environment with a trusted
  issuer adds the JWT bearer grant to `grant_types_supported`,
  `private_key_jwt` to `token_endpoint_auth_methods_supported`, and
  `authorization_grant_profiles_supported:
  ["urn:ietf:params:oauth:grant-profile:id-jag"]`.
- **Keys.** San Mateo fetches a `jwks_uri` through `HttpTransport`, with
  the SSRF checks of the proxy, no redirect and a size limit. It keeps a
  key set for 5 minutes. An unknown `kid` fetches the set again, at most
  one time each 30 seconds.

## Consequences

- An enterprise IdP decides access to San Mateo's MCP endpoints. The app
  writes no consent page for those clients.
- A trusted issuer can name any end user. `end_user_prefix` keeps the end
  users of two issuers apart. Trust an issuer only for the access that its
  configuration lists.
- DPoP-bound ID-JAGs (`cnf`), SAML subject ids (`sub_id`) and
  `authorization_details` are later work. San Mateo rejects an ID-JAG with
  `cnf`, because it cannot check the proof.
