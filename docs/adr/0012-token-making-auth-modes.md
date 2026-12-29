# ADR 0012: Auth modes that make tokens

- Status: Accepted
- Date: 2026-12-06

## Context

The catalog read all Nango auth modes, but the service rejected all modes
other than `OAUTH2`, `OAUTH2_CC`, `API_KEY`, `BASIC` and `NONE`. High-use
APIs need more modes:

- `TWO_STEP`: send the inputs of the end user to a token URL, then use
  the token.
- `JWT`: sign a JWT with a key of the end user.
- `APP`: a GitHub App installation token. The app signs a JWT, and GitHub
  gives a token for one installation.
- `OAUTH1`: OAuth 1.0a, with a signature on each request.

## Decision

- Pure functions make the requests and tokens: `tokens.rs` (TWO_STEP
  request and reply, HS256 and RS256 JWTs, the GitHub App JWT) and
  `oauth1.rs` (RFC 5849 base string, HMAC-SHA1 and PLAINTEXT, the
  `Authorization` header). They do no network I/O.
- RS256 uses `aws-lc-rs` through rustls, the same provider as the
  transport (ADR 0009). It reads PKCS#1 and PKCS#8 PEM keys.
- `TWO_STEP` and `JWT` keep the inputs of the end user in the sealed
  credentials (ADR 0003). Refresh makes the next token from them.
- `APP`: the integration client id is the app id, the client secret is
  the PEM private key, and `custom.app_link` is the public link of the
  app. The install flow uses `/oauth/connect/{key}` and `/oauth/callback`,
  with `state`. `installation_id` must be digits only, because it goes in
  the token URL. Refresh gets a new installation token.
- `OAUTH1`: San Mateo gets a temporary token, seals its secret in the flow
  row, and finds the flow by the lookup hash of the temporary token.
  The proxy signs each call with the access token.
- Each token URL goes through the SSRF check (ADR 0004).

## Reasons

- Pure functions can be tested against known vectors: OpenSSL output for
  RS256, and the RFC 5849 base string and a published example for
  HMAC-SHA1.
- The existing refresh lease, fence and cooldown (the verified core) work
  for each mode that refreshes. No new state machine is needed.

## Results

- Good: GitHub Apps, JWT APIs, two-step APIs and OAuth 1.0a APIs work.
- Good: the built-in `github-app` provider routes inbound webhooks by
  `installation_id` (ADR 0010).
- Bad: `TBA`, `CUSTOM`, `SIGNATURE` and `BILL` are still rejected with
  `unsupported_auth_mode`. ADR 0063 adds `AWS_SIGV4`.
- Bad: San Mateo keeps the inputs of the end user for `TWO_STEP` and
  `JWT`, for example a password or a private key. They are sealed, but a
  leak of the encryption key exposes them.

## Amendment: signed token requests (2026-12-29)

Ten `TWO_STEP` providers of the Nango catalog need a JWT in the token
request (issue #225). The end user cannot make one.

- `tokens::sign_two_step` signs it before each token request, so each
  request has a new `jti`, `iat` and `exp`. The connection stores the
  inputs, never the signed token.
- `sig::sign` adds RS384, PS256, ES256 and ES384 in both backends (ADR
  0028). The pure Rust backend needs `p384` for ES384.
- `integration_config` names the values of the developer. They map to the
  fields that an integration has: the client id, the sealed client secret
  (the secret value, as for `APP`), `custom` and the scopes. No new sealed
  column is needed. They win over a value of the end user, and the
  connection does not store them. A new key of the integration thus works
  at the next refresh.
- An `alg` that is not in the list is an error. Before, San Mateo signed
  with HS256 and the PEM text as the secret.
- A host of the end user in a token URL needs the same rule as before
  (`check_user_hosts`), also in `additional_steps`. A URL that starts with
  a value of an earlier reply goes only through the SSRF check: the
  provider names that host, as with `token_response_metadata`.
- SAML is out. An assertion needs XML signatures, and only SAP
  SuccessFactors uses it. The connect form asks the person for one.
