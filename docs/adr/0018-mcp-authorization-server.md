# ADR 0018: San Mateo as the OAuth server of its MCP endpoints

- Status: Accepted
- Date: 2026-12-07

## Context

`/mcp` (ADR 0013) takes a scoped API key and `/grant/mcp` (ADR 0016) takes a
grant token. A person must paste each one into the MCP client. MCP
2026-07-28 tells an MCP server to publish OAuth Protected Resource Metadata
(RFC 9728) and lets an MCP client get a token through OAuth 2.1 with PKCE,
resource indicators (RFC 8707), issuer identification (RFC 9207) and Client
ID Metadata Documents (CIMD). Dynamic Client Registration is deprecated.

San Mateo has no user accounts. The app that embeds or uses San Mateo knows
who its users are. ADR 0016 already gives the app the connect page.

## Decision

San Mateo is the authorization server of its two MCP endpoints. The app
signs in the person and approves each request.

- **Issuer.** Each environment with an `oauth_login_url` is one
  authorization server, with the issuer `<server_url>/oauth2/<env>`. A
  code, a request and a token stay in their environment. The ids `auth`
  and `requests` cannot have sign-in, because other routes use them.
- **Discovery.** `/.well-known/oauth-protected-resource/mcp` and
  `/.well-known/oauth-protected-resource/grant/mcp` (RFC 9728) list the
  issuers in the order of the configuration.
  `/.well-known/oauth-authorization-server/oauth2/<env>` (RFC 8414) has
  `client_id_metadata_document_supported: true`,
  `authorization_response_iss_parameter_supported: true`,
  `code_challenge_methods_supported: ["S256"]` and
  `token_endpoint_auth_methods_supported: ["none"]`. A 401 of an MCP
  endpoint has
  `WWW-Authenticate: Bearer resource_metadata="..."`.
- **Clients.** Only CIMD: the `client_id` is an `https` URL with a path.
  San Mateo fetches it through `HttpTransport`, with the SSRF checks of the
  proxy, no redirect, a size limit and a short cache. The document
  `client_id` must equal the URL, and the `redirect_uri` must be in
  `redirect_uris`. It must be an `https` URL, or an `http` URL of
  `localhost` or a loopback address, as MCP 2026-07-28 says. Any person
  can publish a document, and the app sends the browser to this URI, so a
  `javascript:` URI would run in the page of the app. No DCR. Public clients only, so PKCE S256 is required.
- **Authorize.** `GET /oauth2/<env>/authorize` checks the client, the PKCE
  challenge and the `resource` (one of the two MCP endpoints of this
  server). A bad client or redirect URI gives 400. Another bad parameter
  sends the browser back with `error`, `state` and `iss`. A good request
  is stored, and the browser goes to the
  `oauth_login_url` of the environment with `request_id` only. No login
  page: no authorization.
- **Approve.** The app signs in the person, reads the request
  (`GET /oauth2/requests/{id}`, scope `environment:mcp_sign_ins:read`) to
  show the client name and the redirect host, and calls
  `POST /oauth2/requests/{id}/approve` or `/deny` (scope
  `environment:mcp_sign_ins:write`). The app has 10 minutes. For `/mcp`
  the approval names scopes and a lifetime. The scopes must include
  `environment:mcp`, and the caller must have each one, so an approval
  cannot widen the access of the app. When the caller key has an expiry,
  each life of the approval (`expires_in_ms`, `refresh_for_ms`) stops at
  that expiry, so an approval cannot live longer than its approver. The
  same rule applies to a key or a grant that the caller key makes. For
  `/grant/mcp` it names the end user, the integrations and a lifetime: the
  same input as a root grant, and the caller needs
  `environment:grants:create`. The reply has the URL to send the browser
  to: the redirect URI with `code`, `state` and `iss`.
- **Token.** `POST /oauth2/<env>/token` (a form body) with `authorization_code`, the
  `code_verifier`, the same `client_id`, `redirect_uri` and `resource`. A
  code works one time and for 60 seconds. For `/mcp` the access token is
  an API key with the approved scopes and an expiry. For `/grant/mcp` it is
  a grant token. So the audience is the token type: a grant token works
  only on the grant routes.
- **Refresh tokens.** The approval can name `refresh_for_ms`: the life of
  the whole sign-in. San Mateo issues a refresh token only when the app
  sets it and the client can use one: its metadata document lists
  `refresh_token` in `grant_types`, or it asked for `offline_access`
  (MCP SEP-2207). Each access token then lives `expires_in_ms`, but never
  past the end of the sign-in. A refresh rotates the refresh token, and
  removes the old access token: the old API key is deleted, or the old
  grant is revoked. The `max_uses` of a grant approval is for the whole
  sign-in: the grant of a refresh has only the calls that the old grant
  had left. A second use of a used refresh token revokes the
  sign-in and its access token (OAuth 2.1, section 4.3.1). The store keeps
  only the lookup hash of each refresh token.
  `POST /oauth2/<env>/revoke` (RFC 7009) revokes a sign-in by its refresh
  token.
- **Storage.** One new store table for pending requests. The store keeps
  the lookup hash of each code. API keys get an optional expiry. Two more
  tables keep each refresh token family and the hashes of its tokens.

## Consequences

- An MCP client signs in with no pasted secret. The person sees the
  consent on the app's own page.
- The app writes two small endpoints: its login page and the approve call.
  An app with no login page keeps the pasted keys.
- A token for `/mcp` is an API key, so it also works on the REST routes of
  its scopes. The scopes are the limit, as for a pasted key.
- A server with more than one sign-in environment lists each issuer. A
  client that takes the first issuer reaches the first environment.
- A client with a refresh token keeps access until the end of the
  sign-in, with no new consent. The app chooses that end.
- `private_key_jwt` clients and narrower scopes on refresh are later work.
