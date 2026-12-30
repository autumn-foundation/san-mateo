# ADR 0064: Sign-in to remote MCP servers

- Status: Accepted
- Date: 2026-12-29

## Context

An app wants its end users to connect remote MCP servers, and it wants San
Mateo to hold the tokens. The MCP authorization spec (2026-07-28) is OAuth
2.1 with two differences from the `OAUTH2` mode:

- The client discovers the authorization server. The MCP server names it in
  its protected resource metadata (RFC 9728), and the authorization server
  publishes its own metadata (RFC 8414 or OpenID Connect discovery).
- The client often has no registered client id. It publishes a client
  metadata document (CIMD), or it registers itself (dynamic client
  registration, DCR, RFC 7591). The spec deprecates DCR.

A survey of 61 public servers gave these numbers: 25 read client documents,
40 do not say that they send `iss`, and 22 give no scopes.

ADR 0018 is the opposite direction: there San Mateo is the MCP server.

## Decision

### Auth mode

`MCP_OAUTH2` is a new auth mode. The MCP server URL is the rendered
`proxy.base_url` of the provider. San Mateo always discovers the endpoints,
and ignores an `authorization_url` and a `token_url` in the entry. The
built-in catalog has one entry, `mcp-generic`: the end user gives the server
URL. A developer adds an entry with a fixed `base_url` for one server.

An end user can give any public host. The rule for host values
(`check_user_hosts`) protects the client secret of the integration, and in
this mode the secret goes only to the pinned issuer.

### Discovery

1. San Mateo sends an MCP `initialize` with no token. A 401 can name the
   metadata URL and the scopes in `WWW-Authenticate`.
2. It reads the protected resource metadata: from that URL, else from the
   well-known URL with the path of the server, else from the root.
3. It takes the first authorization server, or the one that
   `custom.mcp_issuer` names. A server with no metadata, or with no
   authorization server in it, is its own authorization server.
4. It reads the authorization server metadata.

These rules hold:

- `resource` in the metadata must have the origin of the server URL and be a
  prefix of its path. Else a hostile server could get a token of another
  server.
- `issuer` in the metadata must be the issuer that San Mateo asked for. One
  difference is permitted: the `/` after a host with no path. Both forms
  have the same origin and the same metadata URL, so no other party can use
  it, and some libraries add the `/`.
- The server must support PKCE with `S256`, and must say so.
- Each URL is `https` with a public host, and no fetch follows a redirect.
  A document is at most 64 KiB.

`discovery.rs` has the rules and does no I/O. `service/discovery.rs` does the
fetches. Both have no MCP rule in the parts that a second discovered auth
mode needs. AT Protocol is that mode.

### Client

The policy function `oauth_client_choice` chooses, and Verus proves its rules:

1. The client of the integration, if it has one. `custom.mcp_issuer` must
   name the issuer of that client. Another issuer is an error, not a
   fallback.
2. The published client document, if the server reads such documents and
   `server_url` is public.
3. DCR, if `custom.mcp_dynamic_registration` is `true` and the server offers
   it. The default is off. With DCR, each San Mateo makes clients at a third
   party that nobody removes.
4. Else an error that tells the developer what to set.

`GET /oauth/client/{env}/{key}/{issuer tag}` publishes the client document.
San Mateo computes it, so there is no state. `ClientMetadata` is one type for
the document and for the DCR request.

### One callback for each issuer

One integration of `mcp-generic` talks to servers of many owners, and most of
them do not send `iss`. One callback URL for all of them permits a mix-up
(RFC 9700, section 4.4): a hostile server sends the browser to an honest one,
and gets the code of the honest one at its own token endpoint.

So a flow with a client document or with DCR uses the callback
`<callback URL>/<integration key>/<issuer tag>`. The tag is the first 32 hex
characters of the SHA-256 of the issuer. The callback accepts only a flow with
the same redirect URI. The client of the integration has one issuer, so it
uses the callback of the integration (ADR 0058).

The callback also checks `iss` (RFC 9207) before it reads the code or the
error.

### Storage

- The flow secrets (PKCE verifier, issuer, token endpoint, client) are one
  sealed value in the column of the PKCE verifier.
- The credentials hold the client of the connection: issuer, resource,
  client id, and for DCR the client secret. The client secret of the
  integration is not in them. A refresh reads it from the integration, after
  a check of the pinned issuer. So an import cannot send it to another host.
- A refresh discovers the token endpoint again from the issuer. The metadata
  stays in memory for five minutes.
- A DCR client stays in memory for one hour, so a second connection uses it
  again. A failed code exchange removes it. There is no table: a registration
  that the server deleted then heals at the next connect.

No schema change is necessary.

### Proxy

A call to `/proxy/` goes to the exact MCP server URL. For other modes the proxy
adds a `/` to the base URL, and many MCP servers do not have that URL.

## Alternatives

- **Catalog entries with fixed OAuth endpoints.** No discovery, but each
  server that moves its authorization server breaks, and the end user cannot
  give a server URL.
- **A table of DCR registrations.** All processes share one registration. It
  needs a migration in three stores, a sealed column and a rule to remove dead
  registrations. A second registration costs nothing.
- **DCR on by default.** More servers work with no setup. The spec deprecates
  DCR, and the developer must decide to make clients at third parties.
- **`resource` must be equal to the server URL.** Servers publish the
  origin or a parent path as the resource.

## Consequences

- An app with its own callback URL must accept the two more path segments, or
  use a client that it registered.
- A scope step-up needs a reconnect. The 403 of the MCP server goes to the
  caller, and the app makes a reconnect session with more scopes.
- `Credentials` and `AuthMode` have a new variant.
- A San Mateo on `localhost` has no public client document. There a server
  needs a registered client or DCR.
