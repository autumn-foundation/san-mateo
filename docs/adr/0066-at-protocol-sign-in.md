# ADR 0066: AT Protocol sign-in

- Status: Accepted
- Date: 2026-12-29

## Context

An app wants to act for a person on Bluesky or on another AT Protocol server.
The [AT Protocol OAuth profile](https://atproto.com/specs/oauth) is OAuth 2.1
with rules that the `OAUTH2` mode does not have:

- Each account can be on a different server (its PDS). The end user gives a
  handle or a DID, and the client finds the server.
- The client has no registration. Its id is the URL of a document that the
  client publishes.
- The authorization request goes to the server first (PAR, RFC 9126).
- Each token is bound to a key (DPoP, RFC 9449), with a nonce of the server.
- The client must check that the server can speak for the account in `sub`.
- A refresh token is good for one use.

The older app passwords do not need these rules, but Bluesky wants OAuth to
replace them, and they give access to the full account.

## Decision

`ATPROTO_OAUTH2` is a new auth mode. The built-in catalog has two entries:
`bluesky` (the scopes `atproto transition:generic`) and `atproto` (the scope
`atproto`). There is no support for app passwords.

`atproto.rs` has the identity rules and does no I/O.
`service/atproto_connect.rs` does the flow. The server discovery of ADR 0064
gives the metadata.

### Find the account

The connection config `handle` takes one of three forms:

1. A handle. San Mateo reads the TXT record `_atproto.<handle>` through
   DNS-over-HTTPS, then `https://<handle>/.well-known/atproto-did`. Two
   different DIDs in DNS are an error. The DID document must name the same
   handle. Without that check, a host could claim the account of another
   person.
2. A DID, with the method `plc` or `web`. The specification permits only
   these.
3. The URL of a server. The end user picks the account there.

The DID document names the PDS. The PDS names exactly one authorization
server. Each URL passes the SSRF check of ADR 0064, and no fetch follows a
redirect.

The core also runs on Workers, where a DNS query is not possible. So the TXT
lookup is an HTTPS request to a resolver with JSON replies. The default is
Cloudflare. `custom.atproto_dns_url` and `custom.atproto_plc_url` change the
resolver and the directory of `did:plc`.

### Client

The client document is at `GET /oauth/client/{env}/{key}`. It is a
confidential client: it signs an assertion with ES256 (`private_key_jwt`). A
server ends the session of a public client after two weeks, so a public
client does not fit a service that keeps connections.

The P-256 key of the client comes from the lookup key of the key ring, by HMAC
with the environment and the integration key. Each process then has the same
key, and no row holds it. A change of the lookup key makes a new client key. A
server then refuses the old sessions, and the end users connect again. The
lookup key has the same effect on API keys and grants already.

One callback for all servers is good here. Each AT Protocol server must send
`iss` (RFC 9207), and San Mateo refuses a callback with no `iss`.

When `server_url` is `http://127.0.0.1` with a port, San Mateo uses the
development client that each server knows: `http://localhost` with the redirect
URI and the scopes in the query. It is a public client. Other values of
`server_url` with no public host name give an error that tells what to set.

### Flow

1. San Mateo makes a P-256 key, a PKCE verifier and a state, and sends the
   request to the PAR endpoint. The browser gets a URL with only the client id
   and the `request_uri`.
2. The secrets of the flow are one sealed value in the column of the PKCE
   verifier, as in ADR 0064.
3. The callback checks `iss`, then exchanges the code.
4. `policy::atproto_session_check` decides if San Mateo keeps the token. The
   token must be a DPoP token with the `atproto` scope. It must be for the
   account of the flow. The identity of the account must name the server that
   gave the token. Verus proves that the check accepts nothing else.

The last rule stops a hostile server that gives a token with the DID of
another person. San Mateo reads the identity again after the token, so the
rule holds also when the end user gave only a server.

The URL for the browser has no `state`. `oauth_start_flow` gives the browser
binding of the flow with the URL. The router uses it for the flow cookie.

### Credentials

The sealed credentials hold the tokens, the DID, the PDS, the issuer, the
client id and the DPoP key. The API hides the key with the refresh token:
`refresh_token=true` shows both. An access token with no key is not usable, so
a caller that wants to send its own requests needs both.

### Refresh

The refresh lease makes the refresh single. Before the refresh
token goes out, San Mateo reads the identity again:

- The account has a new PDS with the same authorization server: the connection
  gets the new PDS.
- The account has another authorization server: the refresh fails and tells
  the end user to connect again.
- The identity does not answer: the refresh fails. The refresh token did not
  go out, so it is still good for the next try.

### Proxy

The base URL is the PDS. Each send gets a new proof with the method, the URL,
the hash of the token and the last nonce of that server. The nonces are in
memory, by origin.

A 401 with `use_dpop_nonce` makes one more send with the new nonce, for each
token. Methods that are not idempotent go again too: the server checks the
proof before it does the call. A grant does not pay for this send, as for the
send after a refresh. It counts for the maximum of attempts.

## Alternatives

- **App passwords with `BASIC` or `TWO_STEP`.** Less code, but a password for
  the full account, and no choice of scopes.
- **A stored client key for each integration.** It needs a sealed column in
  three stores, a create race and a rotation rule. The derived key needs none.
- **A public client.** No client key, but the sessions end after two weeks.
- **`Base-Url-Override` for the PDS.** The caller must then know the server of
  each account, and follow each move.
- **A DNS library.** It adds a dependency and a second network path, and it
  does not run on Workers.

## Consequences

- `AuthMode` and `Credentials` have a new variant. A `match` on them needs a
  new arm.
- By default, Cloudflare sees the handles that connect, and `plc.directory`
  sees the DIDs at each connect and each refresh.
- A change of `server_url` or of the integration key changes the client id.
  The connections of the old client cannot refresh.
- The scopes of the client document are the scopes of the integration. A
  connect session can ask for fewer scopes, not for more.
- The proxy sends HTTPS requests only. The event stream of a PDS uses
  WebSocket and does not go through it.
