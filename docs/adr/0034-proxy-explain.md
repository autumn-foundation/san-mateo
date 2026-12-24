# ADR 0034: Proxy explain

- Status: Accepted
- Date: 2026-12-13

## Context

A proxy call goes through many rules before the send: the provider base
URL template, the provider query and header templates, the auth header of
the credential type, the caller headers, the hop-by-hop rule, the SSRF
check (ADR 0004), the refresh gate and the retry policy. When a call goes
to the wrong URL, has a wrong header or gets `forbidden_host`, the
developer cannot see which rule did it. The only tool is to send the call
and read the provider error. That call can change data, use a rate limit
or refresh a token.

The developer also cannot read the credentials to make the URL by hand: an
API key with `environment:proxy` does not have
`environment:connections:read_credentials`.

## Decision

- `SanMateo::explain_proxy(env, &key, &ProxyRequest)` gives a
  `ProxyExplain`: the method, the upstream URL, the host, `allowed` and
  the `refusal` (the error code and message that the proxy call gives),
  the headers with their source (`provider`, `auth`, `caller`), the
  `oauth1` signature flag, `refresh_first`, `refresh_on_401`,
  `idempotent`, `max_attempts`, `retry_on` and `body_bytes`.
- It uses the same code as the proxy: `prepare` (the URL, header and SSRF
  rules) and `proxy_client` (the integration client). So the verdict is
  the verdict of the proxy. `refresh_first` comes from the same
  `needs_refresh` rule as the read before a proxy call.
- It asks the refresh gate too (`check_refresh_gate`, the same check as
  the refresh). After a failed refresh, the gate is closed for the
  cooldown, or until a reconnect when the refresh is exhausted. Then
  `refresh_first` and `refresh_on_401` are `false`. When the token has
  also expired, the call has `allowed: false` with
  `connection_refresh_backoff` or `connection_refresh_exhausted`. The
  proxy reads the token first, so this refusal comes before
  `forbidden_host`. A token that is still valid goes out, as in the proxy.
- It does not refresh the token, does not write the read time and does
  not call the provider. A refused call is not an error: the reply has
  `allowed: false`.
- Redaction. The URL and the headers that the explain shows come from a
  second render with masked template values: each scalar value of the
  credentials, the integration client and the connection config is
  `REDACTED`. Metadata stays in the clear (`GET /connections` shows it).
  A provider header whose template reads a value other than metadata is
  `REDACTED` as a whole, so a function such as `${base64(...)}` cannot
  show an encoded secret. An auth header keeps only its scheme, for
  example `Bearer REDACTED`. Caller headers and `Base-Url-Override` are
  the caller's own values and stay.
- `host` is the host of the real URL, with no redaction. The SSRF check
  is about this host, and a host goes in the clear in DNS and TLS SNI. So
  `host` can show a connection config value that the URL shows as
  `REDACTED`, for example a subdomain.
- The route is `ANY /explain/proxy/{*path}` with the headers of
  `/proxy/{*path}`. It is not under `/proxy/`, because each path under
  `/proxy/` is an upstream path. The scope is `environment:proxy`: the
  key can already send the call.
- The MCP tool `proxy_explain` has the arguments of `proxy_request` and
  calls the route as the caller.
- No new `Store` method, no migration and no `policy.rs` change. The
  explain reads the rules that the proxy already uses.

## Consequences

- A developer or an agent sees the upstream URL and the header origins
  before a call that changes data, and sees why the proxy refuses a host.
- The explain is advice for one moment. The token can expire, and the
  integration or the catalog can change, before the real call.
- The redaction can hide a value that is not secret (for example a
  connection config value in the URL path). A key with
  `environment:connections:read_credentials` can read those values with
  `GET /connections/{id}`.
- The explain does not show the OAuth1 signature or the body. It shows
  that the proxy signs (`signature: "oauth1"`) and the body size.
