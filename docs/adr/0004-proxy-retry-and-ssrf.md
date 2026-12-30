# ADR 0004: Proxy retry rules and SSRF checks

- Status: Accepted
- Date: 2026-10-13

## Context

Nango retries a proxy call on 5xx, 429 and 401 for all HTTP methods when the
caller sets `Retries`. After a 5xx or a network error, the provider possibly
did the call. A `POST` can then occur two times. Nango also accepts any
`Base-Url-Override`, so the caller can send credentials to any host.

## Decision

- 429: retry for all methods. A 429 means the provider did not do the call.
  A provider quota header (`retry.remaining`) at `0` makes a 4xx a rate
  limit too. It never makes a 5xx a rate limit: after a 5xx, the provider
  possibly did the call.
- 5xx: retry only for `GET`, `HEAD`, `OPTIONS`, `PUT` and `DELETE`. A
  caller can opt in for other methods with `Retry-On`, which lists status
  values. The provider can opt in with `retry.error_code`.
- Network errors: retry only for those idempotent methods. A network error
  has no status, so `Retry-On` cannot opt in to it.
- 401 on an OAuth2 connection: refresh one time and send one more time.
  That send counts as an attempt, so all sends stay within the bound.
- The wait comes from `Retry-After`, or from the provider `retry.at` and
  `retry.after` headers. Else it is exponential backoff with a cap. A wait above
  the cap gives up.
- Attempts are bounded: `1 + Retries`, max 10.
- `policy::decide` holds these rules. Verus proves them. The IP classes are
  `policy::ipv4_internal` and `policy::ipv6_internal`. Verus proves that each
  mask is its network and that no IPv6 form of an internal IPv4 address
  passes.
- `Base-Url-Override` must use HTTPS. Its host must be the provider host or a
  host in `proxy.allowed_hosts`.
- The proxy rejects upstream URLs with internal IP literals, unless
  `proxy.allow_private_hosts` is on (tests and local development). Internal
  means private, loopback, link-local, shared, benchmark, multicast or
  reserved. An IPv4 address inside an IPv6 address (mapped, compatible,
  NAT64, 6to4) uses the IPv4 rule. `localhost` and `*.localhost` (also with a
  trailing dot) are internal.
- An end-user value that changes the host of a provider URL needs one of:
  an `allowed` list in the catalog, a `pattern` that fixes the domain, or a
  host in `proxy.allowed_hosts`. The check renders the URL with two probe
  values and compares the last two host labels. A URL that does not read the
  value needs no check, also when it does not render yet. The probe goes where the
  template reads the value: in a key with dots (`tenant.host`), or in each
  value of an object (`tenant`). A pattern fixes the domain
  when it rejects the probe hosts `san-mateo-probe.invalid` and
  `sanmateoprobe`, and also rejects the value with its host, or the last
  two labels of its host, replaced by a probe host. Thus a pattern for a
  full URL, such as `^https://.*$`, does not fix the domain. A host that is
  not in the text of the value (numeric, percent-encoded or non-ASCII), or
  a host with no dot, does not pass with a pattern. A pattern can have
  look-around, as in the Nango catalog. A match that stops at the step limit
  of the engine proves nothing, so the pattern does not fix the domain. The
  Nango hostname pattern of `salesforce`, `salesforce-sandbox` and
  `salesforce-cc` permits each domain but the Lightning domains. Thus an
  end user needs `*.salesforce.com` in the allowed hosts. Values from the session defaults come from the developer.
  They need no check. An empty or null value sets no host, so it is a value
  not given: a browser form sends each empty field. Callback values (`redirect_uri_metadata`) get the same
  check before the token URL renders.
- An import (`POST /connections`) checks each connection config value
  against its catalog schema. A value that changes the host of a token or
  refresh URL gets the end-user check above. A refresh sends the client
  secret to that host, and `environment:connections:create` does not give
  the client secret.
- `OAUTH1` signs each request with the consumer secret: the request
  token request, the access token request and each proxy call. A
  `PLAINTEXT` signature is the consumer secret. Thus the end-user check
  includes the request token URL, and for an `OAUTH1` import it includes
  each URL of the provider, the proxy base URL too.
- Webhook override URLs must use HTTPS and a public host.
- The transport never follows redirects.

## Results

- Good: no double writes from retries.
- Good: credentials go only to known hosts.
- Bad: a caller that wants Nango's retry of `POST` on 5xx must send `Retry-On`.
- Bad: the check does not block DNS names that resolve to private IPs.
  Operators must use a network policy for that.
- Bad: the host check takes the last two labels as the site. A template such
  as `https://${x}.co.uk` passes. Write catalog URLs with a full domain.
