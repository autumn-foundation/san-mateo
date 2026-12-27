# proxy_load: profiles of the proxy path

`cargo xtask bench proxy_load` writes these numbers. See `docs/xtask.md` and
the bench in `crates/san-mateo/benches/proxy_load.rs`. The workload sends
`GET /proxy/...` through `api::router` with a `MemoryStore` and a fake
upstream that returns 4 KiB of JSON. The counts are for one call, from
valgrind callgrind (instructions) and DHAT (heap). They do not use the
clock. They change by less than 1 % between runs.

## Baseline: four URL parses in `SanMateo::prepare` (main @ e168144)

| Counter | Value for each call |
|---|---|
| Instructions | 120,286 |
| Heap blocks | 175 |
| Heap bytes | 17,173 |

`url::ParseOptions::parse` (inclusive) is 15,500 instructions for each call,
12.9 % of the call. `prepare` parses the same URL four times:

| Caller | Instructions for each call |
|---|---|
| `proxy::join_url` (checks the joined URL) | 4,120 |
| `proxy::add_query` (checks the joined URL again) | 4,120 |
| `proxy::check_upstream` (the joined URL and the query) | 4,120 |
| `proxy::host_of` (the provider base URL) | 3,112 |

## After: one parse when the call has no query parameters

`proxy::upstream_url` joins, checks and adds the query with one parse of the
upstream URL. A call with query parameters parses two times (the joined URL
and the URL with its query), because the query can change the host when the
base URL has no host. It parses the provider base URL only for
`Base-Url-Override`. The proptest `upstream_url_matches_the_four_parse_path`
compares it with the old path of four parses.

| Counter | Baseline | After | Change |
|---|---|---|---|
| Instructions | 120,286 | 107,146 | -10.9 % |
| Heap blocks | 175 | 168 | -4.0 % |
| Heap bytes | 17,173 | 16,883 | -1.7 % |

`url::ParseOptions::parse` is now 4,120 instructions for each call (from
15,500), all from `proxy::join_url_parsed`.

## Baseline: the proxy opens the integration client secret on each call (main @ 42028df)

For an `OAUTH2` or `OAUTH1` connection, `SanMateo::proxy` reads the
integration row and opens its sealed client secret before each call. It
then adds `clientId` and `clientSecret` to the template values. Only
OAuth 1.0a signs with the client. An `OAUTH2` call uses the client only
when a provider template (`proxy.base_url`, `proxy.headers` or
`proxy.query`) reads `${clientId}` or `${clientSecret}`. In the Nango
`providers.yaml` at the pinned commit, 3 of 307 `OAUTH2` providers do that.
The `crm` provider of this workload does not.

| Counter | Value for each call |
|---|---|
| Instructions | 107,642 |
| Heap blocks | 169 |
| Heap bytes | 16,884 |

The client work is 9,321 instructions for each call, 8.7 % of the call
(callgrind, inclusive):

| Function | Instructions for each call |
|---|---|
| `SanMateo::client_secret` (AES-GCM open of the secret) | 5,173 |
| `SanMateo::integration_row` (store read and row clone) | 2,553 |
| `credentials::add_client_vars` | 1,595 |

## After: open the client secret only when a template reads it

`proxy::reads_client` finds a `${clientId}` or `${clientSecret}` path in
the provider proxy templates. `SanMateo::proxy` reads the integration row
and opens the client secret for an `OAUTH2` connection only when it gives
`true`. `OAUTH1` connections always open it, because the signature uses it.
A template with bad syntax also gives `true`, so the render gives the same
syntax error as before. The test
`proxy_opens_the_client_secret_only_for_a_client_template` shows both paths.

| Counter | Baseline | After | Change |
|---|---|---|---|
| Instructions | 107,642 | 96,756 | -10.1 % |
| Heap blocks | 169 | 149 | -11.8 % |
| Heap bytes | 16,884 | 16,554 | -2.0 % |

A second run gave 96,762 instructions and 148 heap blocks. A provider with
placeholders that do not read the client parses each such template one more
time for the check. A provider that reads the client does the same work as
before, and the check.

## Baseline: the proxy makes the template values on each call (main @ b924c2f)

`SanMateo::prepare` makes the template values (`vars_for`) for each call. It
copies the credentials, `raw`, the connection config (two times) and the
metadata into a new JSON value. It then drops the value. The values are
necessary only when a provider proxy template (`proxy.base_url`,
`proxy.headers` or `proxy.query`) has a `${` placeholder. The `crm`
provider of this workload has no placeholder. In the Nango
`providers.yaml` at the pinned commit, 203 of 307 `OAUTH2` providers with a
proxy base URL (381 of 1,008 for all modes) have no placeholder in these
templates.

| Counter | Value for each call |
|---|---|
| Instructions | 96,652 |
| Heap blocks | 148 |
| Heap bytes | 16,538 |

The template values are 6,486 instructions for each call, 6.7 % of the call
(callgrind, inclusive):

| Function | Instructions for each call |
|---|---|
| `SanMateo::vars_for` (with `Credentials::template_vars`) | 4,114 |
| `drop` of the values | 2,413 |

DHAT gives 14 heap blocks (2,006 bytes) for each call under `vars_for`.
This workload has an empty connection config, no metadata and a small
`raw`. A real token reply in `raw` makes the copy larger.

## After: make the template values only when a template has a placeholder

`proxy::reads_vars` finds a `${` placeholder in the provider proxy
templates. `SanMateo::prepare` makes the template values only when it gives
`true`. Otherwise it renders the templates with no values. A template with
no `${` gives the same text, or the same error, for all values. The
proptest `a_template_without_placeholders_does_not_read_the_values` shows
this. A provider with a placeholder does the same work as before, and the
check.

| Counter | Baseline | After | Change |
|---|---|---|---|
| Instructions | 96,652 | 90,774 | -6.1 % |
| Heap blocks | 148 | 134 | -9.5 % |
| Heap bytes | 16,538 | 14,532 | -12.1 % |

A second run gave 90,728 instructions, 134 heap blocks and 14,532 heap bytes.

## Baseline: each call makes the URLs of a DPoP proof (main @ 59ae727)

ADR 0046 added a sender check to each route that takes a secret key. A DPoP
proof names the URL of its request, so the check needs the normalized URLs
of the request. `api::dpop::request_urls` makes them for each call: it
parses the server URL one time and a request URL two times. A bearer call
has no proof, so nothing reads them.

| Counter | Value for each call |
|---|---|
| Instructions | 106,640 |
| Heap blocks | 146 |
| Heap bytes | 16,045 |

`api::dpop::request_urls` is 14,299 instructions for each call, 13.3 % of
the call (callgrind, inclusive). It is the largest cost that a bearer call
does not use.

## After: make the URLs only for a request with a proof

`request_urls` takes the proof that the service will compare. With no DPoP
scheme or no `DPoP` header it gives an empty list, and the service does not
read the list. A DPoP request does the same work as before.

| Counter | Baseline | After | Change |
|---|---|---|---|
| Instructions | 106,640 | 92,976 | -12.8 % |
| Heap blocks | 146 | 131 | -10.3 % |
| Heap bytes | 16,045 | 15,588 | -2.8 % |

Each route that takes a secret key or a grant token gets this. For example
`GET /connections` with one connection (`cargo xtask bench connections_list
--calls 20 --size 1`): 63,260 -> 49,018 instructions (-22.5 %), 72 -> 56
heap blocks.
