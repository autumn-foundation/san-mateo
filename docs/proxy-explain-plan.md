# Proxy explain plan

See what a proxy call would send, with no send. See ADR 0034.

## Goal

From one call with the same method, path and headers as `/proxy`, see the
upstream URL, each header and its source, the host check, the refresh and
the retries. Never show a credential value.

## Steps

1. RED: `crates/san-mateo/tests/proxy_explain.rs`: the URL and header
   names agree with the real send; no provider call and no write (also
   for a token that the proxy would refresh); the retry plan by method and
   caller; a refused host (other host, internal IP) with the same code as
   the proxy; an unknown connection; no credential value (raw, URL
   encoded, base64, client secret) in the library value, its JSON or the
   route reply; Basic and OAuth1; the connection config redacted but the
   host in the clear; the route headers and errors; the scope; the MCP
   tool.
2. GREEN: `crates/san-mateo/src/service/explain.rs`
   (`SanMateo::explain_proxy`); `proxy_client` from the proxy send for
   the integration client; the route in `api::ROUTES`, the router and
   `openapi.yaml` with the same `x-scope`; the MCP tool `proxy_explain`.
3. Docs: README, `docs/plan.md`, CHANGELOG, ADR 0034, `CLAUDE.md` layout.

## Out of scope

- An explain for the grant proxy (`/grant/check` covers the grant rules).
- The OAuth1 signature value and the body.
- A Python binding.
