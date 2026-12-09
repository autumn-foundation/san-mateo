# Plan: the grant preflight

Goal: an agent asks if a grant call would go through before it makes the
call. ADR 0027 has the design.

## Steps

1. RED: `crates/san-mateo/tests/grant_check.rs`:
   - `a_check_says_yes_or_no_and_touches_nothing`: no upstream request,
     no charged call, no call log entry.
   - `a_check_hides_what_the_proxy_hides`: an integration outside the
     grant gives `unknown_provider_config` and no `connected`.
   - `a_check_agrees_with_the_proxy`: each case (read, write, read only,
     other end user, other integration, no calls left, revoked, no
     purpose, purpose) gives the same verdict as the proxy.
   - `a_child_check_sees_the_chain`: the fewest calls of the chain, and a
     revoked parent.
   - `a_check_needs_a_grant_token_and_a_valid_body`: 401 and 400.
   - `tests/grant_mcp.rs`: the `grant_check` tool.
2. GREEN: `SanMateo::grant_preflight` and `GrantCheck` in
   `service/grants.rs`, the handler in `api/grants.rs`, one row in
   `api::ROUTES`, one path in `openapi.yaml`, one tool in `grant_mcp.rs`.
3. REFACTOR: `grant_proxy` and `grant_preflight` share `chain_verdict`,
   `same_end_user` and `grant_connection`.
4. Docs: README, `CHANGELOG.md`.

## Out of scope

- A `check` method on `ProviderCaller` and its use in the harvest
  `GrantTool`.
- Python bindings for the check.
- A check of many calls in one request.
