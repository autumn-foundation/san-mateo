# Acceptance criteria: evidence

This file lists each acceptance criterion (AC) of [plan.md](plan.md) and
of [examples-plan.md](examples-plan.md) (EX1 to EX14), its status and its
evidence. It also records the TDD steps, the review rounds and the mutation
tests.

Paths: `core/` is `crates/san-mateo`, `pg/` is `crates/san-mateo-postgres`,
`server/` is `crates/san-mateo-server`, `plugin/` is
`crates/autumn-plugin-san-mateo`, `harvest/` is `crates/san-mateo-harvest`,
`camel/` is `crates/san-mateo-camel`, `hc/` is `examples/harvest-camel`.
`t/` is a `tests/` folder. `u:` is a unit test in `src/`. `ex:` is a test in
an example file.

## Summary

| Item | Result |
|---|---|
| ACs done | 30 of 30, with AC6a, AC6d, AC16a, AC17a and AC17b (AC25 with the limits in its row). Examples: 14 of 14 (EX1 to EX14). |
| Tests | CI job `test` on the head of the gap PRs (`cargo llvm-cov --workspace --all-targets`, Postgres 16, feature `san-mateo-server/sqlite`): 664 pass, 0 fail, 1 ignored (one child-process entry point). README Rust snippets are `no_run` doc tests. The `hc/` workspace: CI job `example-harvest-camel` passes. |
| Line coverage | CI gate passes: `cargo llvm-cov --fail-under-lines 85`. The last measured value was 96.69% of library lines, before the gap PRs. This pass did not measure it again. `cargo llvm-cov` leaves example files out. |
| Verus | `verus/policy.rs`: 82 verified, 0 errors |
| SQLite connector | 11 of 11 (see "SQLite connector: acceptance criteria"). The main workspace: 541 pass, 0 fail, without Postgres. `sq/`: 20 connector tests, 32 tests on both kinds of store, 9 unit tests. 15 of 15 mutations caught. MSRV 1.89 check passes. |
| CI | fmt, clippy `-D warnings`, docs `-D warnings` (with the examples), tests with Postgres 16, coverage ≥ 85%, MSRV 1.89, Verus, `examples`, `example-harvest-camel`. A weekly and a manual run use the newest compatible dependencies. Green on the PR head. |

## Acceptance criteria

| AC | Status | Evidence |
|---|---|---|
| AC1 Catalog | Done | u: `provider::{reads_fields, alias_is_a_shallow_merge, bad_catalogs, builtin_catalog_covers_each_supported_mode, reads_the_full_nango_catalog_when_present}`. CI gets the Nango `providers.yaml` at a fixed commit and runs the last test on it (more than 1,000 providers, 80% or more with a supported mode). `core/t/api.rs::providers`. Built-in catalog: `core/providers/providers.yaml`. `core/t/builtin_providers.rs` signs in, refreshes and calls with its entries. |
| AC2 Templates | Done | u: `template::{plain_values, missing_values_fail, fallback_uses_the_first_complete_alternative, optional_values, functions, url_positions, host_injection_is_rejected, finds_values_that_set_the_host}`. `core/t/proxy.rs::{interpolated_base_url, optional_template_values_are_left_out}`, `core/t/optional_token_values.rs`. |
| AC3 Integrations | Done | `core/t/auth_flows.rs::integrations_crud_hides_and_seals_the_secret`, `core/t/api.rs::integrations_over_http`. |
| AC4 Connect sessions | Done | `core/t/auth_flows.rs::connect_sessions_store_only_a_hash_and_expire`, `core/t/api.rs::connect_sessions_over_http`, `core/t/hardening.rs::webhook_overrides_cannot_point_to_internal_hosts`. |
| AC5 OAuth2 | Done | `core/t/auth_flows.rs::{oauth2_flow_end_to_end, oauth_errors_are_reported, interpolated_provider_with_basic_client_auth, session_defaults_replace_end_user_values}`. `core/t/hardening.rs::{end_users_cannot_set_reserved_oauth_parameters, scopes_follow_nango_rules, the_oauth_state_ends_with_the_connect_session, callback_metadata_goes_into_the_token_url_after_a_check}`. u: `oauth2::{pkce_rfc7636_vector, token_request_json_and_basic_auth, parse_quirky_replies, parse_alternate_path, zero_expiry_means_no_expiry, header_authorization_method_uses_basic_auth}`. `core/t/api.rs::oauth_over_http`. |
| AC6 Other auth modes | Done | `core/t/auth_flows.rs::{api_key_connections_are_verified, basic_cc_and_unauthenticated_connections}`, `core/t/hardening.rs::{verification_endpoints_are_templates_and_send_data, a_client_credentials_refresh_asks_for_the_same_scopes}`, `core/t/api.rs::other_auth_modes_over_http`. |
| AC6a Token-making auth modes | Done | u: `tokens::{rs256_matches_openssl_for_both_pem_forms, hs256_matches_rfc_7515_shape, github_app_jwts, two_step_requests_and_replies, jwt_mode_tokens}`, `oauth1::{rfc_5849_base_string, hmac_sha1_matches_the_published_example, plaintext_and_extra_params, form_replies}`, `service::modes::tests::reserved_and_required_fields`, `provider::tests::builtin_inbound_webhooks_parse` (`github-app`). `core/t/auth_modes.rs` (6). `core/t/api.rs::{other_auth_modes_over_http, integrations_over_http}`. |
| AC6d AWS signatures | Done | u: `aws::{matches_the_iam_example_of_the_aws_docs, matches_the_s3_examples_of_the_aws_docs, the_caller_cannot_set_the_signer_headers, canonical_paths, role_arns}`. i: `aws::{a_role_connection_signs_calls_and_assumes_the_role_again, a_role_that_requires_no_external_id_is_refused, an_external_id_is_for_one_end_user, access_keys_are_checked_and_sign_calls, an_imported_role_is_checked}` |
| AC7 Encryption | Done | u: `crypto::{wrong_aad_fails, tampered_value_fails, nonces_differ, rotation_keeps_old_data_readable, debug_has_no_key_bytes, lookup_hashes_are_golden}`. `core/t/auth_flows.rs::{credentials_are_sealed_and_bound_to_the_row, key_rotation_keeps_connections_readable}`. Re-seal: `core/t/key_rotation.rs`, `store::conformance::sealed_values`, Verus `lemma_drop_of_an_unused_key_loses_nothing`. Logs: `core/t/logs.rs::no_secret_reaches_the_logs`. `Debug`: `server/t/server.rs::full_settings`, u: `secret::debug_hides_the_value`. |
| AC8 Connections API | Done | `core/t/connections.rs::{get_returns_fresh_credentials_without_a_refresh, force_refresh_and_no_refresh_token, list_delete_metadata_and_patch}`, `core/t/api.rs::{connections_over_http, get_connection_hides_refresh_tokens}`, `core/t/auth_flows.rs::import_checks_the_auth_mode`. |
| AC9 Refresh | Done | u: `policy::{expiry_edges, gate_rules, failure_counts_once_per_day, constants_match_the_plan, expiry_at_a_real_time}`. `core/t/connections.rs::{refresh_inside_the_buffer_keeps_the_old_refresh_token, refresh_failures_cool_down_and_exhaust, concurrent_gets_share_one_refresh, a_lease_of_another_process_is_respected, the_sweep_refreshes_tokens_that_expire_soon}`. `core/t/connections.rs::{the_refresh_cooldown_is_30_seconds, failures_count_once_for_each_utc_day, the_default_refresh_buffer_is_15_minutes, the_provider_buffer_replaces_the_default}`. `core/t/refresh_races.rs` (14 tests: lease life, fenced writes, lost callers, store errors, sweep paging, short tokens, coalesced forced and 401 refreshes, valid token kept on failure). |
| AC10 Proxy | Done | `core/t/proxy.rs::{oauth_proxy_adds_auth_and_provider_headers, api_key_and_basic_proxies, a_401_refreshes_once_and_retries, a_refresh_send_counts_toward_the_hard_limit, oauth_templates_see_the_integration_client}`. u: `proxy::header_rules`. `core/t/transport_http.rs::{never_follows_redirects, caps_the_body_and_times_out}`. |
| AC11 Retry policy | Done | u: `policy::{decide_examples, decide_invariants, backoff_matches_closed_form}`, u: `proxy::{classes, waits_from_headers}`. `core/t/proxy.rs::{rate_limits_retry_for_all_methods, server_errors_retry_only_idempotent_calls_or_opt_in, network_errors_retry_then_fail, attempts_have_a_hard_limit, a_5xx_with_no_quota_left_is_not_a_rate_limit}`. Verus proves `decide`. |
| AC12 SSRF | Done | u: `proxy::{ssrf_rules, override_host_rules}`, u: `template::finds_values_that_set_the_host`. `core/t/proxy.rs::{base_url_override_is_checked, link_pagination_stays_on_known_hosts}`. `core/t/hardening.rs::{an_end_user_cannot_pick_the_host_of_a_provider_url, an_allowed_host_can_come_from_the_end_user, callback_metadata_goes_into_the_token_url_after_a_check}`. |
| AC13 Pagination | Done | u: `paginate::{cursor_flow, link_header_flow, offset_flow, link_header_keeps_commas_and_semicolons_in_targets, a_repeated_cursor_ends_the_loop}`. `core/t/proxy.rs::{cursor_pagination_reads_all_pages, pagination_has_a_page_limit_and_checks_replies, a_repeated_cursor_stops_pagination}`. |
| AC14 Records | Done | u: `records::{upsert_classes, ids_are_stable_and_distinct, limits_and_filters}`. `core/t/records.rs::{save_classify_and_read_back, records_are_sealed_at_rest, cursor_pages_and_filters, bad_queries_and_inputs}`. `core/t/api.rs::records_over_http`. Conformance: `record_times_only_go_up`. `pg/t/postgres.rs::{concurrent_record_batches_count_each_record_once, concurrent_batches_get_distinct_times, opposite_order_batches_do_not_deadlock}`. |
| AC15 Syncs and actions | Done | `core/t/functions.rs::{a_sync_run_saves_records_and_reports, one_run_at_a_time_for_each_connection_and_sync, the_scheduler_runs_due_auto_start_syncs, actions_run_and_return_output, a_slow_sync_does_not_stall_the_background_loops, last_sync_date_is_the_start_of_the_last_successful_run, two_processes_do_not_run_one_sync_at_once}`. u: `policy::sync_frequency_has_a_floor`. `core/t/api.rs::syncs_and_actions_over_http`. |
| AC16 Webhooks | Done | u: `webhook::{auth_json_shape, signatures, delivers_signed_to_both_urls, override_replaces_both_urls, retries_5xx_and_network_errors_but_not_4xx}` and `webhook::a_429_is_retried_but_a_3xx_is_not`. |
| AC16a Inbound webhooks | Done | Verus: `lemma_bad_signature_is_never_forwarded`, `lemma_default_forwards_only_verified`, `lemma_setting_does_not_touch_checked`, `lemma_stale_stays_stale`. u: `policy::webhook_checks`, `inbound::{a_github_signature_verifies, a_bad_signature_is_refused_also_when_unverified_is_allowed, a_slack_signature_checks_the_time, shared_secrets}`, `webhook::forward_events_mark_unverified_and_can_be_turned_off`, conformance `connection_list_by_config_value`. `core/t/inbound_webhooks.rs` (10). `core/t/api.rs::provider_webhooks_come_in_with_no_secret_key`. |
| AC17 API auth and errors | Done | `core/t/auth_flows.rs::{secret_keys_select_the_environment, import_checks_the_webhook_url}`, `core/t/api.rs::health_needs_no_auth_and_other_routes_do`, u: `error::codes_and_status`, u: `crypto::constant_time_compare`, `server/t/server.rs::errors_name_the_variable`. |
| AC17a Scoped API keys | Done | Verus: `lemma_scope_stays_in_its_resource`, `lemma_credentials_need_a_credentials_scope`, `lemma_only_full_access_covers_full_access`, `lemma_full_access_covers_all`, `lemma_scope_grants_is_transitive`. u: `policy::scope_grant_rules`, `scopes::{parses_the_nango_scopes, sets_allow_by_the_policy}`, conformance `api_keys`, `environment_state`. `core/t/api.rs::{each_secret_key_route_has_a_valid_scope, scoped_api_keys_open_only_their_routes, credentials_scopes_and_full_access_keys, bad_api_key_requests, the_use_time_is_written_once_a_minute, a_rotated_signing_key_signs_the_next_webhooks, the_reach_of_a_key_matches_what_it_can_call, the_reach_names_the_strong_powers, bad_reach_requests}`, u: `api::reach::tests` (ADR 0025). `core/t/openapi.rs` checks `x-scope`. |
| AC17b Management MCP server | Done | u: `api::mcp::tests::{each_tool_has_a_route_scope_and_a_plan, path_values_are_one_segment, origins_and_versions}`. `core/t/mcp.rs::{the_handshake_and_the_tool_list, protocol_errors, tools_manage_the_environment, a_scoped_key_sees_and_calls_only_its_tools}`. `core/t/openapi.rs` (the `/mcp` operation and `x-scope`). |
| AC18 Postgres store | Done | `core` u: `store::memory::memory_store_passes_the_conformance_suite`. `pg/t/postgres.rs::{pg_store_passes_the_conformance_suite, migrations_are_idempotent_and_concurrent_safe, only_one_concurrent_writer_wins_a_version, only_one_concurrent_owner_gets_a_lease, concurrent_upserts_of_one_key_make_one_row, the_service_runs_on_postgres, the_schema_cascades_connection_deletes}`. CI runs them on Postgres 16. |
| AC19 Standalone server | Done | `server/t/server.rs::{defaults, full_settings, errors_name_the_variable, the_app_serves_the_api, a_providers_file_adds_to_the_catalog, build_uses_postgres_when_set, build_uses_old_keys_and_the_lookup_key, serve_stops_cleanly_on_shutdown, run_starts_and_stops, main_exit_codes}`, `server/t/signal.rs::sigterm_ends_the_shutdown_future`. The background loops: `core/t/connections.rs::{background_loops_start_and_stop, the_background_loop_purges_expired_sessions}`, `core/t/functions.rs::stop_and_flush_do_not_wait_for_ever`. |
| AC20 autumn plugin | Done | `plugin/t/install.rs::{plugin_installs_with_one_call, plugin_name_contract_and_config_section, plugin_declares_all_routes_under_the_prefix, plugin_passes_the_autumn_conformance_checks, connect_and_proxy_through_the_autumn_stack, the_api_uses_the_autumn_body_limit}`, `plugin/t/lifecycle.rs` (9), `plugin/t/security.rs` (5), `plugin/t/boot.rs` (real app in a child process). u: `plugin::{loops_start_at_startup_not_in_the_state_initializer, csrf_at_the_root_names_each_route_prefix, contract_accepts_the_compiled_autumn_web}`. |
| AC21 harvest | Done | `harvest/t/activities.rs::{proxy_retryable_statuses_are_retryable_failures, proxy_client_errors_are_not_retryable_and_hold_a_body_preview, proxy_writes_are_not_retried_after_a_possible_success, actions_are_not_retried, a_paused_sync_is_skipped}`. `harvest/t/workflows.rs` (15, with harvest `WorkflowTestEnv`, `WorkflowSimulator` and replay checks). |
| AC22 camel | Done | `camel/t/route.rs` (18, real `CamelContext` route): `a_get_adds_the_auth_and_returns_json, headers_cannot_change_the_tenant_unless_the_route_allows_it, a_non_2xx_reply_fails_the_exchange_with_the_http_error, a_401_refreshes_the_token_and_sends_again`. u: the error map equals the harvest-camel retry rule for each code. |
| AC23 Connect page | Done | `core/t/api.rs::the_connect_page_lists_integrations_and_escapes_text`, u: `api::html::escapes_markup`, `core/t/hardening.rs::{the_connect_page_never_puts_secrets_in_a_url, the_error_page_hides_internal_details}`. |
| AC24 Quality | Done | CI jobs `fmt`, `clippy` (pedantic and nursery, `-D warnings`, also `cargo doc -D warnings`), `test` (Postgres, `cargo llvm-cov --fail-under-lines 85`), `msrv`. Workspace lints: `unsafe_code = "forbid"`, `unwrap_used` and `expect_used` (tests allowed by `clippy.toml`). Proptests: `policy::{decide_invariants, backoff_matches_closed_form, expired_is_monotonic_in_time}`. |
| AC25 Verus | Done, with limits | CI job `verus`. `policy::verus_bodies_match` compares 19 function bodies (with `backoff_ms`: the test removes `proof` blocks, `assert` statements and loop clauses) and all shared constants. `policy::the_drift_check_sees_changes`. Proved: the retry rules, the backoff, the refresh gate and the failure count; the refresh lease (mutual exclusion, only the holder releases, a crashed holder blocks for at most the lease life, the token call ends inside the lease); the refresh fence (a failed write changes nothing, a refresh never writes over newer credentials, of two writes from the same read only one is stored, the version counts the stored writes); the SSRF IP classes (each mask is its CIDR network, each IPv6 form of an internal IPv4 address is internal, global unicast is public); the inbound webhook decision (a bad or old signature is never forwarded); the scope relation (a scope stays in its resource). `MemoryStore` uses `lease_free` and `lease_until_ms`; `PgStore` and `SqliteStore` have the same rule in SQL, and the conformance suite tests the three. u: `policy::{lease_rules, token_call_limit_is_three_quarters, ip_classes, ipv4_class_matches_the_std_rule, ipv6_class_matches_the_std_rule}`. Limits: the lease and fence model is a ghost model of the store rows; the service code that calls the policy (for example the refresh order) is tested, not proved. |
| AC26 Docs | Done | `README.md` (Mermaid flow and sequence diagrams), `CLAUDE.md`, `docs/plan.md`, `docs/examples-plan.md`, `docs/adr/0001`–`0006`, crate docs. A review pass checked ASD-STE100 wording and accuracy (commit `0d9ef52`, and the docs angle of the examples review). |

## Runnable examples: acceptance criteria

| AC | Status | Evidence |
|---|---|---|
| EX1 Embedded | Done | `core/examples/embedded.rs` ex: `the_app_connects_refreshes_and_proxies`: the OAuth start gives a 302 that the client does not follow, `state` is set, the PKCE verifier matches the S256 challenge, 2 token calls (`authorization_code`, then `refresh_token`), 1 upstream call with the new token, the exact app reply, a signed `auth` webhook with no secret, a clean stop. ex: `a_missing_refresh_fails_the_check`, `an_upstream_error_gives_a_502`. CI step "example: embedded". Mutations M1, M2. |
| EX2 autumn plugin | Done | `plugin/examples/autumn_app/main.rs` ex: `the_app_route_proxies_with_the_plugin` (`TestApp`, the `[san_mateo]` section of `autumn.toml` through `include_str!`, an API key connect, `x-api-key` upstream, a health reply with no secret), `an_upstream_error_gives_a_502`. `cargo xtask smoke-autumn-app` (CI step "example: autumn_app"): the real binary boots in the dev and prod profiles, the routes and the connect page answer, an unknown connection gives 404, SIGTERM gives exit code 0, a missing key stops the boot and the error names the variable, the log shows no secret. Mutations M3, M4, M5. |
| EX3 harvest workflow | Done | `harvest/examples/harvest_workflow.rs` ex: `a_post_retry_sends_one_idempotency_key`: a real worker on Postgres, 503 then 201, 2 POSTs with one key and the San Mateo auth, 1 GET, the exact result. ex: `a_client_error_fails_the_workflow_with_no_retry` (1 POST), `a_wrong_reply_fails_the_check`. CI steps "example: harvest_workflow" and "example: harvest_workflow, two runs at the same time". Mutations M6, M7. |
| EX4 harvest-camel | Done | `hc/src/main.rs` ex: `a_create_retry_sends_one_key_and_a_404_is_not_retried` (2 POSTs with one key, 1 GET, the exact result), `a_create_without_a_key_sends_no_post`, `a_client_error_fails_the_workflow_with_no_retry`, `a_wrong_reply_fails_the_check`, `harvest_camel_retries_what_san_mateo_retries` (33 San Mateo errors against the real `harvest_camel::is_retryable`). CI job `example-harvest-camel`. Mutations M8, M9. |
| EX5 Self-check | Done | Each `check` error starts with `check failed:`. Failure tests: embedded 2, autumn 1, harvest_workflow 2, harvest_camel 3. `main` returns the error, so the exit code is 1. All 12 mutations make a test or a CI step fail (see below). |
| EX6 No hang | Done | `RUN_TIMEOUT` (60 s or 120 s) in each example. The guard checks it. Harvest workers drain in 5 s. `timeout-minutes`: 30 (`examples`), 45 (`example-harvest-camel`). The smoke script has curl time limits and a 60 s boot limit. Mutation M7 (activities on the wrong queue) ends with the run timeout, not a hang. |
| EX7 No secret leaks | Done | Keys come from `OsEntropy` or `openssl rand` at run time. embedded: the check scans the summary for the fake tokens, and the summary records that the webhook shows no secret. autumn: the test scans the summary and the health reply. The smoke script scans the app log and hides the keys in its failure output. The guard finds no dev-only proxy flag. |
| EX8 Database tests | Done | `database_url()` in harvest_workflow and harvest_camel. With `CI=true` and no URL, the tests fail with "CI must set SAN_MATEO_TEST_DATABASE_URL to a Postgres URL" (RED run). The CI `test` job ran the harvest_workflow tests (2 passed in 2.74 s on `c584992`). |
| EX9 CI | Done | Jobs `examples` and `example-harvest-camel`, green on `c584992`, `499353c`, `09d716f` and `d33131e` (CI runs 14 to 17 of the PR). `schedule` (Monday 04:17 UTC) and `workflow_dispatch` run `cargo update` before the examples, and do not save the cache. |
| EX10 Gates | Done | CI `fmt`, `clippy` (with `cargo doc --lib --examples -D warnings`), `msrv` (1.89, `--locked`, all targets), `test` (coverage 96.69%, gate 85%). `example-harvest-camel`: fmt, clippy `-D warnings`, MSRV 1.89. |
| EX11 Guard | Done | `core/t/examples_wired.rs`: 4 tests. Mutations M10, M11. |
| EX12 Docs | Done | README "Examples" and the ecosystem notes, CLAUDE.md, `docs/examples-plan.md`, ADR 0006, crate docs. The README `rust` and `rust,no_run` blocks compile as doc tests of `server/src/lib.rs` (mutation M12). No doc says that a harvest-camel context cannot hold the component. The research row of the plan records the start state (camel 0.55). The queue limit of the library workflows is in the README, the `san-mateo-harvest` docs and "Known limits". |
| EX13 TDD | Done | RED `9c9ce53`: each example test failed ("not yet"), the guard failed ("CI does not run …"), the smoke script failed ("the app stopped at boot"). GREEN `c584992`. REFACTOR `499353c`. Review fixes `d33131e`: the key guard test of `hc/` failed first (the route sent the POST and got a retryable 503), then passed. |
| EX14 harvest-camel pin | Done | harvest-camel PRs 5 and 6 merged: camel 0.57 on `main`. The example pins `29a4783` of `main` (`09d716f`). harvest-camel 0.2.0 (PR 7) moved to autumn-harvest 0.8 and is on crates.io. The example now uses `harvest-camel = "0.2.0"` from crates.io. CI step "One version each of camel and autumn-harvest" is green. |

## SQLite connector: acceptance criteria

The plan is [sqlite-connector-plan.md](sqlite-connector-plan.md). The
decision is [ADR 0008](adr/0008-sqlite-connector.md). `sq/` is
`crates/san-mateo-sqlite`. `c:` is a test in `sq/t/connector.rs`. `k:` is a
test in `sq/t/sqlite.rs` that runs on both kinds of store (`::open` and
`::connector`).

| AC | Status | Evidence |
|---|---|---|
| Ask: a constructor that takes a factory | Done | `SqliteStore::with_connector(impl Fn() -> rusqlite::Result<Connection>)`. It returns `Self`: it opens no connection, so it cannot fail. An `Arc<dyn Fn ..>` goes in as `move \|\| f()`. `pub use rusqlite`. c: `the_constructor_opens_no_connection`. |
| Ask: a connection for each operation, on the blocking pool, dropped after | Done | c: `each_operation_and_migrate_open_one_connection`, `the_factory_runs_on_the_blocking_pool`, `the_store_holds_no_connection_between_operations` (the replicator closes last and the WAL goes), control `an_open_store_holds_its_connection`. |
| Ask: the app sets the pragmas | Done | The store sets no journal mode and starts no checkpoint. c: `the_factory_sees_the_pragmas_of_the_app_and_foreign_keys_on` (a temporary trigger reads `synchronous` at each insert), `the_store_keeps_the_journal_mode_of_the_app`. |
| Ask: a store connection is never the last one open | Done | The factory can refuse: c: `a_factory_can_refuse_a_connection`. `SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE` on each connection: c: `a_store_connection_that_closes_last_does_not_checkpoint`. `wait_idle` for operations whose future was dropped: c: `wait_idle_waits_for_an_operation_whose_future_was_dropped`, `wait_idle_returns_at_once_when_no_operation_runs`. |
| Ask: `migrate` runs through the factory | Done | c: `each_operation_and_migrate_open_one_connection` (1 call for `migrate`). k: `migrations_apply_once_and_are_idempotent::connector`. |
| Ask: `foreign_keys` and the busy timeout on each connection | Done | u: `prepare_sets_the_busy_timeout_and_foreign_keys`, `prepare_refuses_a_connection_in_a_transaction`. c: `the_factory_sees_the_pragmas_of_the_app_and_foreign_keys_on`, `the_store_sets_the_busy_timeout_on_each_connection` (the factory sets 0, the store waits for the lock), `a_connection_in_a_transaction_is_refused`, `an_in_memory_connection_is_refused`. |
| Done when: `run_all` passes on a factory store | Done | k: `a_file_store_passes_the_conformance_suite::connector`. c: the two checkpoint tests also run `run_all`. |
| Done when: no checkpoint with `wal_autocheckpoint = 0` | Done | c: `the_store_never_checkpoints_a_wal_with_autocheckpoint_off`: `migrate`, `run_all` and 800 records of 3 KB with a replicator open. The main file stays the same byte for byte, and the WAL has more than 1000 frames. Control: `a_store_with_the_default_autocheckpoint_does_checkpoint`. |
| Concurrency (from the plan) | Done | k: the 14 tests on both kinds, for example `only_one_concurrent_writer_wins_a_version::connector`, `concurrent_batches_get_distinct_times::connector`. c: `operations_of_one_store_run_at_the_same_time`, `writes_of_one_store_wait_for_each_other`, `many_concurrent_writes_do_not_time_out`. |
| Errors (from the plan) | Done | c: `a_factory_can_refuse_a_connection`, `a_factory_panic_is_a_store_error`. |
| Docs | Done | Crate docs and the rustdoc of `with_connector` and `wait_idle` (a `no_run` doc test), README "Security", CLAUDE.md, ADR 0008, the plan. |

TDD:

- RED 1: the tests did not compile (no `with_connector`, no
  `san_mateo_sqlite::rusqlite`).
- RED 2: a naive `with_connector` that kept one factory connection failed 7
  of 11 connector tests. The control test passed, so the checkpoint test
  can see a checkpoint.
- GREEN: `Source::Connector` in `run`, and `prepare` on each connection.
  The first green run found a SQLite fact: a connection holds the WAL open
  only after its first read. The docs now tell the app.
- RED 3, after the review: 5 new tests failed (`wait_idle`, no checkpoint
  on the last close, the in-memory refusal, 200 concurrent writes, the
  pragma probe). GREEN: the `busy` guard, the writer mutex and
  `prepare_connected`.

Review: four agents, one for each angle (SQLite correctness, tests and
mutations, docs and ASD-STE100, API and semver). Findings and fixes:

| Finding | Fix |
|---|---|
| A store connection that closes last still checkpoints, for example at startup. | `SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE` and a test. |
| 29 of 200 concurrent writes timed out in SQLite. | Writes wait on an async mutex of the store. Two tests. |
| A dropped future leaves an operation that runs. The app cannot see its end. | `wait_idle` and a test. |
| A factory can give `:memory:`. | Refused, and a test. |
| A checkpoint in `migrate` or in a read was not caught. | The checkpoint test snapshots before `migrate` and runs `run_all`. |
| `foreign_keys`, `journal_mode` and `synchronous` were not tested on factory connections. | The trigger probe and the journal mode test. |
| The transaction test passed for the wrong reason. | It checks the exact error text. |
| The docs said "never checkpoints". | The docs say what the store does and what SQLite does. |
| `Debug` used `finish()`. | `finish_non_exhaustive()`. |

Mutations (a `git clone` in the scratchpad): all 15 are caught.

| Mutation | Caught by |
|---|---|
| Keep the connection (`mem::forget`) | `the_store_holds_no_connection_between_operations`, `wait_idle_waits_…` |
| No `prepare_connected` | 5 tests |
| No `foreign_keys` | `prepare_sets_…`, `the_factory_sees_the_pragmas_…` |
| No busy timeout | `prepare_sets_…`, `the_store_sets_the_busy_timeout_…` |
| No autocommit check | `prepare_refuses_…`, `a_connection_in_a_transaction_is_refused` |
| No file check | `an_in_memory_connection_is_refused` |
| No `NO_CKPT_ON_CLOSE` | `a_store_connection_that_closes_last_does_not_checkpoint` |
| `wal_autocheckpoint = 1000` in the store | `the_store_never_checkpoints_…` |
| A checkpoint in `migrate` | `the_store_never_checkpoints_…`, `a_store_connection_that_closes_last_…` |
| A checkpoint in each read | `the_store_never_checkpoints_…` |
| `journal_mode = WAL` in the store | `the_store_keeps_the_journal_mode_of_the_app` |
| `synchronous = OFF` in the store | `the_factory_sees_the_pragmas_…` |
| Reads wait on the writer mutex | `operations_of_one_store_run_at_the_same_time` |
| No writer mutex | `writes_of_one_store_wait_for_each_other` |
| No `busy` guard | `wait_idle_waits_…` |

## TDD record

Each crate and each review fix has a RED commit (failing tests), a GREEN
commit (tests pass) and, when needed, a REFACTOR commit.

| Step | RED | GREEN | REFACTOR |
|---|---|---|---|
| Core | `2e34711` | `3979988` | `3b49d83` |
| Postgres | `52a51eb` | `57565fc` | `d98c3fd` |
| Server | `c0bd454` | `7a328c0` | `50ed483` |
| Camel | `729f40c` | `83047b9` | `c51cbc5` |
| Harvest | `941a7f9` | `32d8810` | `5cae46d` |
| autumn plugin | `d4da2c3` | `85120d3` | `0646cab` |
| Connect flow hardening (security, OAuth) | `516b5b9` | `a9415d6` | |
| IP forms, lookup key, camel headers | `74bfa8a` | `fdf31c7` | |
| OAuth and provider protocol | `b0a0782`, `cd6687e` | `cbf4583`, `3995630` | |
| Refresh races | `27a962a` | `35b4843` | `8b78d45` |
| Sync scheduler | `ebf3faf` | `3fe6e0d` | |
| Records | `eba0043` | `30fb7f1` | |
| Adapters (ecosystem review) | `16f89c9` | `fd4ad8a` | |
| Runnable examples | `9c9ce53` | `c584992` | `499353c` |
| Examples review: camel key guard | `d33131e` (test first, see EX13) | `d33131e` | |
| Client vars, CC scopes | `4552902` | `011aaf2` | |
| Proxy quota and attempt bound (mutation review) | `d1dbcdb` | `94e7170` | |

## Review rounds

Agents reviewed the code from six angles. Each finding was checked in the
code. The fixes use the TDD steps above.

| Angle | Findings | Result |
|---|---|---|
| Security | 3 medium, 7 low | All fixed: host-setting end-user values, camel header overrides, gated 401 refresh, session expiry in the callback, HTML error masking, reserved OAuth params, webhook override SSRF, IP forms, lookup key on rotation, CSP `form-action` and secret forms. |
| OAuth and protocol | 1 high, 9 medium, 5 low | All fixed: coalesced 401 refresh, refresh tokens hidden, Nango scope rules, CC refresh scopes, callback metadata order, `authorization_method: header`, optional template values and client vars, verification templates and data, zero expiry, Link header commas, `error: null`, decimal `expires_in`, `ids`, `DELETE` reply; also query name case. |
| Concurrency and refresh | 3 high, 7 medium, 4 low | All fixed: lease life, fenced refresh write, tracked refresh task, `touch_connection`, paged sweep, short tokens, coalesced forced refresh, slow syncs, `last_sync_date`, record write times, sync lease, deadlock order, pause write, valid token kept, cascade deletes, cancel-safe callback. |
| Ecosystem | 1 high, 4 medium, 4 low | All fixed: harvest write retries, plugin body limit, loops at startup, harvest pause, harvest-camel note, root CSRF fix, `server_url` warning, token-like headers, empty sync key. |
| Docs and STE | 9 accuracy defects | Fixed in `0d9ef52` and later doc commits. |
| Tests and spec (mutation) | 2 bugs, spec gaps, test gaps | Bugs fixed (5xx quota rule, 11th send). Verus gate spec made exact, sequence lemma added, drift test checks constants. Missing tests added (see below). |

The examples had one more round: six reviewers (correctness, security, CI,
ecosystem, docs, tests) and one adversarial verifier for each angle. The
verifiers confirmed 53 of 62 findings (some angles found the same issue). No
finding stayed high. Commit `d33131e` fixes all 53, with two limits that
need a decision (see "Known limits").

| Angle | Real / found | Main fixes |
|---|---|---|
| Correctness | 8 / 9 | Exact failure tests with a `check failed:` prefix, handlers check the upstream status, smoke script time limits and errors, no silent empty id. |
| Security | 9 / 10 | A camel `POST` route needs the harvest idempotency key, docs say when a retry is safe, no secret in failure output, read-only CI token, local-only Postgres port. |
| CI | 8 / 9 | Manual runs update the dependencies, a clear stale-lock error, the guard checks the harvest-camel tests and the `examples` folder, the smoke script runs from any directory. |
| Ecosystem | 9 / 9 | `#[autumn_web::main]` (prod profile in a release build), `AUTUMN_ENV`, the README autumn snippet has a route. |
| Docs | 12 / 12 | README, plan, ADR and crate docs match the code. |
| Tests | 7 / 13 | Failure tests assert the POST count and the workflow error. New wrong-reply tests. |

## Mutation tests

`cargo mutants` 27.1 on the core crate (files with the main rules):

| File | Mutants | Caught | Missed | Timeout | Unviable |
|---|---|---|---|---|---|
| policy.rs (with `--skip verus_bodies_match`) | 83 | 73 | 6 | 1 | 3 |
| crypto.rs | 46 | 37 | 2 | 0 | 7 |
| template.rs | 134 | 104 | 19 | 7 | 4 |
| oauth2.rs | 82 | 74 | 5 | 0 | 3 |
| proxy.rs | 168 | 144 | 20 | 0 | 4 |
| records.rs | 52 | 39 | 3 | 0 | 10 |
| webhook.rs | 33 | 27 | 2 | 2 | 2 |

After the run, new tests pin the missed mutants that change behaviour:

- Golden values: u: `crypto::lookup_hashes_are_golden`, `records::ids_and_hashes_are_golden`. Key id rules in the same tests.
- Templates: u: `template::{not_a_path, placeholder_names, alternatives_split_only_at_the_top_level, set_path_keeps_siblings_and_replaces_scalars}`. `syntax_errors` checks each message.
- OAuth2: u: `oauth2::{authorize_url_joins_the_query_once, an_object_error_in_a_200_reply_fails_with_its_code, an_empty_alternate_token_fails}`.
- Webhooks: u: `webhook::a_429_is_retried_but_a_3xx_is_not`.
- Proxy: u: `proxy::{classes, ssrf_rules, override_host_rules}` (wildcard host, CGNAT and 198.18/15 edges, public neighbours, error kinds). `core/t/proxy.rs::{a_5xx_with_no_quota_left_is_not_a_rate_limit, a_refresh_send_counts_toward_the_hard_limit}` (these two found bugs) and the page status check.
- Policy: u: `policy::{constants_match_the_plan, expiry_at_a_real_time, the_drift_check_sees_changes}`.
- Service rules: `core/t/connections.rs::{the_refresh_cooldown_is_30_seconds, failures_count_once_for_each_utc_day, the_default_refresh_buffer_is_15_minutes, the_provider_buffer_replaces_the_default, the_background_loop_purges_expired_sessions}`, `core/t/auth_flows.rs::import_checks_the_webhook_url`. `core/t/hardening.rs` checks exact error kinds.

Each new test was run with its mutant applied by hand in a scratch clone. Each one failed.

The other missed mutants give the same result (for example a bound on both
sides of an equal value), change only speed, or touch `Debug` and log text.

## Mutation tests of the examples

Each mutation ran in a `git clone` in the scratchpad. 12 of 12 make a test
or a CI step fail.

| Id | Mutation | Fails |
|---|---|---|
| M1 | embedded: the first token lives 1 h, so no refresh | `the_app_connects_refreshes_and_proxies` |
| M2 | embedded: the handler ignores the upstream status | `an_upstream_error_gives_a_502` |
| M3 | autumn_app: the route ignores the upstream status | `an_upstream_error_gives_a_502` |
| M4 | autumn.toml: a renamed config key | `the_app_route_proxies_with_the_plugin` |
| M5 | autumn.toml: no CSRF exemption | the smoke script (prod boot) |
| M6 | harvest_workflow: the key is not forwarded | `a_post_retry_sends_one_idempotency_key` |
| M7 | harvest_workflow: activities on the queue `default` | `a_post_retry_sends_one_idempotency_key` (run timeout) |
| M8 | harvest_camel: no key guard | `a_create_without_a_key_sends_no_post` |
| M9 | harvest_camel: the key is not copied upstream | `a_create_retry_sends_one_key_and_a_404_is_not_retried` |
| M10 | README: no row for `embedded` | `each_example_has_a_test_a_ci_step_and_a_readme_row` |
| M11 | harvest_workflow target: no `test = true` | `each_example_has_a_test_a_ci_step_and_a_readme_row` |
| M12 | README: a broken Rust snippet | the README doc test |

## Known limits

- The SSRF check reads IP literals. It does not resolve DNS names. Use a
  network policy for names that resolve to private addresses.
- The host check compares the last two host labels. A catalog URL such as
  `https://${x}.co.uk` passes. Catalog URLs must use a full domain.
- The `harvest_camel` example uses harvest-camel 0.7 (camel 0.72,
  autumn-harvest 0.12). To move it, change the version and run
  `cargo update --manifest-path examples/harvest-camel/Cargo.toml -p
  harvest-camel`.
- A crashed process holds the refresh lease of its connections for up to
  120 s. Reads with a valid token do not wait for it.
- `san-mateo-camel` cannot stop a camel redelivery policy of the route. The
  rule for a non-idempotent call applies only to the harvest-camel retry.

Closed limits (approved 2026-12-06):

- The harvest workflows had the queue `default` for their activities. Now
  `SyncLoopInput::activity_queue` and `RefreshSweepInput::activity_queue`
  select `default` (the default, as before), the workflow queue or a named
  queue. `harvest/t/workflows.rs`:
  `the_sync_loop_keeps_the_default_queue_when_no_queue_is_set`,
  `the_sync_loop_can_send_activities_to_its_own_queue`,
  `the_sync_loop_can_send_activities_to_a_named_queue`,
  `the_refresh_sweep_queue_is_configurable`,
  `an_empty_queue_name_fails_with_no_run`.
- `san-mateo-camel` had no method rule for the harvest-camel retry. Now a
  non-idempotent call with no idempotency key gives a non-retryable `Config`
  error after a 5xx, 408, 425 or a network error. A key, `retryOn` with the
  status, or `retryNonIdempotent=true` keeps the error retryable. This is a
  change: a route that relied on the retry with no key must opt in.
  `camel/t/route.rs`:
  `a_failed_post_with_no_idempotency_key_is_not_retried_by_harvest`,
  `a_failed_post_stays_retryable_with_a_key_or_an_opt_in`.
