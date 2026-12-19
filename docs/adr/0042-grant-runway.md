# ADR 0042: Grant runway

- Status: Accepted
- Date: 2026-12-19

## Context

A grant stops in two ways: at the first expiry of its chain, or when a
grant of its chain has no calls left. The grant proxy charges each call
to each grant of the chain (ADR 0014), so the children of a grant share
its calls (ADR 0039). A sibling can use up the calls of a parent, and a
sub-agent then gets `grant_exhausted` before its own limit.

The tree (ADR 0039, ADR 0041) shows the calls left now. It does not tell
when they run out. An agent that has a long task, and the owner that
gave it the grant, ask one question: "Does this grant last until the
work is done?" Today each of them must read the call log, count the
calls of each grant below, and do the division. Nobody does that, so the
first sign is a refusal in the middle of the work.

## Decision

The runway of a grant: the time when the grant proxy starts to refuse
its calls.

- `GET /grants/{id}/runway` (scope `environment:grants:read`) for the
  owner, and `GET /grant/runway` with the grant token for the holder.
  The query takes `window_ms` (default one hour, from one minute to
  seven days) and, on the holder route, `grant_id`. Another query
  parameter gives 400.
- For each grant of the chain, root first, the runway counts the allowed
  calls in the window of the grant and of each grant below it. These are
  the calls that the proxy charged to it. `span_ms` is the part of the
  window in which the grant existed, so a young grant does not look slow.
- `policy::grant_runway_ms(left, calls, span_ms)` gives the time until
  the calls run out at that rate. `0` when no call is left. `u64::MAX`
  when there is no limit or no call. A forecast that ends is at most
  `u64::MAX - 1`, so it never reads as no end.
- `ends_at` is the earliest of each `runs_out_at` and each expiry of the
  chain. `ends_by` is `calls` or `expiry`, and `limit_grant_id` names the
  grant. A chain that does not stand now has `ends_by` `ended`,
  `ends_at` now, and `standing` gives the reason (`revoked`, `expired`
  or `exhausted`).
- The holder reaches its own grant and each grant below it: the reach
  of the release (`policy::grant_release_reaches`, ADR 0040). A grant
  out of reach and an unknown id give the same 404 `unknown_grant`. The
  chain shows no id of a grant above the holder: `grant_id` is null, and
  `limit_grant_id` is null when such a grant stops the grant first.
- The grant MCP server has a `grant_runway` tool. It calls
  `GET /grant/runway` with the grant token of the caller. Only a parsed
  grant id and a whole number go into the query.
- The read writes nothing and holds no token. No `Store` change: it uses
  `list_grants` and `list_grant_calls`. No config switch: the routes
  are new and give no right.

### What the Verus spec proves

`verus/policy.rs` has `spec_runway` and four lemmas:

- `lemma_runway_never_overstates`: `runway * calls <= left * span`. At the
  window rate, the forecast never gives more time than the calls left
  buy.
- `lemma_runway_monotonic_in_calls_left`: more calls left never give an
  earlier end.
- `lemma_runway_faster_rate_never_later`: more calls in the same window
  never give a later end.
- `lemma_runway_no_limit_never_ends`: a grant with no limit never runs
  out of calls.

## Consequences

- An agent can pace itself, or ask for a new grant before the old one
  stops. An owner sees which grant will stop a team of sub-agents, and
  when.
- The runway is a forecast from the past window. A burst of calls ends
  the grant earlier. The proxy decides again at each call.
- A retry of the proxy uses a call (CHANGELOG, Security) but has no call
  log entry of its own. Many retries make the forecast late.
- The runway reads at most `MAX_GRANT_CALLS` newest entries of each call
  log, like the fit (ADR 0038). `complete` is false when a call log has
  more entries in the window. The rate is then too low.
- The holder sees the calls left, the call count and the expiry of each
  grant above it. These stop its own grant. It already sees the fewest
  calls left of its chain (`POST /grant/check`) and the
  `effective_calls_left` of the tree, and two reads of them give the same
  rate. It sees no id, name or integration of those grants.

## Alternatives

- Forecast from `uses / (now - created_at)`. Rejected: an agent that
  starts slow and then speeds up looks safe until it stops.
- A webhook when the runway is short. Rejected for now: it needs a
  scheduler and a new event type. The read comes first; a later change
  can add the webhook with data on the need.
