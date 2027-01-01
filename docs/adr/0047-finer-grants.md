# ADR 0047: Finer grants

- Status: Accepted
- Date: 2026-12-20

## Context

A grant lists integrations, each with an access class (`write: false`
allows `GET`, `HEAD` and `OPTIONS`), a call limit and an expiry. An
agent with a write grant on GitHub can call each GitHub route as the end
user: delete a repository as well as comment on an issue. A grant cannot
name the tools (actions) that an agent may call, so an agent with a grant
calls no tool at all. A grant cannot pace an agent: a burst of calls uses
the whole budget in a second.

The MCP authorization critique and each policy product (Arcade hooks,
AgentCore Cedar, attenuating agent tokens, RFC 9396 rich authorization
requests) name per-call rules as the open problem. San Mateo leads on
proved narrowing. That lead is worth more over a richer set of rules.

## Decision

Each integration of a grant can carry four finer rules. Each rule only
takes calls away.

- `methods`: the HTTP methods that the proxy allows, from `GET`, `HEAD`,
  `OPTIONS`, `POST`, `PUT`, `PATCH` and `DELETE`. A read grant can name
  only the read methods. `None`: each method that `write` allows,
  including a method that a list cannot name.
- `paths`: path patterns, for example `/repos/acme/*/issues/**`. A `*`
  segment matches one segment. A last `**` matches the rest of the path,
  empty or not. A literal segment matches the same text. `None`: each
  path.
- `tools`: the tools that `POST /grant/tools/{key}/{name}` can call.
  `None`: no tool, so a grant from before this change calls no tool.
- `rate`: at most `calls` calls in `window_ms` milliseconds, beside
  `max_uses`. A window starts at the first call after the last window
  ended. Each integration of a grant has its own window.

### The checks

For each grant of the chain, root first, the proxy takes the first
refusal of: `grant_check`, then `grant_detail_check` (method and path)
or `tool_check`, then `purpose_check`, then the rate window. Four new
verdicts: `GRANT_METHOD` (403 `grant_method`), `GRANT_PATH` (403
`grant_path`), `GRANT_TOOL` (403 `grant_tool`) and `GRANT_RATE_LIMITED`
(429 `grant_rate_limited`).

- The path of a call matches a pattern only in its plain form. A dot
  segment, a percent-encoded dot, slash or backslash, a backslash, a
  `#`, a control character or an empty segment before the last one
  matches no pattern. A URL parser can turn each of these into a path
  that no pattern allowed, for example `/repos/acme/%2e%2e/admin`.
- A servlet server such as Apache Tomcat cuts the path parameters
  (`;name=value`) of each segment before it resolves the dot segments. It
  serves `/repos/acme/..;/admin` as `/repos/admin`, and `/repos/;/acme` as
  `/repos/acme`. A URL parser changes neither. So a dot segment or an empty
  segment with path parameters matches no pattern. The proxy refuses the
  dot segment with `GRANT_PATH` also with no path list, because the policy
  hook, the approval request and the call log would see another path than
  the provider serves. Path parameters on a segment with a name
  (`/repos;v=1`) stay permitted.
- Some providers run the method that the call names in a header or a
  query parameter, not the method of the request: `X-HTTP-Method-Override`
  (Google APIs), `X-HTTP-Method` (OData), `_HttpMethod` (Salesforce) and
  `_method` (WordPress, also on a `GET`). The rules, the policy hook, the
  approval request and the call log see the method of the request only. So
  the proxy refuses a grant call where such a name asks for another method
  with `GRANT_METHOD`, with or without a method list. The proxy does not
  strip the name: the provider would then run a call that the agent did
  not ask for. The proxy does not read the body, so a provider that takes
  a method from the body needs a path rule or a tool in place of a method
  rule. An AWS `Action` in the query of a `GET` has the same rule (ADR
  0065).
- A tool call counts as a call that can change something, so a read
  grant never calls a tool, and the proof that a read grant never writes
  still holds. The calls that the action makes run as the connection, as
  the actions of `POST /connections/{id}/tools/{name}/calls` do. The
  grant decides whether the action runs, not what it sends.
- Each send charges the rate window of each grant of the chain, a retry
  too. The store moves the window in the transaction that charges the
  grant, under the lock of the grant row, and calls
  `policy::rate_window_charge` to decide. A new table,
  `sm_grant_windows`, holds one row for each grant and integration with
  a window. `Store::charge_grants` now takes a `GrantCharge` for each
  grant, and `Store::list_grant_windows` reads the windows.
- A call reads the time before it has the lock, and the clocks of two
  servers differ. So a charge can be older than the start of the window
  that it finds. Such a call was overtaken: it counts in that window, and
  does not open the window again (issue 196). The proxy reads the time for
  the charge after the policy hook, so the wait for the hook does not make
  the call old. A charge that is older than the start by more than one
  window and more than 60 seconds (`RATE_CLOCK_SLACK_MS`) starts a new
  window: the clock went back. After a smaller step back, the window ends
  later by the size of the step.

### Narrowing

A rule that a narrowing request omits keeps the rule of the parent. The
child gets the methods that both allow, and only the read methods of
those when it has no write access (`grant_narrow_methods`), each asked
pattern that a pattern of the parent covers (`path_glob_covers`), the
tools that both name, and the fewer calls in the longer window. The
proxy checks each grant of the chain at each call, so the rules of the
parent bind the child whatever the child stores.

### RFC 9396

A grant reads and writes its integrations as RFC 9396
`authorization_details`, each of type `san_mateo_integration`:
`identifier` is the integration key, `privileges` holds `read` and
`write`, `actions` holds the methods, and `paths`, `tools` and `rate`
are the rules. `POST /grants` and `POST /grants/narrow` take
`integrations` or `authorization_details`. Each grant reply has both.
An ID-JAG can carry an `authorization_details` claim, which narrows the
grant after its `scope` claim. A token reply for a grant token has
`authorization_details`.

### The fit

The fit (ADR 0038) now suggests a method list for a grant that has one:
the methods of the allowed proxy calls, of those that the grant allows
(`grant_fit_methods`). A grant with no method list keeps none. Else the
fit would call nearly each grant too wide, because few agents use each
method. It suggests the tools of the allowed tool calls. It keeps the
paths and the rate window.

### What the Verus spec proves

- `grant_detail_check`: an allowed call has its method bit in the mask
  and a matched path.
- `lemma_narrowed_methods_never_widen`, `lemma_read_methods_never_write`,
  `lemma_narrowed_read_never_writes`: a narrowed mask allows no method
  that the parent refuses, a read mask allows no method that writes, and
  the narrowed mask of a read integration is a read mask.
- `path_glob_matches` and `path_glob_covers` equal their recursive specs.
  `lemma_glob_cover_is_sound`: when a pattern covers another, it matches
  each path that the other matches. `lemma_narrowed_paths_never_widen`
  lifts that to pattern lists.
- `lemma_narrowed_tools_never_widen`: a narrowed tool list names only
  tools that the parent names.
- `rate_window_charge`: a refusal changes nothing, an allowed call never
  takes a window past `calls`, and an allowed call in a running window
  adds exactly one use. An overtaken call never opens the window again.
  `lemma_window_never_overfills`: the bound is an invariant.
- `grant_fit_methods`: the fit keeps the method of each counted call and
  adds no method.

## Consequences

- An owner can give an agent `POST /repos/acme/web/issues/*/comments`
  and nothing else of GitHub, or one tool, or ten calls a minute.
- A grant row from before this change keeps its meaning: each new field
  is absent, and an absent rule adds no rule.
- `GrantIntegration` refuses an unknown field, so a typo such as
  `method` gives 400 instead of a wider grant.
- `Store::charge_grants` changes its signature. A store outside this
  repository must take `GrantCharge` and add `list_grant_windows`.
- A fixed window lets up to twice `calls` through around the end of a
  window. A sliding window needs a row for each call. The fixed window is
  one row, and the chain of a child can add a tighter window.
- A copy source header (`x-amz-copy-source` and the same headers of Google
  Cloud Storage and Azure) names a second path. A grant with a path list
  refuses such a call with `grant_path` (ADR 0065).
- The method list has no way to name a method outside the seven. Such a
  call needs a grant with no method list.

## Alternatives

- Path rules as regular expressions. Rejected: the cover of one regular
  expression by another is hard to decide, so narrowing could not be
  proved.
- Rate windows counted from the call log. Rejected: the log is written
  after the upstream call and outside the charge, so concurrent calls
  could pass the window.
- An MCP sign-in `authorization_details` request parameter. Not in this
  change: the authorization request row has no field for it. The token
  reply already carries the details of the approved grant.
