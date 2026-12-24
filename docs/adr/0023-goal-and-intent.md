# ADR 0023: Goal and intent in the grant call log

- Status: Accepted
- Date: 2026-12-08

## Context

The grant call log (ADR 0014) records what an agent did: the grant, the
integration, the method, the path, the status and the verdict. It does not
record why. A reviewer of the log sees `POST /v3/notes` but not the task of
the person or the reason of the agent for this call.

Nango now asks an agent for two short texts on each tool call: the goal of
the user (the task, in the words of the user) and the intent of the agent
(the reason for this one call). It logs them with the call. The roadmap
(Phase 3, theme 5) asks for the same record, and for it in the OCSF export
(ADR 0022).

## Decision

- **Two texts on each grant call.** `goal` is the task that the user asked
  for. `intent` is the reason for this call. Each is optional by default.
  A goal has at most 500 characters and an intent at most 255. Text with a
  control character is refused, so a line break cannot fake a log line.
  Blank text is no text.
- **How they arrive.** The Rust API has `ProxyRequest::purpose`
  (`CallPurpose`). Over HTTP, `/grant/proxy` reads the headers
  `San-Mateo-Goal` and `San-Mateo-Intent`. Each value is percent-encoded
  UTF-8, so a header can carry any language. `RemoteClient` encodes them.
  The `proxy` tool of `/grant/mcp` has the arguments `goal` and `intent`.
  The headers never go to the provider: only the `San-Mateo-Proxy-`
  headers go upstream.
- **A grant can require them.** A grant with `require_purpose` refuses a
  call that has no goal or no intent, with the new verdict
  `GRANT_NO_PURPOSE` (`grant_no_purpose`, status 400). The proxy checks
  each grant of the chain, so a child of such a grant requires them too.
  A narrowed grant also shows the flag: `policy::grant_narrow_purpose`
  keeps it on. A refused call is in the log, as each refused call is.
- **A call that San Mateo cannot read is in the log.** ADR 0014 says that
  each refused call is in the log. A bad goal or intent, a bad `Retries` or
  `Retry-On` header, a tool body that is not valid and a body that is too
  large are refused before the grant check. The reply stays as it was
  (400 `invalid_body`, or 413). The log gets an entry with the verdict
  `GRANT_INVALID_REQUEST` (`invalid_request`), for `/grant/proxy`,
  `/grant/tools`, the grant MCP tools and the Rust API. The entry keeps a
  valid text and drops a bad one, so a line break still cannot fake a log
  line. It has no connection, because San Mateo did not look for one. No
  grant is charged. These refusals write no entry: a request with no valid
  grant token or DPoP proof, because no holder is known; `POST
  /grant/check`, because it is not a call; and MCP arguments that do not
  fit the tool schema, because they make no call.
- **Stored with the call.** The call log has the new columns `goal` and
  `intent`. `GET /grants/{id}/calls` returns them.
- **In the OCSF export.** An event has `api.request.data.goal` and
  `api.request.data.intent` when the call has them.

## Proofs

`policy::purpose_check` and `policy::grant_narrow_purpose` have Verus
mirrors.

- A grant that requires a purpose never allows a call with no goal or no
  intent.
- A grant that does not require a purpose never refuses a call for it.
- An `invalid_request` call is never an OCSF Success.
- A narrowed grant of a grant that requires a purpose requires it too.

## Consequences

- The texts are untrusted. They come from the agent and can be wrong. The
  log records what the agent said, not what is true. Code that reads them
  treats them as data, never as instructions.
- The texts can hold personal data. The tool description asks the agent to
  leave out names, emails and ids. San Mateo does not redact them. An
  operator who exports the log must handle them as personal data.
- A grant from an MCP sign-in can require a purpose too (ADR 0018). The
  app sets `require_purpose` in the `grant` approval. A refresh makes each
  new grant from the stored approval, so the rule stays for the whole
  sign-in. A trusted issuer sets `require_purpose` in its settings
  (ADR 0021), and each grant of its ID-JAGs takes it. The default is
  `false` in both places, so a stored approval keeps its old behaviour.
- `ProxyRequest` has the new field `purpose`. `GrantRow` and
  `GrantSpec` have `require_purpose`, `NarrowSpec` has it too, and
  `GrantCallRow` has `goal` and `intent`. Code that builds them with a
  struct literal must set them. The database stores add the migration
  `20261208162600_grant_call_purpose`.
