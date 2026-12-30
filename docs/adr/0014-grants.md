# ADR 0014: Grants for agents

- Status: Accepted
- Date: 2026-12-06

## Context

An agent acts for an end user. It must call the provider APIs of that end
user. It must not call the APIs of another end user. It must not hold a
provider credential or the secret key of the environment.

The secret key opens every connection of the environment. A scoped API key
(`environment:proxy`) still opens every connection. Two products that use
San Mateo built the missing part by hand:

- zerg links each agent role to integrations, each read or write. It
  proves in Verus that an agent reaches only the connections of its owner.
  It sends each call through its own proxy route and keeps an append-only
  log with the verdict of each call.
- littleguy runs agents on remote machines. It fakes an API-key provider
  to reach the proxy of zerg.

## Decision

San Mateo has grants as a native model. The Nango-compatible routes stay
as they are.

- A root grant names one end user, a list of integrations with an access
  class each, an expiry and an optional call budget. The backend creates
  it with the secret key or an API key with `environment:grants:create`.
- The access class is set by the HTTP method. A read grant allows `GET`,
  `HEAD` and `OPTIONS` only.
- The agent holds a grant token. The store keeps only its lookup hash.
  The token opens only `POST /grants/narrow` and
  `/grant/proxy/{integration}/{path}`.
- A grant holder can narrow its grant into a child. The child cannot
  widen any limit. The proxy checks every grant of the chain at each call
  and charges each one call in one transaction.
- The proxy uses the newest connection of the end user that is not
  exhausted. It drops `Base-Url-Override`, so the grant holder cannot pick
  the host.
- A missing connection and another end user give the same reply.
- Each call, allowed or refused, goes into an append-only call log with
  its verdict.

`policy::grant_check` decides each call. `policy::grant_narrow_limits`
computes the limits of a child. Both are in `verus/policy.rs` with these
proofs:

- a grant never allows a call to another end user;
- a missing integration, a revoked grant, an expired grant and an
  exhausted grant refuse each call;
- a read grant never allows a write;
- expiry and exhaustion are final;
- narrowing never widens a grant;
- a chain allows a call only when its root allows it, and a revoked
  ancestor stops the chain.

## Consequences

- An agent can work with a token that is worth little when it leaks: one
  end user, a short life, a budget, and a revocation that stops each child.
- The grant proxy charges a call before it goes out. A call that fails
  upstream still uses one call of the budget.
- Each retry is a send, so the proxy charges it too, before it goes out.
  Without this, the `Retries` and `Retry-On` headers of the grant holder
  made one call of the budget into up to 10 writes. The send after a token
  refresh is not charged: the provider refused the first send with a 401.
- The end of a grant stops the call that is in progress. The proxy obeys a
  `Retry-After` of up to 60 seconds before each of up to 9 retries, so
  without this check a write went out minutes after the grant expired. A
  retry whose wait ends after the expiry is not sent and not charged.
  Before each send after the first one, the proxy reads the chain again,
  and a revoked grant sends nothing more. The agent gets the last reply.
  When the grant expires before the first send, the call is refused as
  `grant_expired`. A revocation between the admission and the first send
  does not stop that send: a check there costs a store read for each call.
- A client that hangs up stops its proxy call, and the call still has its
  log entry (issue 190). The server drops a request when its client hangs
  up, so without more an agent could write and keep the call out of the
  log. A tracked task does the checks and the charge. Then the request
  sends the call, and the task waits for its end and writes the entry. The
  task is the one writer, so each call has one entry. A hang-up now means:
  - The call to the provider stops and no retry goes out. The entry has the
    verdict `allow` and no status: nobody saw the final reply. The provider
    possibly did the call. A call that failed on the network has the same
    entry.
  - A hang-up during the checks does not stop them. The entry has their
    verdict. An allowed call is charged, and can use an approval, but it
    does not go out.
  - A tool call runs to its end, and its entry has the result. A tool is
    code of the app: a stop between two of its writes would leave half a
    change. So a tool can call the provider after its client left.
  - A process that stops with no shutdown, for example on SIGKILL, still
    loses the entries of the calls in progress. Then `uses` is higher than
    the number of entries.

  Two other designs are possible. A task that also sends the call gives the
  entry the real status, but each call stays open at the provider after its
  client left. An entry before the send survives SIGKILL, but it cost 29 %
  to 35 % of the proxy throughput.
- A child grant does not store the integrations of its chain again. The
  proxy reads the chain at each call. `MAX_GRANT_DEPTH` (8) bounds that
  read.
- A remote client and an MCP endpoint for grants come next. They use the
  same routes.
