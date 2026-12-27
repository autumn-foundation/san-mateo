# ADR 0060: Agent access of a person

- Status: Accepted
- Date: 2026-12-27

## Context

The reads of a grant start from one grant: its fit, its tree, its runway.
A person thinks the other way: "which agents can reach my accounts, and how
do I stop them?" An app often makes a grant for each task, and an agent
narrows its grant for its sub-agents. Thus one person can have many grants,
and most of them are expired.

An app that builds a page for this question must list all grants of the
environment, filter by person, walk each chain, and join the integrations.
The stop has a trap. An app revokes the grants that are live. But an agent
that signed in to `/grant/mcp` and sleeps has only an expired grant, and a
refresh token that still works. It wakes, refreshes, and gets a new grant.

San Mateo already has the correct stop: a security event of the identity
provider (ADR 0044) ends each grant and each sign-in of a person. Only the
identity provider can start it.

## Decision

- `GET /grants/access?end_user_id=...` and `SanMateo::agent_access` give the
  live grants of one end user, and for each integration `read` or `write`
  and the ids of the grants that list it.
- A grant is live when the grant proxy still serves it: its full chain is
  not revoked, not expired and not exhausted (the standing of ADR 0039).
- `write` means that a grant can send a call that changes something. A write
  grant whose method list has only reads, and that names no tool, is `read`.
- `POST /grants/revoke` with `{"end_user_id": "..."}` and
  `SanMateo::revoke_agent_access` stop each agent of the person. They run the
  revocation of ADR 0044, so a sleeping sign-in ends too. `ended` counts the
  grants that were live.
- The events of the transmitter have the reason of an owner revocation and
  name the person.
- The scope of the read is `environment:grants:list`. The reply has only
  facts that `GET /grants` gives. It does not tell if the person has a
  connection: that needs `environment:connections:list`. The scope of the
  stop is `environment:grants:delete`. A grant token gets 401 on both.
- Both routes take the person by name only. A missing, empty, repeated or
  unknown field gives 400 and stops nothing.
- No new `Store` method and no migration.

`verus/policy.rs` has `agent_access`, which joins the grants, and two
lemmas:

- `lemma_agents_access_covers_each_grant`: the class is at least the class
  of each live grant.
- `lemma_no_agent_does_more_than_the_access_says`: when the class is
  `read`, each grant refuses each write. When no live grant lists the
  integration, each grant refuses each call.

## Consequences

- An app can show an "agents with access to your accounts" page with one
  read, and a "stop all agents" button with one call.
- The access does not show a sleeping sign-in. The page can keep the button
  also when the list is empty.
- `write` can say more than an agent can do: a path rule, a rate window, an
  approval and the call policy hook can still refuse a call. It never says
  less.
- The stop ends what exists. It does not block the person: the app can make
  a new grant, and an agent can sign in again when the person approves.
- A grant or a sign-in refresh that runs at the same time as the stop can
  give a grant after the stop read the list. Read the access after the stop,
  and stop again when it is not empty.
- An action that already started runs to its end.

## Alternatives

- A filter on `GET /grants`. Rejected: the app must still walk each chain,
  and the stop keeps its trap.
- `/end-users/{id}/...`. Rejected: an end user id is any text, also with a
  `/`, and San Mateo has no end user resource.
- A stop for one integration only. Rejected for now: a grant with two
  integrations needs a narrowing in place, and a grant never changes. Delete
  the connection to stop each agent on one integration.
- A count of the sleeping sign-ins. Rejected for now: it needs a new `Store`
  method and a migration. The stop does not need it.
