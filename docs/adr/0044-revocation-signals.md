# ADR 0044: Revocation signals (SSF receiver and transmitter)

- Status: Accepted
- Date: 2026-12-20

## Context

A grant (ADR 0014) lives until it expires, uses its last call, or the
owner or its holder revokes it (ADR 0040). The identity provider of a
company does not take part. Thus:

- An employee leaves, or security ends the sessions of a stolen account.
  The identity provider ends the session of the person at once. The
  grants that agents hold for that person live on until they expire, for
  up to 366 days.
- An ID-JAG (ADR 0021) comes from the session of the person. San Mateo
  then knows nothing more of that session.
- An MCP sign-in of a grant (ADR 0018) refreshes to a new grant. When the
  owner revoked the current grant, the client refreshed and got a new
  one. The revocation did not end the sign-in.

The OpenID Shared Signals Framework (SSF 1.0) is final, with CAEP 1.0 and
RISC 1.0. An identity provider (Okta, Microsoft Entra, Google) pushes a
Security Event Token (RFC 8417) to each receiver when a session, a
credential or an account changes. The push is an HTTP `POST` of one
signed JWT (RFC 8935).

## Decision

### Receiver

`POST /ssf/{env}/push` takes one SET with the media type
`application/secevent+jwt`. The route needs no API key. The signature of
a trusted transmitter is the authentication.

An environment lists its transmitters (`EnvironmentConfig::signal_issuers`,
`[[san_mateo.signal_issuer]]` in TOML). Each one has:

- `issuer`: the exact `iss` of its SETs.
- `jwks` or `jwks_uri`: its keys. San Mateo fetches a `jwks_uri` as it
  fetches the keys of an ID-JAG issuer: with the SSRF checks, a cache of
  5 minutes, and a fetch again for an unknown `kid`.
- `audience`: the `aud` of its SETs. Default: the push URL.
- `subject`: the subject format (RFC 9493) that names an end user:
  `iss_sub` (default), `email` or `opaque`. An `iss_sub` subject must have
  the `iss` of `subject_issuer`, by default `issuer`.
- `end_user_prefix`: the text before the end user id. Use the prefix of
  the ID-JAG issuer of the same identity provider, so that both name the
  same end user.
- `authorization`: an optional `Authorization` header that each push must
  have. SSF lets the receiver give it to the transmitter in the stream
  configuration. The TOML names the variable that holds it
  (`authorization_env`).

### Checks

`policy::set_check` decides each SET, in this order:

1. Trusted: the issuer is listed, the `typ` is `secevent+jwt`, the
   algorithm is RS256 or ES256, and the signature is good.
2. The audience is the audience of the transmitter.
3. Well formed: a `jti`, an `iat`, one event or more, each a JSON object,
   no `sub` and no `exp` (SSF 1.0 section 4.1).
4. The `iat` is at most 60 seconds after `now`.
5. The SET is younger than one day. A SET has no `exp`, so the age limit
   bounds the replay window.

The Verus spec proves that an accept needs each condition
(`lemma_set_denies_by_default`), that a SET too old at one time is too old
at each later time (`lemma_set_age_is_final`), and that an accepted SET is
inside its replay window (`lemma_set_accept_is_in_the_window`). The store
keeps each used `jti` until `iat` plus one day (`use_assertion`, as for
ID-JAGs). A replay inside the window finds the `jti`. A replay after it is
too old.

A refusal is the error object of RFC 8935 section 2.3:
`{"err": ..., "description": ...}` with 400. The codes are
`invalid_request`, `invalid_key`, `invalid_issuer` and
`invalid_audience`. A wrong `Authorization` header gives 401
`authentication_failed`. An environment with no transmitter gives 404.

### Events

These events revoke:

- CAEP `session-revoked`.
- CAEP `credential-change` with `change_type` `revoke` or `delete`. A
  `create` or an `update` does not end a session.
- RISC `account-disabled`, `account-purged`, `credential-compromise` and
  `sessions-revoked`. The last is the older name of `session-revoked`.

A SET can hold more than one event (RFC 8417). SSF 1.0 section 4.2.1
permits it for alternative URIs of one event type. A SET revokes when any
of its events revokes. The other events and the order do not matter. San
Mateo does not refuse such a SET, because a refusal leaves the grants
live.

The subject is `sub_id`. A CAEP or RISC event of an older transmitter has
it in the event as `subject`. A `complex` subject names the person in its
`user` member. An `aliases` subject names the person in one of its
identifiers. A revoking event whose subject names no end user gives 400,
so that the operator of the transmitter sees it. With no `sub_id`, the
revoking events of a SET must name one end user. A revoking event that
names no end user takes the name from the others. Two different end users
give 400, because the events of a SET are about one subject.

One event is an exception: a CAEP `session-revoked` whose `complex`
subject has a `session` and no `user`. It ends one session of the
transmitter, and no grant of this environment is that session. It gets 202
and changes nothing. A San Mateo transmitter sends it (see below).

A revoking event revokes each grant of the end user that is live when the
SET arrives: not revoked and not expired. A grant narrowed from one of
them has the same end user, so it ends too. San Mateo does not compare
the grant with `event_timestamp`. A grant that the person got between the
event and its delivery ends too. That errs on the safe side, and a push
arrives in seconds.

It also marks each expired root grant of the end user as revoked. Such a
grant allows no call, but it can be the current grant of an MCP sign-in:
an agent that sleeps longer than its access token has only the refresh
token. Without the mark, the next refresh gives a new grant, up to 366
days after the event. An expired grant does not count as revoked by the
SET, and the transmitter sends no event for it.

A SET with only the SSF verification event or other event types, and a
replay, get 202 and change nothing (SSF 1.0 section 4.2.3).

### MCP sign-in

A refresh of a grant sign-in now checks the current grant. When someone
else revoked it (the owner, the holder with `POST /grant/release`, or a
security event), the refresh revokes the sign-in and gives
`invalid_grant`. A refresh revokes the grant that it replaces only after
this check. Before this change a revocation by the owner did not end the
sign-in.

### Transmitter

An environment can also send SETs (`EnvironmentConfig::signal_transmitter`,
`[san_mateo.signal_transmitter]`). A downstream service that took a grant
id or a connection from San Mateo can then drop what it cached. The
transmitter has:

- `signing_key`: an RS256 private key as PEM, 2048 to 8192 bits. The TOML
  names its variable (`signing_key_env`). RS256 is the one algorithm that
  `sig` signs on both backends, so a Worker transmits too.
- `key_id`: the `kid` of the key.
- `streams`: each with an `https` `endpoint_url`, an `audience` (default
  the endpoint), an optional `Authorization` header, and an optional list
  of event types.

The issuer is `<server_url>/ssf/<env>`. `GET /ssf/{env}/jwks.json` gives
the public key. `GET /.well-known/ssf-configuration/ssf/{env}` gives the
SSF metadata: `spec_version` `1_0`, push delivery only, and
`default_subjects` `ALL`.

These changes give a SET:

| Change | Event | `initiating_entity` |
|---|---|---|
| The owner revokes a grant | CAEP `session-revoked` | `admin` |
| The holder releases a grant (ADR 0040) | CAEP `session-revoked` | `user` |
| A security event revokes a grant | CAEP `session-revoked` | `policy` |
| A charge uses the last call of a grant | CAEP `session-revoked` | `policy` |
| The owner deletes a connection | CAEP `credential-change`, `change_type` `delete` | `admin` |

The subject of a grant event is `complex`: `session` is the grant id, as
`opaque`. A revocation of the owner also has `user`, the end user, as
`opaque`. The other three have no `user`. A receiver ends each grant of the
`user` that an event names, as it must for an identity provider. Thus an
event with a `user` ends more than one grant:

- A holder causes a release and a last call. With a `user`, a sub-agent
  could end the grants of the other agents of the person in the receiver.
  With SETs in both directions, it could also end the grant above it. A
  holder does not reach those grants (ADR 0040).
- A signal causes the third event. With a `user`, two environments that
  send to each other return each signal, and one revocation of the owner
  ends each grant of the person in both.

A receiver that keeps the grant id drops it by `session`. A receiver that
must act on the events of the identity provider needs its own stream from
that identity provider: San Mateo does not relay the person. (#151)

A revoked or exhausted grant also
gives one event for each grant below it that was live in itself, because
the grant proxy now refuses those too. The events of one change share one
`txn`. The subject of a connection event has `user` (when the connection
has an end user) and `application`, the integration. An expiry gives no
SET: the receiver knows `expires_at`.

Each SET has `iss`, `aud`, `iat`, `jti`, `txn`, `sub_id` and one event,
and no `sub` and no `exp` (SSF 1.0 section 4.1). San Mateo signs it in the
request and pushes it in the background, through the SSRF checks of the
proxy. A 429, a 5xx or a network error gets up to 3 retries with backoff.
Delivery is at least once. A receiver drops a second `jti`.

A SET of one San Mateo environment is a valid SET for the receiver of
another: the tests push one into a receiver that trusts the published key
set, with the `opaque` subject format, and it revokes the grant of the
same end user there. `tests/signal_release_reach.rs` connects two
environments in both directions, and checks that a holder ends no other
grant and that an owner revocation does not come back.

## Not in this ADR

- A sign-in for `/mcp` is an API key. It has no end user, so a security
  event does not end it. A grant sign-in and each grant of an ID-JAG for
  `/grant/mcp` have one.
- Connections stay. The session of the person at the identity provider
  is not the account of the person at GitHub or Slack. The owner deletes
  a connection.
- No poll delivery (RFC 8936) and no stream management endpoints.
  The receiver has a static configuration, as webhooks do. The operator
  makes the stream at the identity provider and gives it the push URL,
  the audience and the `Authorization` header.

## Consequences

- An identity provider can end the access of the agents of a person in
  the same push that ends the session of the person.
- A revocation by the owner or the holder now ends a grant sign-in.
- The push route is open. A flood of bad SETs costs a parse and a
  signature check each, and a `jwks_uri` fetch at most each 30 seconds.
- An operator who sets a wrong `subject` format sees 400 at the
  transmitter, not a silent miss.
- A grant call that uses a last call reads the chain one more time, only
  when the environment has a stream.
- An owner revocation of one grant ends each grant of the person in a San
  Mateo receiver. It does not end the other grants of the person in its
  own environment.
- No stream management API: a receiver cannot add itself. The owner
  lists each stream.
