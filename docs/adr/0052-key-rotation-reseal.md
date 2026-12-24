# ADR 0052: Finish a key rotation: the key report and the re-seal

- Status: Accepted
- Date: 2026-12-22

## Context

ADR 0003 gives each sealed value the id of its key. An operator rotates by
a config change: a new active key, and the old key in
`SAN_MATEO_OLD_ENCRYPTION_KEYS`. ADR 0003 also says that a later job can
re-seal the old rows. No such job exists, so a rotation does not end:

- A value keeps the old key until something writes it again. An API key
  connection, a client secret or a record can keep it for years.
- An operator cannot see what an old key still seals. To remove a key that
  is still in use makes those values unreadable, and the first sign is a
  failed call.
- After a leak of an old key, a later copy of the database still opens
  with it.

## Decision

Two operations on `SanMateo`, and two commands of the server.

- **`encryption_keys()`, `san-mateo keys`.** For each key of the ring and
  each key id in the stored values: the number of values in each column,
  and a state from `policy::key_state`:

  | State | Meaning |
  |---|---|
  | active | The key seals each new value. |
  | in use | The key is not active, and stored values need it. |
  | lookup | No stored value needs it. The lookup hashes do. Keep it. |
  | unused | Nothing needs it. The ring can drop it. |
  | missing | Values name it, and the ring does not hold it. |

  It only reads. A value that names no key counts under an empty id, and
  the report never shows its text.
- **`reseal()`, `san-mateo reseal`.** It opens each value of another key
  and seals it again with the active key and the same AAD. A value that
  does not open (a missing key, a damaged value, a value from another row)
  stays as it is and counts as unreadable.
- **All seven sealed columns** are in `SealedColumn`: client secrets,
  inbound webhook secrets, webhook signing keys, credentials, checkpoints,
  records and PKCE verifiers. The row key of each is the rest of its AAD.
- **Three `Store` methods**: `count_sealed`, `list_sealed` and
  `replace_sealed`. A write is a compare-and-set on the old sealed value.
  It changes no version and no time: the plaintext is the same, so no
  caller sees a change, and no record goes out again to a client that
  reads changes. No migration.
- **Credentials take the refresh lease.** A refresh keeps its new tokens
  only when the stored credentials are the text that it read. A re-seal
  in the middle of a refresh would make it drop them. When the provider
  also rotates refresh tokens, the connection would be lost. So the
  re-seal holds the flight and the lease of the refresh for each
  credentials write. A connection that another process refreshes counts as
  busy, and the next run moves it.
- **No HTTP route and no MCP tool.** The ring serves each environment, and
  an API key is for one environment. The person who rotates the key has
  the environment of the server, and not only an API key.
- **Exit codes**: 0 when the active key seals each stored value, 3 when it
  does not, 1 for a failure, 2 for wrong settings. Both commands refuse a
  store in memory and a SQLite file that does not exist: "all good" would
  be a false answer. They run no migration.

Verus proves, on a model of the ring and the key ids of the values:

- To drop an unused key loses nothing: each value still opens, and the
  active key and the lookup key are still in the ring.
- A re-seal of one value keeps each value readable.
- When each value names the active key, no other key is in use.

## The procedure

1. Give each server both keys, with the old key active. Set the lookup
   key id. This step is needed only when servers of both configurations
   run at the same time: a server without the new key cannot open a value
   of the new key.
2. Make the new key active on each server.
3. Run `san-mateo reseal` with the same environment. Run it again until
   the exit code is 0.
4. Run `san-mateo keys`. Remove each key that it calls unused.

## Consequences

- A rotation ends, and the operator has proof of it before the key goes.
- The first key stays in the ring as the lookup key. The lookup hashes of
  tokens cannot move: the store has no plaintext of them. After the
  re-seal, that key opens no value in the database. This ADR does not
  change the lookup key.
- An old backup still opens only with the old key. Keep the key as long
  as the backups, or accept that they do not open.
- The answer is for one moment. A server whose active key is still the
  old key seals new values with it. Thus step 2 comes before step 3.
- A caller in another process that waits for the refresh lease during the
  re-seal of that connection sees changed credentials and takes them as
  the result of a refresh. It can get the old access token one time. The
  lease is held for one store write, and the next call refreshes.
- Each run reads each sealed value of the store. On SQLite, a write
  transaction holds at most 100 values. On Postgres, each value is its own
  statement. Run it at a quiet time on a large store.
- A `Store` of your own needs the three methods.
