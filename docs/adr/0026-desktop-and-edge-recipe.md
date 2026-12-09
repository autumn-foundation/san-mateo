# ADR 0026: A desktop and edge recipe on the SQLite store

- Status: Accepted
- Date: 2026-12-08

## Context

The roadmap (Phase 3, theme 4, "Run anywhere") asks for a recipe that runs
San Mateo in a desktop app, for example a Tauri app, and on an edge node,
on the SQLite store. The parts exist:

- `SqliteStore::open` keeps all data in one file (ADR 0007).
- `SqliteStore::with_connector` lets the app own the file, for example a
  replicated file on an edge node (ADR 0008).
- `KeyRing` seals each secret with the AAD of its row (ADR 0003).

No example puts them together, and a desktop app has its own risks:

- A desktop app has no public URL. The OAuth redirect must come back to
  the app itself.
- A local port is open to each local process. A management API on it
  would give any local process the tokens of the user.
- The database file sits in the home folder of the user. Backups and sync
  tools copy it.
- The app restarts often. A lost key loses each connection.
- An edge node runs from a copy of the file. It needs the same key, and
  the key must not travel in the file.

## Decision

Add the runnable example `desktop` to `san-mateo-sqlite`. CI runs it like
the other examples (ADR 0006). It shows the recipe and checks it.

1. **The data folder.** The app keeps `san-mateo.db` in its own data
   folder (in Tauri, `app_data_dir`). `SqliteStore::open` makes the file
   in WAL mode, and `migrate` runs at each start.
2. **The key.** The key ring does not live in the database. The example
   keeps it in a key file next to the database, with mode `0600` on Unix,
   and makes it at the first start. A real app should keep it in the OS
   key store (Keychain, Credential Manager, Secret Service), for example
   with the `keyring` crate. The example names that step.
3. **The loopback redirect (RFC 8252, section 7.3).** The app binds
   `127.0.0.1` on a free port and uses `http://127.0.0.1:<port>` as the
   server URL. The listener serves only `/oauth/callback`. It does not
   serve the management API, so a local process cannot read a token
   through it. The app opens the authorize URL in the system browser (in
   Tauri, the opener plugin), never in a web view. The provider must
   allow a loopback redirect with any port. PKCE and the `state` check
   are the same as on a server.
4. **In-process calls.** The app calls `SanMateo` directly:
   `create_integration`, `create_connect_session`, `oauth_start` and
   `proxy`. The secret key of the environment never leaves the process.
5. **Restart.** A new process opens the same file and the same key. The
   connection still works, with no new connect and no token request.
6. **Edge.** An edge node runs from a copy of the file, for example a
   replica or a `VACUUM INTO` snapshot. It opens the copy with
   `SqliteStore::with_connector`, with WAL mode and
   `wal_autocheckpoint = 0`, as a replicated file needs (ADR 0008). It
   gets the key from its own secret source. With the same key, the
   connection works. With another key, each call fails with
   `decryption_failed`.

The example checks each step. It also reads the bytes of the database
file and its WAL file, and fails when a token or the client secret is in
them as plain text.

## Consequences

- Good: an app copies one file and gets a desktop setup that keeps the
  tokens sealed at rest, and an edge setup that keeps the key apart from
  the data.
- Good: CI proves the parts together on each PR: the SQLite store, the
  sealing, the OAuth callback on loopback and the replica.
- Bad: the example cannot run Tauri itself. Tauri needs a GUI toolkit on
  the build host. The README shows where each step goes in a Tauri app.
- Bad: a key file is weaker than the OS key store. Any process of the user
  can read it. The example says so in its comments.
- Out of scope: a sync of the file between the devices of one user, and
  a provider that refuses a loopback redirect. Such a provider needs a
  hosted San Mateo (`RemoteClient`, ADR 0017).
