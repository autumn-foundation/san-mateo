# ADR 0059: The refresh sweep reads only refreshable connections

- Status: Accepted
- Date: 2026-12-26

## Context

Some providers give an access token with an expiry time and no refresh
token. When it expires, only the end user can renew it, with a new
connect. The refresh sweep selected its rows by expiry, so such a row
stayed in its range until then. Each tick read, opened and skipped all of
these rows. In the ledger profile at 8,000 connections (one expired token
of this kind for each ten connections), that was 92,800 rows for 725
refreshes in one hour.

The store cannot see the difference: the credentials are sealed.

## Decision

- `sm_connections` has a column `refreshable`, and `ConnectionRow` a
  field, in all stores. Each write of credentials (a connect, an import, a
  refresh) sets it from the credentials.
- The partial index `sm_connections_expiry` and
  `Store::connections_expiring_before` have only the refreshable rows.
- The migration gives each stored row `true`, because SQL cannot open the
  credentials. The sweep corrects such a row when it reads it: at most 100
  rows a tick, with the version check of `update_connection`, so a
  reconnect at the same time wins. Credentials that do not open stay as
  they are.

## Alternatives

- **Clear `credentials_expires_at` for these rows.** No new column, but
  the connection health report and the API show the expiry time.
- **Set `refresh_exhausted`.** The API gives that state as an error of a
  refresh that failed, and no refresh failed here.
- **Open all credentials in the migration.** The migration has no key.

## Consequences

- `ConnectionRow` has a new public field: a struct literal must set it.
- `RefreshReport::skipped` does not count these rows any more.
- During a rolling upgrade, a server of the older version does not know
  the column. When it stores a reconnect that gives a refresh token to a
  row that a new server marked, the row stays out of the sweep until the
  next write of its credentials by a new server. A read or a proxy call
  still refreshes its token.
- The older version cannot use the new index for its sweep: it reads the
  table until it stops. The result is correct.
