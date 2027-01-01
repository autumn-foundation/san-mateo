# The two steps of the change

`agent sessions` workload: 40 sessions, 280 MCP messages, 149 integrations
in the grants. Each step has its own build of the bench and its own profile
on the same fixture. The files in this directory are the profiles of step 2.

1. `POST /grant/mcp` does not call `grant_view`. The `GrantHolder`
   extractor already checked the token.
2. `SanMateo::grant_view` reads the connections of the end user one time,
   then looks for each integration of the grant in them.

At 8000 connections. The SQLite counts are the same at each size:

| Counter | Baseline | Step 1 | Step 2 |
|---|---|---|---|
| Connection lists | 1,312 | 269 | 160 |
| SQLite statements (with `PRAGMA`) | 5,214 | 2,372 | 2,154 |
| SQLite VM steps | 238,133 | 86,954 | 82,195 |
| SQLite sorts | 1,312 | 269 | 160 |
| Postgres statements | 2,750 | 1,329 | 1,220 |
| Postgres buffers of the connection lists | 8,081 | 1,584 | 932 |
| Postgres buffers | 15,609 | 6,526 | 6,831 |

Postgres buffers at 500 and 2000:

| Size | Baseline | Step 1 | Step 2 |
|---|---|---|---|
| 500 | 12,768 | 6,145 | 5,046 |
| 2000 | 13,696 | 6,584 | 5,738 |

At 8000 the buffers of step 2 are higher than those of step 1. The
connection lists are lower (1,584 to 932). `UPDATE sm_grants`, which step 2
does not change, moved from 1,001 to 1,937 (2,141 in the baseline). The
cause of that move was not examined.

The digest of the replies and the digest of `GET /grant` are the same in
all three builds, and the same on SQLite and Postgres.

## Plans

Before, for each integration:

```
SEARCH sm_connections USING INDEX sm_connections_end_user (environment=? AND end_user_id=?)
USE TEMP B-TREE FOR ORDER BY
```

The index has no integration key, so each of these reads went through all
connections of the end user. Step 2 has the same plan and reads them one
time. Postgres: an `Index Scan` on `sm_connections_end_user` and a sort, in
both cases; the `Filter` on `provider_config_key` is gone.

## Cost of step 2

The store now sends all connections of the end user to San Mateo, also
those of integrations that are not in the grant. So a grant for one
integration keeps the filter on the integration.
