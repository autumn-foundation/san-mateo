# Plans of the record state reads (SQLite)

Tool: Python `sqlite3` (SQLite 3.53.1) `EXPLAIN QUERY PLAN` on the 8000 fixture of
`cargo xtask ledger` after the records workload. The parameters are a target
connection of the workload and 1, 10 and 100 of its record ids.

## Before: one statement for each record

```sql
SELECT data_hash, deleted_at, data = '' FROM sm_records WHERE connection = ?1 AND model = ?2 AND id = ?3
```

1 id(s), 1 row(s) back:

```
SEARCH sm_records USING INDEX sqlite_autoindex_sm_records_1 (connection=? AND model=? AND id=?)
```

## After: one statement for each batch

```sql
SELECT r.id, r.data_hash, r.deleted_at, r.data = '' FROM json_each(?3) AS j CROSS JOIN sm_records AS r WHERE r.connection = ?1 AND r.model = ?2 AND r.id = j.value
```

1 id(s), 1 row(s) back:

```
SCAN j VIRTUAL TABLE INDEX 1:
SEARCH r USING INDEX sqlite_autoindex_sm_records_1 (connection=? AND model=? AND id=?)
```

10 id(s), 10 row(s) back:

```
SCAN j VIRTUAL TABLE INDEX 1:
SEARCH r USING INDEX sqlite_autoindex_sm_records_1 (connection=? AND model=? AND id=?)
```

100 id(s), 100 row(s) back:

```
SCAN j VIRTUAL TABLE INDEX 1:
SEARCH r USING INDEX sqlite_autoindex_sm_records_1 (connection=? AND model=? AND id=?)
```

