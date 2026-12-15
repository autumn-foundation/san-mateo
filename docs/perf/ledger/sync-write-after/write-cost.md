# WAL of one sync state write (Postgres 16)

Tool: `psql` on the 8000 fixture of `cargo xtask ledger` (database
`sm_ledger`). 200 stored sync states. Each write is a change of a stored
state (the update path of the upsert). Each row is the mean of 200 writes,
each in its own transaction, from `pg_wal_lsn_diff` of
`pg_current_wal_insert_lsn()`.

| Write | First write after `CHECKPOINT` (3 rounds) | Steady state (3 rounds) |
|---|---|---|
| Before: `SELECT ... FOR KEY SHARE` on the connection, then the upsert | 10,370 / 7,822 / 7,826 B | 2,633 (first, cold) / 286 / 287 B |
| After: the upsert only | 7,375 / 5,031 / 5,048 B | 229 / 229 / 229 B |

In the steady state, the row lock adds a heap lock record: 287 to 229 bytes
for each write (-20 %). After a checkpoint, the lock also dirties the page
of the connection row, so the first write after a checkpoint writes a full
page image of that page: about 7,8 KB to 5,0 KB (-35 %).

An insert of a new sync state does not change: the foreign key check locks
the connection row in both versions.

The steady-state script (one `DO` block, six rounds, odd rounds with the
lock):

```sql
CREATE TEMP TABLE ids AS SELECT connection AS id, sync_name FROM sm_sync_states
  ORDER BY connection, sync_name LIMIT 200;
CREATE TEMP TABLE m(kind text, bytes numeric);
DO $$ DECLARE r record; k int; a pg_lsn; BEGIN
 FOR k IN 1..6 LOOP
  a := pg_current_wal_insert_lsn();
  FOR r IN SELECT * FROM ids LOOP
   IF k % 2 = 1 THEN PERFORM 1 FROM sm_connections WHERE id = r.id FOR KEY SHARE; END IF;
   INSERT INTO sm_sync_states (connection, sync_name, data)
     SELECT r.id, r.sync_name, data FROM sm_sync_states
     WHERE connection = r.id AND sync_name = r.sync_name
     ON CONFLICT (connection, sync_name) DO UPDATE SET data = EXCLUDED.data;
   COMMIT;
  END LOOP;
  INSERT INTO m VALUES (CASE WHEN k % 2 = 1 THEN 'old' ELSE 'new' END,
    pg_wal_lsn_diff(pg_current_wal_insert_lsn(), a) / 200);
  COMMIT;
 END LOOP; END $$;
SELECT kind, round(bytes) FROM m;
```
