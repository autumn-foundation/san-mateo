# Write cost of sm_connections_config (psql, sm_ledger after the 8000 run)

Each round: CHECKPOINT, a warm-up UPDATE that touches each page of the app-01
rows (so full-page images are not in the count), then 500 INSERTs and an
UPDATE of the credentials of the 1,329 prod app-01 rows (non-HOT).
WAL bytes from pg_current_wal_insert_lsn(). Three rounds with the index and
three without it, in turn.

```sql
\timing off
CREATE TEMP TABLE r(variant text, rnd int, ins bigint, upd bigint);
CREATE OR REPLACE FUNCTION pg_temp.run(variant text, rnd int) RETURNS void LANGUAGE plpgsql AS $$
DECLARE l0 pg_lsn; l1 pg_lsn; l2 pg_lsn;
BEGIN
  -- warm up: touch every page once after the checkpoint, so full-page images are out of the count
  UPDATE sm_connections SET version = version WHERE environment = 'prod' AND provider_config_key = 'app-01';
  l0 := pg_current_wal_insert_lsn();
  INSERT INTO sm_connections (id, environment, provider_config_key, connection_id, provider, credentials, connection_config, metadata, tags, created_at, updated_at)
  SELECT gen_random_uuid(), 'wtest', 'app-01', variant || rnd || '-' || n, 'keyed', repeat('c', 300), jsonb_build_object('installation_id', 70000000 + n), '{}', '{}', now(), now()
  FROM generate_series(1, 500) n;
  l1 := pg_current_wal_insert_lsn();
  UPDATE sm_connections SET credentials = repeat(chr(100 + rnd), 300), version = version + 1 WHERE environment = 'prod' AND provider_config_key = 'app-01';
  l2 := pg_current_wal_insert_lsn();
  INSERT INTO r VALUES (variant, rnd, l1 - l0, l2 - l1);
END $$;
CHECKPOINT;
SELECT pg_temp.run('with', 1);
```

| variant | round | insert WAL bytes (500 rows) | update WAL bytes (1,329 rows) |
|---|---|---|---|
| with | 1 | 452,920 | 1,293,488 |
| with | 2 | 446,944 | 1,306,760 |
| with | 3 | 453,848 | 1,304,392 |
| without | 1 | 411,632 | 1,178,272 |
| without | 2 | 406,568 | 1,169,664 |
| without | 3 | 399,144 | 1,177,672 |

Mean: inserts +11.0 % (about 90 bytes for each row), updates +10.5 % (about
95 bytes for each row). Index size 224 kB for a 5,384 kB table (8,800 rows,
after the rounds). A synthetic table of 200,000 rows with two keys in each
config: CREATE INDEX 621 ms, index 19 MB for a 92 MB table.
