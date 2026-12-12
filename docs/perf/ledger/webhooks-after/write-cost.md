# Write cost of sm_connection_routes (psql, sm_ledger after the 8000 run)

Each round: CHECKPOINT, a warm-up UPDATE that touches each page of the app-01
rows (so full-page images are not in the count), then 500 INSERTs (one
`installation_id` each), an UPDATE of the credentials of the 1,329 prod
app-01 rows (config the same), and an UPDATE of the config of the 500 new rows.
WAL bytes from pg_current_wal_insert_lsn(). Three rounds with the triggers and
three with the two triggers disabled, in turn.

```sql
\timing off
CREATE TEMP TABLE r(variant text, rnd int, ins bigint, upd bigint, cfg bigint);
CREATE OR REPLACE FUNCTION pg_temp.run(variant text, rnd int) RETURNS void LANGUAGE plpgsql AS $$
DECLARE l0 pg_lsn; l1 pg_lsn; l2 pg_lsn; l3 pg_lsn;
BEGIN
  UPDATE sm_connections SET version = version WHERE environment = 'prod' AND provider_config_key = 'app-01';
  l0 := pg_current_wal_insert_lsn();
  INSERT INTO sm_connections (id, environment, provider_config_key, connection_id, provider, credentials, connection_config, metadata, tags, created_at, updated_at)
  SELECT gen_random_uuid(), 'wtest', 'app-01', variant || rnd || '-' || n, 'keyed', repeat('c', 300), jsonb_build_object('installation_id', 70000000 + n), '{}', '{}', now(), now()
  FROM generate_series(1, 500) n;
  l1 := pg_current_wal_insert_lsn();
  UPDATE sm_connections SET credentials = repeat(chr(100 + rnd), 300), version = version + 1 WHERE environment = 'prod' AND provider_config_key = 'app-01';
  l2 := pg_current_wal_insert_lsn();
  UPDATE sm_connections SET connection_config = jsonb_build_object('installation_id', 80000000 + rnd), version = version + 1 WHERE environment = 'wtest' AND connection_id LIKE variant || rnd || '-%';
  l3 := pg_current_wal_insert_lsn();
  INSERT INTO r VALUES (variant, rnd, l1 - l0, l2 - l1, l3 - l2);
END $$;
CHECKPOINT;
SELECT pg_temp.run('with', 1);
```

| variant | round | 500 inserts | 1,329 credential updates | 500 config updates |
|---|---|---|---|---|
| with | 1 | 766,712 | 1,192,864 | 576,768 |
| with | 2 | 722,248 | 1,202,224 | 585,144 |
| with | 3 | 759,680 | 1,170,280 | 594,568 |
| without | 1 | 418,528 | 1,178,368 | 418,960 |
| without | 2 | 405,352 | 1,200,176 | 422,192 |
| without | 3 | 402,128 | 1,174,392 | 421,952 |

Mean: inserts +83 % (about 690 bytes for each row: the route row and its
two index entries), credential updates +0.4 % (no route write: the trigger
condition is false), config updates +39 %.

Size: 992 kB for 4,632 route rows with both indexes (8,800 connections).

SQLite (ledger `imports` workload, 80 imports): 86,590 -> 89,710 VM steps at
8,000 connections (+3.6 %, about 39 VM steps for each import).
