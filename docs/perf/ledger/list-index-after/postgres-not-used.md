# Postgres: the same index is not used (negative result)

The change adds `sm_connections_list` (environment,
provider_config_key, created_at, id) to `PgStore` too. The ledger bench ran
with it at 500, 2,000 and 8,000 connections. The list statement did not
change:

| Size | List statement buffers in the tick, without | with |
|---:|---:|---:|
| 500 | 95 | 89 |
| 2,000 | 334 | 347 |
| 8,000 | 1,282 | 1,292 |

The differences are in the noise of the bench (shared buffers change by
about 0.2 % on each run; the tick totals were 15,016 and 15,195 at 8,000).

The planner keeps a sequential scan or a bitmap scan of
`sm_connections_key`, then a quicksort in memory. It does not choose the
new index for the largest (2,578 rows), a middle (516 rows) or the smallest
(215 rows) integration of the 8,000 fixture, after `ANALYZE`
(`psql`, `EXPLAIN (ANALYZE, BUFFERS)`):

```text
-- prod, app-00
Sort (actual rows=2578 loops=1)
  Sort Key: created_at, id
  Sort Method: quicksort  Memory: 1173kB
  Buffers: shared hit=430
  ->  Seq Scan on sm_connections (actual rows=2578 loops=1)
        Filter: ((environment = 'prod'::text) AND (provider_config_key = 'app-00'::text))
        Rows Removed by Filter: 6221
        Buffers: shared hit=424
Planning:
  Buffers: shared hit=261
-- prod, app-04
Sort (actual rows=516 loops=1)
  Sort Key: created_at, id
  Sort Method: quicksort  Memory: 240kB
  Buffers: shared hit=292
  ->  Bitmap Heap Scan on sm_connections (actual rows=516 loops=1)
        Recheck Cond: ((environment = 'prod'::text) AND (provider_config_key = 'app-04'::text))
        Heap Blocks: exact=281
        Buffers: shared hit=286
        ->  Bitmap Index Scan on sm_connections_key (actual rows=516 loops=1)
              Index Cond: ((environment = 'prod'::text) AND (provider_config_key = 'app-04'::text))
              Buffers: shared hit=5
Planning:
  Buffers: shared hit=261
-- prod, app-11
Sort (actual rows=215 loops=1)
  Sort Key: created_at, id
  Sort Method: quicksort  Memory: 90kB
  Buffers: shared hit=184
  ->  Bitmap Heap Scan on sm_connections (actual rows=215 loops=1)
        Recheck Cond: ((environment = 'prod'::text) AND (provider_config_key = 'app-11'::text))
        Heap Blocks: exact=175
        Buffers: shared hit=178
        ->  Bitmap Index Scan on sm_connections_key (actual rows=215 loops=1)
              Index Cond: ((environment = 'prod'::text) AND (provider_config_key = 'app-11'::text))
              Buffers: shared hit=3
Planning:
  Buffers: shared hit=261
```

An index that the planner does not use costs a write on each insert and
each delete. `PgStore` gets the index all the same, so that all stores have
one schema (Mark's decision on PR 80). If a deployment has much larger
integrations, the planner can choose the index to skip the sort.
