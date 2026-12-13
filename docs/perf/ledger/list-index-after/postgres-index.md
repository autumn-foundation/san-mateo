# Postgres: the same index, for one schema

Mark chose to give `PgStore` the index `sm_connections_list` too, so that
all stores have one schema (decision on PR 80). This file records what it
costs and what it gives on Postgres.

## Reads: no change

The ledger bench at 500, 2,000 and 8,000 connections. The list statement
and the totals stay in the noise of the bench (shared buffers change by
about 0.2 % between runs; the proxy and connections workloads move by a few
percent between runs with no change):

| Size | Tick buffers, without → with | List statement in the tick (8,000) |
|---:|---:|---:|
| 500 | 1,122 → 1,141 | |
| 2,000 | 4,033 → 3,742 | |
| 8,000 | 15,162 → 15,107 | 1,326 → 1,324 |

The planner still sorts in memory. For the largest integration (2,578
rows) it reads the table (`Seq Scan`). For the smaller ones it uses the new
index only as a bitmap index in place of `sm_connections_key`, which costs
the same (`psql`, `EXPLAIN (ANALYZE, BUFFERS)`, after `ANALYZE`, 8,000
fixture):

```text
-- prod, app-00
Sort (actual rows=2578 loops=1)
  Sort Key: created_at, id
  Sort Method: quicksort  Memory: 1176kB
  Buffers: shared hit=468
  ->  Seq Scan on sm_connections (actual rows=2578 loops=1)
        Filter: ((environment = 'prod'::text) AND (provider_config_key = 'app-00'::text))
        Rows Removed by Filter: 6261
        Buffers: shared hit=462
Planning:
  Buffers: shared hit=260
-- prod, app-04
Sort (actual rows=516 loops=1)
  Sort Key: created_at, id
  Sort Method: quicksort  Memory: 239kB
  Buffers: shared hit=310 read=2
  ->  Bitmap Heap Scan on sm_connections (actual rows=516 loops=1)
        Recheck Cond: ((environment = 'prod'::text) AND (provider_config_key = 'app-04'::text))
        Heap Blocks: exact=299
        Buffers: shared hit=304 read=2
        ->  Bitmap Index Scan on sm_connections_list (actual rows=535 loops=1)
              Index Cond: ((environment = 'prod'::text) AND (provider_config_key = 'app-04'::text))
              Buffers: shared hit=5 read=2
Planning:
  Buffers: shared hit=260
-- prod, app-11
Sort (actual rows=215 loops=1)
  Sort Key: created_at, id
  Sort Method: quicksort  Memory: 96kB
  Buffers: shared hit=194 read=1
  ->  Bitmap Heap Scan on sm_connections (actual rows=215 loops=1)
        Recheck Cond: ((environment = 'prod'::text) AND (provider_config_key = 'app-11'::text))
        Heap Blocks: exact=185
        Buffers: shared hit=188 read=1
        ->  Bitmap Index Scan on sm_connections_list (actual rows=231 loops=1)
              Index Cond: ((environment = 'prod'::text) AND (provider_config_key = 'app-11'::text))
              Buffers: shared hit=3 read=1
Planning:
  Buffers: shared hit=260
```

The order does not come from the index, because a quicksort of at most
2,578 rows in memory costs less than a read of each heap row in index
order. With much larger integrations, the planner can choose the index to
skip the sort.

## Writes: a cost on each new connection

`imports` workload (40 new and 40 replaced connections) at 8,000: 2,223 →
2,379 buffers (+7.0 %). The `INSERT` statement: 964 → 1,044 buffers.

WAL of 200 inserts and 200 deletes, each its own transaction (`psql`,
`pg_current_wal_insert_lsn()` before and after, a `CHECKPOINT` and a
warm-up before each round). Full-page images after the checkpoint make the
numbers move between rounds, so both rounds with the index are here:

| 200 operations | Without the index | With (round 1) | With (round 2) |
|---|---:|---:|---:|
| Insert WAL bytes | 419,216 | 823,600 (+96 %) | 627,784 (+50 %) |
| Delete WAL bytes | 20,296 | 20,424 | 20,296 |

A delete writes no index entry on Postgres. A refresh, a read time write
and a metadata write change no indexed column, so they can stay HOT
updates.

Index size: 109 pages (872 KiB) at 8,839 rows. `CREATE INDEX` on the 8,000
fixture: 12.8 ms (wall clock, one run, for information only). It takes a
`SHARE` lock on `sm_connections` for that time: reads go on, writes wait.
