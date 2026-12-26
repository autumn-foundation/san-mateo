# Plans of the grant read by id

`Store::get_grants` at 8,000 connections: 25,467 grants on 902 pages.

## SQLite, and the Durable Object store

```
SCAN json_each VIRTUAL TABLE INDEX 1:
SEARCH sm_grants USING INDEX sqlite_autoindex_sm_grants_1 (id=?)
```

The test `the_grants_by_id_read_the_primary_key` keeps this plan.

## Postgres

`EXPLAIN (ANALYZE, BUFFERS)` in `psql`, with random ids of the environment.
Before the change, each id costs 3 buffers and one statement.

20 ids:

```
Bitmap Heap Scan on sm_grants (actual rows=20 loops=1)
  Recheck Cond: (id = ANY ('{...}'::uuid[]))
  Filter: (environment = 'prod'::text)
  Heap Blocks: exact=19
  Buffers: shared hit=59
  ->  Bitmap Index Scan on sm_grants_pkey (actual rows=20 loops=1)
        Index Cond: (id = ANY ('{...}'::uuid[]))
        Buffers: shared hit=40
```

200 ids:

```
Bitmap Heap Scan on sm_grants (actual rows=200 loops=1)
  Recheck Cond: (id = ANY ('{...}'::uuid[]))
  Filter: (environment = 'prod'::text)
  Heap Blocks: exact=183
  Buffers: shared hit=583
  ->  Bitmap Index Scan on sm_grants_pkey (actual rows=200 loops=1)
        Index Cond: (id = ANY ('{...}'::uuid[]))
        Buffers: shared hit=400
```

500 ids:

```
Seq Scan on sm_grants (actual rows=500 loops=1)
  Filter: ((environment = 'prod'::text) AND (id = ANY ('{...}'::uuid[])))
  Rows Removed by Filter: 24967
  Buffers: shared hit=902
```

For 500 ids Postgres reads the full table: 902 buffers, where the index needs
about 1,500. The planner compares the two costs, and the cost of the full
read grows with the table.

## The audit pages at 500 connections

At 500 connections the pages of `sm_grant_calls` go from 8,532 to 14,628
buffers on Postgres. The change does not touch that statement. `auto_explain`
shows the cause: each connection of the pool uses a custom plan for its first
five runs of a statement, then the generic plan. For the polls, the custom
plan is a bitmap scan (20 buffers) and the generic plan is an index scan (698
buffers, because it counts a page again for each row). With fewer statements
between the pages, the pages use two connections of the pool in place of
four, so each connection comes to its sixth run earlier. Before the change,
each connection also ends on the generic plan, only later in the workload. At
2,000 and 8,000 connections the pages cost the same before and after.
