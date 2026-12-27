# Plans of the "has more" read of a prune on Postgres

`EXPLAIN (ANALYZE, BUFFERS)` in `psql`, on the fixture with 8,000 `prod`
connections, for the connection with the most records. All its records at or
before the cursor are pruned: the usual state after a prune.

## Before

The answer is "no", so the read passes each pruned record. Here Postgres
scans the table, with the records of all connections.

```
Result (actual rows=1 loops=1)
  Buffers: shared hit=1189
  InitPlan 1 (returns $0)
    ->  Seq Scan on sm_records (actual rows=0 loops=1)
          Filter: ((data <> ''::text) AND (connection = '26c912f6-24a8-48a7-bb45-5d75de214045'::uuid) AND (model = 'feed-model'::text) AND ((updated_at < '2026-05-29 00:26:53+00'::timestamp with time zone) OR ((updated_at = '2026-05-29 00:26:53+00'::timestamp with time zone) AND (id <= 'da8fe519-cd73-5fec-aa56-9b5ea5d47445'::uuid))))
          Rows Removed by Filter: 24100
          Buffers: shared hit=1189
Planning:
  Buffers: shared hit=3
```

## After

The store sends this read only when the prune emptied as many records as its
limit. It starts after the last of them.

```
Limit (actual rows=0 loops=1)
  Buffers: shared hit=6
  ->  Index Scan using sm_records_cursor on sm_records (actual rows=0 loops=1)
        Index Cond: ((connection = '26c912f6-24a8-48a7-bb45-5d75de214045'::uuid) AND (model = 'feed-model'::text) AND (ROW(updated_at, id) > ROW('2026-05-29 00:26:53+00'::timestamp with time zone, 'be240565-37d8-5b4e-a046-319154310c72'::uuid)) AND (ROW(updated_at, id) <= ROW('2026-05-29 00:26:53+00'::timestamp with time zone, 'da8fe519-cd73-5fec-aa56-9b5ea5d47445'::uuid)))
        Filter: (data <> ''::text)
        Rows Removed by Filter: 20
        Buffers: shared hit=6
```

## SQLite

Before: `SEARCH sm_records USING INDEX sm_records_cursor (connection=? AND
model=? AND updated_at<?)` two times, one for the update and one for the
"has more" read. After: one time. The store reads the row ids of the due
records and of one more, then updates by row id (`SEARCH sm_records USING
INTEGER PRIMARY KEY (rowid=?)`, `SCAN json_each`).

## Not included: a partial index on the records with data

`(connection, model, updated_at, id) WHERE data <> ''`, on top of this
change, with the same bench. A prune changes `data`, so on Postgres it can
then make no heap-only (HOT) update, and it writes to each index.

| Workload | Size | Postgres buffers | SQLite VM steps |
|---|---|---|---|
| backlog | 500 | 7,589 to 9,176 | 29,010 to 34,456 |
| backlog | 2,000 | 26,225 to 30,477 | 90,773 to 105,345 |
| backlog | 8,000 | 126,226 to 125,436 | 388,715 to 387,070 |
| polls | 500 | 4,686 to 8,485 | 67,774 to 33,834 |
| polls | 2,000 | 22,501 to 24,466 | 161,571 to 69,104 |
| polls | 8,000 | 75,023 to 73,797 | 408,243 to 105,040 |
