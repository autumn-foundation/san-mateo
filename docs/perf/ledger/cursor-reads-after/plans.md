# Plans of one page on Postgres

`EXPLAIN (ANALYZE, BUFFERS)` in `psql`, on the fixture with 8,000 `prod`
connections. "Before" is the old form of the condition, on the same data.

## Audit export: a page of 1,000 after 24,001 of 32,000 calls, before

```
Limit (actual rows=1001 loops=1)
  Buffers: shared hit=25148
  ->  Index Scan using sm_grant_calls_env_at on sm_grant_calls (actual rows=1001 loops=1)
        Index Cond: (environment = 'prod'::text)
        Filter: ((at > '2026-01-03 11:46:28+00'::timestamp with time zone) OR ((at = '2026-01-03 11:46:28+00'::timestamp with time zone) AND (id > '149cf3ef-a067-7e5f-0000-000000005dc0'::uuid)))
        Rows Removed by Filter: 24001
        Buffers: shared hit=25148
```

## Audit export: a page of 1,000 after 24,001 of 32,000 calls, after

```
Limit (actual rows=1001 loops=1)
  Buffers: shared hit=1009
  ->  Index Scan using sm_grant_calls_env_at on sm_grant_calls (actual rows=1001 loops=1)
        Index Cond: ((environment = 'prod'::text) AND (ROW(at, id) > ROW('2026-01-03 11:46:28+00'::timestamp with time zone, '149cf3ef-a067-7e5f-0000-000000005dc0'::uuid)))
        Buffers: shared hit=1009
```

## Records: a page of 100 after 4,001 of 5,463 records, before

```
Limit (actual rows=101 loops=1)
  Buffers: shared hit=743
  ->  Index Scan using sm_records_cursor on sm_records (actual rows=101 loops=1)
        Index Cond: ((connection = '26c912f6-24a8-48a7-bb45-5d75de214045'::uuid) AND (model = 'feed-model'::text))
        Filter: ((updated_at > '2026-05-28 20:43:19+00'::timestamp with time zone) OR ((updated_at = '2026-05-28 20:43:19+00'::timestamp with time zone) AND (id > '3acddcc9-4d50-500d-9fcf-bd0e322e1faf'::uuid)))
        Rows Removed by Filter: 4001
        Buffers: shared hit=743
```

## Records: a page of 100 after 4,001 of 5,463 records, after

```
Limit (actual rows=101 loops=1)
  Buffers: shared hit=11
  ->  Index Scan using sm_records_cursor on sm_records (actual rows=101 loops=1)
        Index Cond: ((connection = '26c912f6-24a8-48a7-bb45-5d75de214045'::uuid) AND (model = 'feed-model'::text) AND (ROW(updated_at, id) > ROW('2026-05-28 20:43:19+00'::timestamp with time zone, '3acddcc9-4d50-500d-9fcf-bd0e322e1faf'::uuid)))
        Buffers: shared hit=11
```
