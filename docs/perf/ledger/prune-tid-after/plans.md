# Plans of a small record prune on Postgres

`EXPLAIN (ANALYZE, BUFFERS)` in `psql`, on the fixture with 8,000 `prod`
connections, for the connection with the most records. 21 records are due.

## Before

One statement, 2,248 buffers. The join reads the 24,100 records of all
connections (1,175 buffers) to find 21 rows that the subquery already has.

```
Update on sm_records (actual rows=21 loops=1)
  Buffers: shared hit=2242
  ->  Hash Semi Join (actual rows=21 loops=1)
        Hash Cond: ((sm_records.connection = "ANY_subquery".connection) AND (sm_records.model = "ANY_subquery".model) AND (sm_records.id = "ANY_subquery".id))
        Buffers: shared hit=2067
        ->  Seq Scan on sm_records (actual rows=24100 loops=1)
              Buffers: shared hit=1175
        ->  Hash (actual rows=21 loops=1)
              Buffers: shared hit=892
              ->  Subquery Scan on "ANY_subquery" (actual rows=21 loops=1)
                    ->  Limit (actual rows=21 loops=1)
                          ->  LockRows (actual rows=21 loops=1)
```

## After

Two statements, 871 + 207 buffers. The first one is the same subquery.

```
Limit (actual rows=21 loops=1)
  Buffers: shared hit=871
  ->  LockRows (actual rows=21 loops=1)
        Buffers: shared hit=871
```

```
Update on sm_records (actual rows=0 loops=1)
  Buffers: shared hit=207
  ->  Tid Scan on sm_records (actual rows=21 loops=1)
        TID Cond: (ctid = ANY (($1)::tid[]))
        Buffers: shared hit=21
```

## WAL bytes

`pg_current_wal_insert_lsn()` before and after, `full_page_writes = off`, two
rounds, each in a transaction with a rollback:

| Records | Before | After |
|---|---|---|
| 20 | 8,200 and 8,200 | 8,200 and 8,560 |
| 500 (more are left) | 274,176 and 281,056 | 279,440 and 281,488 |

## Not included: one statement

`UPDATE ... WHERE ctid IN (SELECT ctid ... FOR UPDATE)` gives a wrong result
beside another writer. When a key rotation changes a due record while the
subquery waits for its lock, the subquery returns the new `ctid`, but the
snapshot of the `UPDATE` does not see that row version. The record keeps its
data, and the prune tells that none is left. The test
`a_prune_uses_the_rows_that_a_concurrent_writer_left` fails with this form.

## Not included: a row comparison for the cursor

`(updated_at, id) <= ($3, $4)` in place of the `OR`, on top of this change,
one run of the same bench. It gives the index an end bound, but it does not
change the cost at 8,000.

| Workload | Size | Buffers |
|---|---|---|
| backlog | 500 | 6,722 to 6,584 |
| backlog | 2,000 | 26,786 to 23,802 |
| backlog | 8,000 | 120,665 to 121,216 |
| polls | 500 | 3,993 to 3,815 |
| polls | 2,000 | 11,705 to 9,815 |
| polls | 8,000 | 18,141 to 18,085 |
