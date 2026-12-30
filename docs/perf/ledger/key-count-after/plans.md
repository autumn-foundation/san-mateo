# Plans of the count of sealed records by key on Postgres

`EXPLAIN (ANALYZE, BUFFERS)` in `psql`, on the fixture with 8,000 `prod`
connections after the re-seal and a `VACUUM`: 40,100 records in 2,948 pages,
30,063 of them with data, and 6,165 with a value of more than 2,000 bytes.
The large values are in 20,229 pages outside the rows.

## Before

49,271 buffers. `split_part` reads all chunks of each value, after `left`
read its first chunk.

```
HashAggregate (actual rows=1 loops=1)
  Group Key: CASE WHEN ("left"(data, 4) = 'sm1.'::text) THEN split_part(data, '.'::text, 2) ELSE ''::text END
  Buffers: shared hit=42571 read=6700
  ->  Seq Scan on sm_records (actual rows=30063 loops=1)
        Filter: (data <> ''::text)
        Rows Removed by Filter: 10037
```

## After

22,001 buffers: the pages of the rows, and about 3 for each large value (its
index and its first chunk). The cost of a value does not grow with its size.

```
HashAggregate (actual rows=1 loops=1)
  Group Key: COALESCE("substring"("left"(data, 37), '^sm1[.]([^.]*)'::text), ''::text)
  Buffers: shared hit=22001
  ->  Seq Scan on sm_records (actual rows=30063 loops=1)
        Filter: (data <> ''::text)
        Rows Removed by Filter: 10037
```

## Not included: `split_part(left(data, 37), '.', 2)` in the `CASE`

41,054 buffers. The two calls of `left` each read the first chunk again.

## The same counts

Both statements ran on the three fixtures, for each of the seven sealed
columns, in a transaction with a rollback. Before that, 12 of 14 records got
another text: another key, the prefix with no key, a key with no second dot,
two dots, text before the prefix, a key id of 32 characters, a line end or a
character of two bytes in the key id, a short text, an empty value, and the
prefix in upper case or after a space. 600 sync states got such a text as
their checkpoint. `EXCEPT` in both directions gave no row.

One text differs: of a key id with more than 32 characters, which San Mateo
never writes, the count now gives the first 33. That is not a valid key id
either, so `SanMateo::encryption_keys` counts the value under "no key id", as
before (`a_key_count_groups_each_form_of_a_value`).
