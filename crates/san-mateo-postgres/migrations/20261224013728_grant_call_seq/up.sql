-- The OCSF export pages in the order in which the calls enter the log
-- (ADR 0022, issue 164). `at` is the start of a call, but the row comes
-- after the provider replied. In the order of `at`, a row can appear before
-- a cursor that a collector already holds.
ALTER TABLE sm_grant_calls ADD COLUMN IF NOT EXISTS seq BIGINT;

-- The old rows keep the order of the old export, so a cursor from before
-- this migration still points at the same place.
UPDATE sm_grant_calls AS c SET seq = n.seq
    FROM (SELECT id, row_number() OVER (PARTITION BY environment ORDER BY at, id) AS seq
          FROM sm_grant_calls) AS n
    WHERE n.id = c.id;

-- The last `seq` of each environment. A sequence does not do: it gives out
-- its numbers before the commit, so a lower number can become visible
-- after a higher one.
CREATE TABLE IF NOT EXISTS sm_grant_call_seqs (
    environment TEXT PRIMARY KEY,
    last BIGINT NOT NULL
);
INSERT INTO sm_grant_call_seqs (environment, last)
    SELECT environment, max(seq) FROM sm_grant_calls GROUP BY environment
    ON CONFLICT (environment) DO UPDATE SET last = EXCLUDED.last;

-- The upsert locks the row of the environment until the commit. So the
-- rows of one environment commit in the order of `seq`. A trigger also
-- numbers the rows of a server that runs the version before this one.
CREATE OR REPLACE FUNCTION sm_grant_call_seq() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO sm_grant_call_seqs AS s (environment, last) VALUES (NEW.environment, 1)
        ON CONFLICT (environment) DO UPDATE SET last = s.last + 1
        RETURNING s.last INTO NEW.seq;
    RETURN NEW;
END
$$;
DROP TRIGGER IF EXISTS sm_grant_calls_seq ON sm_grant_calls;
-- A restore of a dump that has the numbers keeps them.
CREATE TRIGGER sm_grant_calls_seq BEFORE INSERT ON sm_grant_calls
    FOR EACH ROW WHEN (NEW.seq IS NULL) EXECUTE FUNCTION sm_grant_call_seq();

ALTER TABLE sm_grant_calls ALTER COLUMN seq SET NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS sm_grant_calls_env_seq ON sm_grant_calls (environment, seq);
-- Only the old export read this index.
DROP INDEX IF EXISTS sm_grant_calls_env_at;
