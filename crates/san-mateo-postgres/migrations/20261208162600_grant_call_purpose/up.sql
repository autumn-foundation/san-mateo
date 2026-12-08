-- Version 10: the purpose of a grant call (ADR 0023). A grant can require a
-- goal and an intent on each call. The call log keeps both texts.
ALTER TABLE sm_grants ADD COLUMN IF NOT EXISTS require_purpose BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE sm_grant_calls ADD COLUMN IF NOT EXISTS goal TEXT;
ALTER TABLE sm_grant_calls ADD COLUMN IF NOT EXISTS intent TEXT;
