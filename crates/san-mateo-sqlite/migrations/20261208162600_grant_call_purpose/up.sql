-- The purpose of a grant call (ADR 0023). A grant can require a goal and
-- an intent on each call. The call log keeps both texts.
ALTER TABLE sm_grants ADD COLUMN require_purpose INTEGER NOT NULL DEFAULT 0 CHECK (require_purpose IN (0, 1));
ALTER TABLE sm_grant_calls ADD COLUMN goal TEXT;
ALTER TABLE sm_grant_calls ADD COLUMN intent TEXT;
