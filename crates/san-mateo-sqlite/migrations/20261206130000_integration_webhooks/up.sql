-- Version 3: inbound provider webhooks. The secret is sealed with the AAD of
-- its row. Unverified webhooks are off by default.
ALTER TABLE sm_integrations ADD COLUMN webhook_secret TEXT;
ALTER TABLE sm_integrations ADD COLUMN allow_unverified_webhooks INTEGER NOT NULL DEFAULT 0;
