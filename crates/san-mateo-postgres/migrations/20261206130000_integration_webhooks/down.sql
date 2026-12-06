-- Removes version 3.
ALTER TABLE sm_integrations DROP COLUMN IF EXISTS allow_unverified_webhooks;
ALTER TABLE sm_integrations DROP COLUMN IF EXISTS webhook_secret;
