-- Version 4: environment API keys with scopes, and environment settings that
-- change at run time. The store keeps only the lookup hash of a key.
CREATE TABLE IF NOT EXISTS sm_api_keys (
    id TEXT PRIMARY KEY NOT NULL,
    environment TEXT NOT NULL,
    display_name TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    scopes TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_used_at INTEGER,
    UNIQUE (environment, display_name)
);
CREATE TABLE IF NOT EXISTS sm_environment_states (
    environment TEXT PRIMARY KEY NOT NULL,
    webhook_signing_key TEXT,
    updated_at INTEGER NOT NULL
);
