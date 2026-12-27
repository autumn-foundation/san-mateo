//! Diesel table definitions. They match `migrations/`.

diesel::table! {
    sm_schema_migrations (version) {
        version -> Text,
    }
}

diesel::table! {
    sm_integrations (environment, unique_key) {
        environment -> Text,
        unique_key -> Text,
        provider -> Text,
        display_name -> Nullable<Text>,
        client_id -> Nullable<Text>,
        client_secret -> Nullable<Text>,
        scopes -> Jsonb,
        custom -> Jsonb,
        created_at -> Timestamptz,
        updated_at -> Timestamptz,
        webhook_secret -> Nullable<Text>,
        allow_unverified_webhooks -> Bool,
    }
}

diesel::table! {
    sm_connections (id) {
        id -> Uuid,
        environment -> Text,
        provider_config_key -> Text,
        connection_id -> Text,
        provider -> Text,
        credentials -> Text,
        credentials_expires_at -> Nullable<Timestamptz>,
        connection_config -> Jsonb,
        metadata -> Jsonb,
        tags -> Jsonb,
        end_user -> Nullable<Jsonb>,
        end_user_id -> Nullable<Text>,
        webhook_url_override -> Nullable<Text>,
        created_at -> Timestamptz,
        updated_at -> Timestamptz,
        last_fetched_at -> Nullable<Timestamptz>,
        last_refresh_success -> Nullable<Timestamptz>,
        last_refresh_failure -> Nullable<Timestamptz>,
        refresh_attempts -> Int4,
        refresh_exhausted -> Bool,
        version -> Int8,
        refreshable -> Bool,
    }
}

diesel::table! {
    sm_leases (name) {
        name -> Text,
        owner -> Text,
        until -> Timestamptz,
    }
}

diesel::table! {
    sm_connect_sessions (id) {
        id -> Uuid,
        environment -> Text,
        token_hash -> Text,
        data -> Jsonb,
        created_at -> Timestamptz,
        expires_at -> Timestamptz,
    }
}

diesel::table! {
    sm_oauth_sessions (state_hash) {
        state_hash -> Text,
        environment -> Text,
        provider_config_key -> Text,
        connection_id -> Text,
        connect_session_id -> Nullable<Uuid>,
        code_verifier -> Nullable<Text>,
        connection_config -> Jsonb,
        redirect_uri -> Text,
        created_at -> Timestamptz,
        expires_at -> Timestamptz,
    }
}

diesel::table! {
    sm_records (connection, model, id) {
        connection -> Uuid,
        model -> Text,
        id -> Uuid,
        external_id -> Text,
        data -> Text,
        data_hash -> Text,
        created_at -> Timestamptz,
        updated_at -> Timestamptz,
        deleted_at -> Nullable<Timestamptz>,
        pruned_at -> Nullable<Timestamptz>,
    }
}

diesel::table! {
    sm_sync_states (connection, sync_name) {
        connection -> Uuid,
        sync_name -> Text,
        data -> Jsonb,
    }
}

diesel::table! {
    sm_api_keys (id) {
        id -> Uuid,
        environment -> Text,
        display_name -> Text,
        key_hash -> Text,
        scopes -> Jsonb,
        created_at -> Timestamptz,
        last_used_at -> Nullable<Timestamptz>,
        expires_at -> Nullable<Timestamptz>,
        dpop_jkt -> Nullable<Text>,
    }
}

diesel::table! {
    sm_mcp_auth_requests (id) {
        id -> Uuid,
        environment -> Text,
        client_id -> Text,
        client_name -> Text,
        redirect_uri -> Text,
        code_challenge -> Text,
        resource -> Text,
        scope -> Nullable<Text>,
        state -> Nullable<Text>,
        created_at -> Timestamptz,
        expires_at -> Timestamptz,
        decided_at -> Nullable<Timestamptz>,
        approval -> Nullable<Jsonb>,
        code_hash -> Nullable<Text>,
        code_expires_at -> Nullable<Timestamptz>,
        code_used_at -> Nullable<Timestamptz>,
        client_refresh -> Bool,
    }
}

diesel::table! {
    sm_mcp_refresh_families (id) {
        id -> Uuid,
        environment -> Text,
        client_id -> Text,
        client_name -> Text,
        resource -> Text,
        approval -> Jsonb,
        access_id -> Nullable<Uuid>,
        created_at -> Timestamptz,
        expires_at -> Timestamptz,
        revoked_at -> Nullable<Timestamptz>,
        dpop_jkt -> Nullable<Text>,
    }
}

diesel::table! {
    sm_mcp_refresh_tokens (token_hash) {
        token_hash -> Text,
        family_id -> Uuid,
        created_at -> Timestamptz,
        used_at -> Nullable<Timestamptz>,
    }
}

diesel::table! {
    sm_assertion_uses (key_hash) {
        key_hash -> Text,
        expires_at -> Timestamptz,
    }
}

diesel::table! {
    sm_environment_states (environment) {
        environment -> Text,
        webhook_signing_key -> Nullable<Text>,
        updated_at -> Timestamptz,
    }
}

diesel::table! {
    sm_grants (id) {
        id -> Uuid,
        environment -> Text,
        parent_id -> Nullable<Uuid>,
        display_name -> Text,
        end_user_id -> Text,
        token_hash -> Text,
        integrations -> Jsonb,
        expires_at -> Timestamptz,
        max_uses -> Nullable<Int8>,
        uses -> Int8,
        created_at -> Timestamptz,
        revoked_at -> Nullable<Timestamptz>,
        last_used_at -> Nullable<Timestamptz>,
        require_purpose -> Bool,
        require_dpop -> Bool,
        dpop_jkt -> Nullable<Text>,
        actor_issuer -> Nullable<Text>,
        actor_subject -> Nullable<Text>,
        approval -> Text,
    }
}

diesel::table! {
    sm_grant_approvals (id) {
        id -> Uuid,
        environment -> Text,
        grant_id -> Uuid,
        integration -> Text,
        method -> Text,
        path -> Text,
        call_hash -> Text,
        goal -> Nullable<Text>,
        intent -> Nullable<Text>,
        state -> Text,
        created_at -> Timestamptz,
        expires_at -> Timestamptz,
        decided_at -> Nullable<Timestamptz>,
        used_at -> Nullable<Timestamptz>,
    }
}

diesel::table! {
    sm_grant_calls (id) {
        id -> Uuid,
        environment -> Text,
        grant_id -> Uuid,
        integration -> Text,
        connection_id -> Nullable<Text>,
        method -> Text,
        path -> Text,
        status -> Nullable<Int4>,
        verdict -> Int2,
        at -> Timestamptz,
        goal -> Nullable<Text>,
        intent -> Nullable<Text>,
        // A trigger sets it, so `GrantCallDb` does not have it.
        seq -> Int8,
    }
}

diesel::table! {
    sm_grant_windows (grant_id, integration) {
        grant_id -> Uuid,
        integration -> Text,
        window_start -> Timestamptz,
        uses -> Int8,
    }
}

// Foreign keys: `ON DELETE CASCADE` from each table to `sm_connections`.
diesel::joinable!(sm_records -> sm_connections (connection));
diesel::joinable!(sm_sync_states -> sm_connections (connection));
diesel::joinable!(sm_mcp_refresh_tokens -> sm_mcp_refresh_families (family_id));
diesel::allow_tables_to_appear_in_same_query!(sm_mcp_refresh_families, sm_mcp_refresh_tokens);
diesel::allow_tables_to_appear_in_same_query!(sm_connections, sm_sync_states);
