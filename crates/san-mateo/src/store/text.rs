//! The rule of stored text: no U+0000.
//!
//! JSON text can hold U+0000 (RFC 8259, section 7), and SQLite can store
//! it. Postgres `TEXT` and `JSONB` cannot. So each store refuses a row that
//! has it, with the same [`Error::Invalid`]. The refusal does not depend on
//! the store that an app runs on (ADR 0007).
//!
//! Sealed values are base64 text, so the data in them can have U+0000.

use std::collections::BTreeMap;

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use super::{
    ApiKeyRow, ConnectSessionRow, ConnectionRow, GrantActor, GrantApprovalRow, GrantCallRow,
    GrantIntegration, GrantRow, IntegrationRow, McpAuthDecision, McpAuthRequestRow,
    McpRefreshFamilyRow, OAuthSessionRow, RecordWrite, SyncStateRow,
};
use crate::error::{Error, Result};
use crate::model::{ConnectionKey, EndUser, IntegrationDefaults, Organization};

const NUL: char = '\0';

/// Checks one text that a store must keep.
///
/// # Errors
///
/// [`Error::Invalid`] when `text` has U+0000. The message has the name
/// `field` and not the text.
pub fn check_text(field: &str, text: &str) -> Result<()> {
    check(field, text)
}

fn check(field: &str, value: &(impl HasNul + ?Sized)) -> Result<()> {
    if value.has_nul() {
        return Err(Error::Invalid(format!(
            "{field} must not have the character U+0000"
        )));
    }
    Ok(())
}

/// Returns `text` with U+FFFD in place of each U+0000. It is for text that
/// must be stored, such as a log entry, where a refusal loses more than the
/// character.
pub(crate) fn replace_nul(text: String) -> String {
    if text.has_nul() {
        text.replace(NUL, "\u{fffd}")
    } else {
        text
    }
}

/// A value that can have U+0000 in one of its texts.
trait HasNul {
    fn has_nul(&self) -> bool;
}

impl HasNul for str {
    fn has_nul(&self) -> bool {
        self.contains(NUL)
    }
}

impl HasNul for String {
    fn has_nul(&self) -> bool {
        self.as_str().has_nul()
    }
}

impl<T: HasNul> HasNul for Option<T> {
    fn has_nul(&self) -> bool {
        self.as_ref().is_some_and(HasNul::has_nul)
    }
}

impl<T: HasNul> HasNul for Vec<T> {
    fn has_nul(&self) -> bool {
        self.iter().any(HasNul::has_nul)
    }
}

impl<T: HasNul> HasNul for BTreeMap<String, T> {
    fn has_nul(&self) -> bool {
        self.iter().any(|(k, v)| k.has_nul() || v.has_nul())
    }
}

impl HasNul for Map<String, Value> {
    fn has_nul(&self) -> bool {
        self.iter().any(|(k, v)| k.has_nul() || v.has_nul())
    }
}

impl HasNul for Value {
    fn has_nul(&self) -> bool {
        match self {
            Self::String(s) => s.has_nul(),
            Self::Array(items) => items.iter().any(HasNul::has_nul),
            Self::Object(map) => map.has_nul(),
            Self::Null | Self::Bool(_) | Self::Number(_) => false,
        }
    }
}

/// Implements [`HasNul`] for a part of a row. The pattern names each field,
/// so a new field does not compile until it is in one of the two lists.
macro_rules! has_nul {
    ($type:ident { $($text:ident),+ $(; $($other:ident),+)? }) => {
        impl HasNul for $type {
            fn has_nul(&self) -> bool {
                let Self { $($text,)+ $($($other: _,)+)? } = self;
                false $(|| $text.has_nul())+
            }
        }
    };
}

has_nul!(Organization { id, display_name });
has_nul!(EndUser {
    id,
    email,
    display_name,
    tags,
    organization
});
has_nul!(ConnectionKey {
    provider_config_key,
    connection_id
});
has_nul!(IntegrationDefaults {
    user_scopes,
    authorization_params,
    connection_config
});
has_nul!(GrantIntegration { key, methods, paths, tools; write, rate });
has_nul!(GrantActor { issuer, subject });

/// Adds `check_text` to a row. The first list has the fields to check. The
/// second list has the fields that cannot have U+0000: ids, times, numbers,
/// sealed values, and hashes that San Mateo makes. As in [`has_nul`], a new
/// field must go in a list.
macro_rules! check_row {
    ($type:ident { $($text:ident),+ $(,)? } { $($other:ident),* $(,)? }) => {
        impl $type {
            /// Checks that no text of the row has U+0000. Each store calls
            /// it before a write.
            ///
            /// # Errors
            ///
            /// [`Error::Invalid`] with the name of the first such field.
            pub fn check_text(&self) -> Result<()> {
                let Self { $($text,)+ $($other: _,)* } = self;
                $(check(stringify!($text), $text)?;)+
                Ok(())
            }
        }
    };
}

check_row!(IntegrationRow {
    environment, unique_key, provider, display_name, client_id, scopes, custom,
} {
    client_secret, webhook_secret, allow_unverified_webhooks, created_at, updated_at,
});
check_row!(ConnectionRow {
    environment, provider_config_key, connection_id, provider, connection_config, metadata, tags,
    end_user, webhook_url_override,
} {
    id, credentials, credentials_expires_at, created_at, updated_at, last_fetched_at,
    last_refresh_success, last_refresh_failure, refresh_attempts, refresh_exhausted, version,
    refreshable,
});
check_row!(ConnectSessionRow {
    environment, end_user, organization, allowed_integrations, integrations_config_defaults, tags,
    webhook_url_override, reconnect,
} {
    id, token_hash, created_at, expires_at,
});
check_row!(OAuthSessionRow {
    environment, provider_config_key, connection_id, connection_config, redirect_uri,
} {
    state_hash, connect_session_id, code_verifier, created_at, expires_at,
});
check_row!(McpAuthRequestRow {
    environment, client_id, client_name, redirect_uri, code_challenge, resource, scope, state,
    approval,
} {
    id, created_at, expires_at, decided_at, code_hash, code_expires_at, code_used_at,
    client_refresh,
});
check_row!(McpAuthDecision { approval } { code_hash, code_expires_at });
check_row!(McpRefreshFamilyRow {
    environment, client_id, client_name, resource, approval, dpop_jkt,
} {
    id, access_id, created_at, expires_at, revoked_at,
});
check_row!(RecordWrite { external_id } { id, data, data_hash });
check_row!(SyncStateRow { sync_name, last_error } {
    connection, status, frequency_ms, paused, last_started_at, last_finished_at, last_success_at,
    last_counts, frequency_override_ms, checkpoint,
});
check_row!(ApiKeyRow { environment, display_name, scopes, dpop_jkt } {
    id, key_hash, created_at, last_used_at, expires_at,
});
check_row!(GrantRow {
    environment, display_name, end_user_id, integrations, dpop_jkt, actor,
} {
    id, parent_id, token_hash, expires_at, require_purpose, approval, max_uses, uses, created_at,
    revoked_at, last_used_at, require_dpop,
});
check_row!(GrantApprovalRow { environment, integration, method, path, goal, intent } {
    id, grant_id, call_hash, state, created_at, expires_at, decided_at, used_at,
});
check_row!(GrantCallRow { environment, integration, connection_id, method, path, goal, intent } {
    id, grant_id, status, verdict, at,
});

/// Checks the model and each row of a record batch.
///
/// # Errors
///
/// [`Error::Invalid`] when a text has U+0000. The store then writes no
/// record of the batch.
pub fn check_records(model: &str, rows: &[RecordWrite]) -> Result<()> {
    check("model", model)?;
    rows.iter().try_for_each(RecordWrite::check_text)
}

/// Puts U+FFFD in place of each U+0000 of a value that JSON can hold.
fn clean<T: HasNul + Serialize + DeserializeOwned>(value: &mut T) {
    fn walk(value: Value) -> Value {
        match value {
            Value::String(s) => Value::String(replace_nul(s)),
            Value::Array(items) => items.into_iter().map(walk).collect(),
            Value::Object(map) => map
                .into_iter()
                .map(|(k, v)| (replace_nul(k), walk(v)))
                .collect(),
            other => other,
        }
    }
    if value.has_nul()
        && let Ok(json) = serde_json::to_value(&*value)
        && let Ok(cleaned) = serde_json::from_value(walk(json))
    {
        *value = cleaned;
    }
}

impl ConnectionRow {
    /// Puts U+FFFD in place of each U+0000 in the fields of a caller.
    ///
    /// A row from before the rule can have the character in a SQLite file.
    /// A write of such a row for another reason, such as a refresh, must
    /// not fail on it: the provider has possibly used the old refresh token.
    pub(crate) fn without_nul(mut self) -> Self {
        clean(&mut self.connection_config);
        clean(&mut self.metadata);
        clean(&mut self.tags);
        clean(&mut self.end_user);
        clean(&mut self.webhook_url_override);
        self
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    #[test]
    fn the_message_names_the_field_and_not_the_text() {
        let e = check_text("note", "secret\0").unwrap_err();
        assert_eq!(
            e,
            Error::Invalid("note must not have the character U+0000".to_owned())
        );
        // The replacement character and the escape as text are good.
        check_text("note", "\u{fffd} \\u0000 \n").unwrap();
    }

    #[test]
    fn clean_changes_keys_and_values_only() {
        let mut v = json!({"a\0": ["b\0c", 1, null, {"d": "\0"}], "e": true});
        clean(&mut v);
        assert_eq!(
            v,
            json!({"a\u{fffd}": ["b\u{fffd}c", 1, null, {"d": "\u{fffd}"}], "e": true})
        );
    }

    proptest! {
        /// The check agrees with the escape in the JSON text, and `clean`
        /// gives a value that passes and does not change a good value.
        #[test]
        fn a_value_has_nul_when_its_json_text_has_the_escape(
            key in "[a\0]{0,3}",
            text in "[a\0]{0,3}",
            deep in any::<bool>(),
        ) {
            let inner = json!({ key: text });
            let mut v = if deep { json!([1, [inner]]) } else { inner };
            // No back slash is in the input, so the escape is U+0000.
            let has = v.to_string().contains("\\u0000");
            prop_assert_eq!(v.has_nul(), has);
            let before = v.clone();
            clean(&mut v);
            prop_assert!(!v.has_nul());
            prop_assert_eq!(v == before, !has);
        }
    }
}
