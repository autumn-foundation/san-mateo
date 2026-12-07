//! Integrations declared in TOML.
//!
//! An app that embeds San Mateo, a hosted server, and a client of a hosted
//! server declare their integrations with the same section:
//!
//! ```toml
//! [san_mateo]
//! environment = "dev"
//! catalog = "providers.yaml"
//!
//! [[san_mateo.integration]]
//! key = "github"
//! provider = "github"
//! client_id = "Iv1.0123456789abcdef"
//! client_secret_env = "GITHUB_CLIENT_SECRET"
//! scopes = ["repo"]
//! ```
//!
//! A client of a hosted San Mateo names the remote instead. The remote
//! keeps the client secrets, so an integration has only `key` and
//! `provider`:
//!
//! ```toml
//! [san_mateo]
//! remote = { url = "https://sm.example.com", token_env = "SM_GRANT_TOKEN" }
//!
//! [[san_mateo.integration]]
//! key = "github"
//! provider = "github"
//! ```
//!
//! A secret never sits in the file. A `*_env` key names the environment
//! variable that holds it. [`SanMateo::apply_integrations`] reads it at
//! that time.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::PathBuf;

use serde::Deserialize;

use crate::error::{Error, Result};
use crate::secret::Secret;
use crate::service::{IntegrationPatch, NewIntegration, SanMateo};

/// The environment of a section with no `environment` key.
pub const DEFAULT_ENVIRONMENT: &str = "dev";

/// The `[san_mateo]` section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// The environment of the integrations. Default [`DEFAULT_ENVIRONMENT`].
    #[serde(default)]
    pub environment: Option<String>,
    /// The address of the connect pages and the OAuth callback, for an app
    /// that serves them itself.
    #[serde(default)]
    pub bind: Option<SocketAddr>,
    /// A Nango-format YAML file. Its providers join the built-in catalog.
    #[serde(default)]
    pub catalog: Option<PathBuf>,
    /// A hosted San Mateo that keeps the connections.
    #[serde(default)]
    pub remote: Option<RemoteSettings>,
    /// The integrations.
    #[serde(default, rename = "integration")]
    pub integrations: Vec<IntegrationSettings>,
}

/// A hosted San Mateo.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteSettings {
    /// The base URL of the remote API, `https` only.
    pub url: String,
    /// The variable that holds the grant token (`smg_...`).
    #[serde(alias = "bearer_env")]
    pub token_env: String,
}

/// One integration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntegrationSettings {
    /// The integration key (`provider_config_key`).
    pub key: String,
    /// The provider name in the catalog.
    pub provider: String,
    /// The OAuth client id.
    #[serde(default)]
    pub client_id: Option<String>,
    /// The variable that holds the OAuth client secret.
    #[serde(default)]
    pub client_secret_env: Option<String>,
    /// The scopes.
    #[serde(default)]
    pub scopes: Vec<String>,
}

/// What [`SanMateo::apply_integrations`] did to one integration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Applied {
    /// The integration was new.
    Created(String),
    /// The integration existed. Its client id and scopes now match, and its
    /// client secret too when the settings name a variable.
    Updated(String),
}

impl Settings {
    /// Parses a whole file as the section.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for TOML that does not parse or for settings that
    /// [`Settings::validate`] refuses.
    pub fn from_toml_str(text: &str) -> Result<Self> {
        let settings: Self =
            toml::from_str(text).map_err(|e| Error::Invalid(format!("san_mateo settings: {e}")))?;
        settings.validate()?;
        Ok(settings)
    }

    /// Reads the `[san_mateo]` table of a whole file. The file can hold
    /// other tables for the app. This function does not read them.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for TOML that does not parse, for a file with no
    /// `[san_mateo]` table, and for settings that [`Settings::validate`]
    /// refuses.
    pub fn from_document_str(text: &str) -> Result<Self> {
        #[derive(Deserialize)]
        struct Document {
            san_mateo: Option<Settings>,
        }
        let doc: Document =
            toml::from_str(text).map_err(|e| Error::Invalid(format!("san_mateo settings: {e}")))?;
        let settings = doc
            .san_mateo
            .ok_or_else(|| Error::Invalid("the file has no [san_mateo] table".to_owned()))?;
        settings.validate()?;
        Ok(settings)
    }

    /// The environment of the integrations.
    #[must_use]
    pub fn environment(&self) -> &str {
        self.environment.as_deref().unwrap_or(DEFAULT_ENVIRONMENT)
    }

    /// Checks the section. An app that deserializes the section inside its
    /// own config calls this after the parse.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] that names the key that is wrong:
    /// - an integration key that is empty, has a character other than
    ///   `A-Z a-z 0-9 . _ -`, or comes twice;
    /// - a `*_env` value that is not an upper-case variable name;
    /// - a remote URL that is not `https`;
    /// - in the remote mode, `bind`, `catalog`, `client_id`,
    ///   `client_secret_env` or `scopes`, which the remote keeps.
    pub fn validate(&self) -> Result<()> {
        if let Some(env) = &self.environment
            && !is_key(env)
        {
            return Err(invalid("environment", "must be a plain id"));
        }
        let mut seen = BTreeSet::new();
        for i in &self.integrations {
            if !is_key(&i.key) {
                return Err(invalid(
                    "integration.key",
                    "must be 1 to 100 of A-Z a-z 0-9 . _ -",
                ));
            }
            if !seen.insert(i.key.as_str()) {
                return Err(invalid("integration.key", "must be unique"));
            }
            if i.provider.trim().is_empty() {
                return Err(invalid("integration.provider", "must not be empty"));
            }
            if let Some(var) = &i.client_secret_env
                && !is_variable(var)
            {
                return Err(invalid(
                    "integration.client_secret_env",
                    "must be an upper-case variable name",
                ));
            }
        }
        if let Some(remote) = &self.remote {
            remote.validate()?;
            if self.bind.is_some() {
                return Err(remote_only("bind"));
            }
            if self.catalog.is_some() {
                return Err(remote_only("catalog"));
            }
            for i in &self.integrations {
                if i.client_id.is_some() {
                    return Err(remote_only("integration.client_id"));
                }
                if i.client_secret_env.is_some() {
                    return Err(remote_only("integration.client_secret_env"));
                }
                if !i.scopes.is_empty() {
                    return Err(remote_only("integration.scopes"));
                }
            }
        }
        Ok(())
    }
}

impl RemoteSettings {
    /// Checks the URL and the variable name.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] that names the key that is wrong.
    pub fn validate(&self) -> Result<()> {
        let url = url::Url::parse(&self.url)
            .map_err(|_| invalid("remote.url", "must be a URL such as https://sm.example.com"))?;
        if url.scheme() != "https" || url.host_str().is_none() {
            return Err(invalid("remote.url", "must be an https URL with a host"));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(invalid("remote.url", "must not hold a user or a password"));
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err(invalid("remote.url", "must have no query and no fragment"));
        }
        if !is_variable(&self.token_env) {
            return Err(invalid(
                "remote.token_env",
                "must be an upper-case variable name",
            ));
        }
        Ok(())
    }
}

fn invalid(key: &str, why: &str) -> Error {
    Error::Invalid(format!("san_mateo.{key}: {why}"))
}

fn remote_only(key: &str) -> Error {
    invalid(key, "is not allowed with remote: the remote keeps it")
}

/// Whether `s` is an integration key or an environment id.
fn is_key(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Whether `name` is a plain upper-case environment variable name.
fn is_variable(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_uppercase() || b == b'_')
        && bytes.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

impl SanMateo {
    /// Makes the integrations of `env` match `settings`: adds the new ones
    /// and updates the client id, the scopes and the client secret of the
    /// others. It never deletes an integration. `secret` reads a variable,
    /// for example `|k| std::env::var(k).ok()`.
    ///
    /// An integration with no `client_secret_env` keeps its sealed secret.
    ///
    /// # Errors
    ///
    /// - [`Error::Invalid`] that names the variable when a
    ///   `client_secret_env` variable is unset or empty. Then nothing
    ///   changes.
    /// - [`Error::Invalid`] when a stored integration has another provider.
    /// - The errors of [`SanMateo::create_integration`] and
    ///   [`SanMateo::update_integration`].
    pub async fn apply_integrations(
        &self,
        env: &str,
        settings: &[IntegrationSettings],
        secret: impl Fn(&str) -> Option<String>,
    ) -> Result<Vec<Applied>> {
        // Read every variable first, so that a missing one changes nothing.
        let mut secrets = Vec::with_capacity(settings.len());
        for i in settings {
            secrets.push(match &i.client_secret_env {
                Some(var) => Some(Secret::new(
                    secret(var)
                        .filter(|v| !v.trim().is_empty())
                        .ok_or_else(|| {
                            Error::Invalid(format!(
                                "integration {}: the variable {var} is unset",
                                i.key
                            ))
                        })?,
                )),
                None => None,
            });
        }
        let mut applied = Vec::with_capacity(settings.len());
        for (i, client_secret) in settings.iter().zip(secrets) {
            match self.get_integration(env, &i.key).await {
                Ok(current) if current.provider != i.provider => {
                    return Err(Error::Invalid(format!(
                        "integration {}: it is stored with provider {}, not {}",
                        i.key, current.provider, i.provider
                    )));
                }
                Ok(_) => {
                    let patch = IntegrationPatch {
                        // An empty id clears the stored one.
                        client_id: Some(i.client_id.clone().unwrap_or_default()),
                        client_secret,
                        scopes: Some(i.scopes.clone()),
                        ..IntegrationPatch::default()
                    };
                    self.update_integration(env, &i.key, patch).await?;
                    applied.push(Applied::Updated(i.key.clone()));
                }
                Err(Error::UnknownIntegration(_)) => {
                    let input = NewIntegration {
                        unique_key: i.key.clone(),
                        provider: i.provider.clone(),
                        client_id: i.client_id.clone(),
                        client_secret,
                        scopes: i.scopes.clone(),
                        ..NewIntegration::default()
                    };
                    self.create_integration(env, input).await?;
                    applied.push(Applied::Created(i.key.clone()));
                }
                Err(e) => return Err(e),
            }
        }
        Ok(applied)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const LOCAL: &str = r#"
environment = "prod"
bind = "127.0.0.1:3003"
catalog = "providers.yaml"

[[integration]]
key = "github"
provider = "github"
client_id = "Iv1.abc"
client_secret_env = "GITHUB_CLIENT_SECRET"
scopes = ["repo"]

[[integration]]
key = "pat"
provider = "github-pat"
"#;

    #[test]
    fn a_document_gives_its_san_mateo_table() {
        let doc = "[app]\nname = \"x\"\n\n[san_mateo]\nenvironment = \"prod\"\n\n\
                   [[san_mateo.integration]]\nkey = \"gh\"\nprovider = \"github\"\n";
        let s = Settings::from_document_str(doc).unwrap();
        assert_eq!(s.environment(), "prod");
        assert_eq!(s.integrations[0].key, "gh");
        let e = Settings::from_document_str("[app]\n").unwrap_err();
        assert!(e.to_string().contains("[san_mateo]"));
        let e = Settings::from_document_str("[san_mateo]\nbad = 1\n").unwrap_err();
        assert!(e.to_string().contains("unknown field"));
        let e = Settings::from_document_str("[san_mateo]\nenvironment = \"a b\"\n").unwrap_err();
        assert!(e.to_string().contains("san_mateo.environment"));
    }

    #[test]
    fn a_local_section_parses() {
        let s = Settings::from_toml_str(LOCAL).unwrap();
        assert_eq!(s.environment(), "prod");
        assert_eq!(s.integrations.len(), 2);
        assert_eq!(
            s.integrations[0].client_secret_env.as_deref(),
            Some("GITHUB_CLIENT_SECRET")
        );
        assert!(s.integrations[1].scopes.is_empty());
        assert_eq!(Settings::default().environment(), DEFAULT_ENVIRONMENT);
    }

    #[test]
    fn a_remote_section_parses_with_either_variable_key() {
        for key in ["token_env", "bearer_env"] {
            let text = format!(
                "remote = {{ url = \"https://sm.example.com/base\", {key} = \"SM_TOKEN\" }}\n\
                 [[integration]]\nkey = \"github\"\nprovider = \"github\"\n"
            );
            let s = Settings::from_toml_str(&text).unwrap();
            assert_eq!(s.remote.unwrap().token_env, "SM_TOKEN");
        }
    }

    #[test]
    fn bad_sections_name_the_key() {
        let remote = "remote = { url = \"https://sm.example.com\", token_env = \"T\" }\n";
        let one = "[[integration]]\nkey = \"github\"\nprovider = \"github\"\n";
        for (text, key) in [
            (
                "[[integration]]\nkey = \"\"\nprovider = \"x\"\n",
                "integration.key",
            ),
            (
                "[[integration]]\nkey = \"a b\"\nprovider = \"x\"\n",
                "integration.key",
            ),
            (&format!("{one}{one}"), "integration.key"),
            (
                "[[integration]]\nkey = \"a\"\nprovider = \" \"\n",
                "integration.provider",
            ),
            (
                "[[integration]]\nkey = \"a\"\nprovider = \"x\"\nclient_secret_env = \"lower\"\n",
                "integration.client_secret_env",
            ),
            ("environment = \"a/b\"\n", "environment"),
            (
                "remote = { url = \"http://sm.example.com\", token_env = \"T\" }\n",
                "remote.url",
            ),
            (
                "remote = { url = \"https://u:p@sm.example.com\", token_env = \"T\" }\n",
                "remote.url",
            ),
            (
                "remote = { url = \"https://sm.example.com/?a=1\", token_env = \"T\" }\n",
                "remote.url",
            ),
            (
                "remote = { url = \"not a url\", token_env = \"T\" }\n",
                "remote.url",
            ),
            (
                "remote = { url = \"https://sm.example.com\", token_env = \"t\" }\n",
                "remote.token_env",
            ),
            (&format!("bind = \"127.0.0.1:1\"\n{remote}"), "bind"),
            (&format!("catalog = \"c.yaml\"\n{remote}"), "catalog"),
            (
                &format!(
                    "{remote}[[integration]]\nkey = \"a\"\nprovider = \"x\"\nclient_id = \"i\"\n"
                ),
                "integration.client_id",
            ),
            (
                &format!(
                    "{remote}[[integration]]\nkey = \"a\"\nprovider = \"x\"\nclient_secret_env = \"S\"\n"
                ),
                "integration.client_secret_env",
            ),
            (
                &format!(
                    "{remote}[[integration]]\nkey = \"a\"\nprovider = \"x\"\nscopes = [\"r\"]\n"
                ),
                "integration.scopes",
            ),
        ] {
            let e = Settings::from_toml_str(text).unwrap_err().to_string();
            assert!(e.contains(&format!("san_mateo.{key}")), "{key}: {e}");
        }
    }

    #[test]
    fn an_unknown_key_and_a_secret_value_are_refused() {
        for text in [
            "unknown = 1\n",
            "[[integration]]\nkey = \"a\"\nprovider = \"x\"\nclient_secret = \"plain\"\n",
            "remote = { url = \"https://sm.example.com\", token = \"smg_plain\" }\n",
        ] {
            let e = Settings::from_toml_str(text).unwrap_err().to_string();
            assert!(e.contains("unknown field"), "{e}");
            assert!(!e.contains("smg_plain") || e.contains("unknown field `token`"));
        }
    }
}
