//! The `AWS_SIGV4` mode (ADR 0063): the keys of a role in the account of the
//! end user, or access keys that the end user gives.
//!
//! The integration selects the form. With a client id and a client secret
//! (the access key of the owner), San Mateo assumes the role of the end user.
//! With none, the end user gives access keys.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde_json::{Map, Value};

use super::connect::Target;
use super::{ConnectOptions, ConnectSession, Connection, SanMateo, invalid};
use crate::aws::{self, Signer};
use crate::credentials::{AwsCredentials, Credentials};
use crate::error::{Error, Result};
use crate::model::ConnectionKey;
use crate::provider::{AuthMode, Provider};
use crate::secret::Secret;
use crate::store::IntegrationRow;
use crate::transport::{HttpRequest, HttpResponse};

/// The integration `custom` key with the AWS service, for example `s3`. It
/// wins over a value of the end user.
pub const AWS_SERVICE: &str = "service";
/// The integration `custom` key with the region for a connection that names
/// none.
pub const AWS_DEFAULT_REGION: &str = "defaultRegion";
/// The integration `custom` key with the region of STS. The default is
/// [`aws::sts_region`].
pub const AWS_STS_REGION: &str = "stsRegion";

/// The credential fields of the mode and their labels. `role_arn` is for an
/// integration with a client id. The others are for one with none.
pub(crate) const AWS_FIELDS: [(&str, &str); 3] = [
    ("role_arn", "Role ARN"),
    ("access_key_id", "Access key ID"),
    ("secret_access_key", "Secret access key"),
];

/// `true` when the integration assumes a role of the end user.
pub(crate) fn assumes_role(client_id: Option<&str>) -> bool {
    client_id.is_some_and(|id| !id.is_empty())
}

/// Refuses an AWS `custom` value that cannot be a name in a host.
pub(super) fn check_custom(custom: &BTreeMap<String, String>) -> Result<()> {
    let plain = |v: &str| {
        !v.is_empty()
            && v.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    // `service` is a common word: a non-AWS integration can have another
    // value. The connect call checks it.
    match custom.get(AWS_STS_REGION) {
        Some(v) if !plain(v) => Err(invalid(format!(
            "custom {AWS_STS_REGION} must be an AWS region"
        ))),
        _ => Ok(()),
    }
}

fn field(fields: &Map<String, Value>, name: &str) -> Option<String> {
    fields
        .get(name)
        .and_then(Value::as_str)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn required(fields: &Map<String, Value>, name: &str) -> Result<String> {
    field(fields, name).ok_or_else(|| Error::MissingField(name.to_owned()))
}

fn sts_error(code: &'static str, reply: &HttpResponse) -> Error {
    Error::Provider {
        code,
        status: Some(reply.status),
        message: aws::error_reply(&reply.body).map_or_else(
            || format!("HTTP {}", reply.status),
            |(kind, text)| format!("{kind}: {text}"),
        ),
    }
}

impl SanMateo {
    /// Signs a proxy request of a provider that uses AWS signatures.
    pub(super) fn aws_sign(
        &self,
        provider: &Provider,
        conn: &Connection,
        request: HttpRequest,
    ) -> Result<HttpRequest> {
        if aws::signing(provider).is_none() {
            return Ok(request);
        }
        let vars = Self::vars_for(&conn.credentials, &conn.connection_config, &conn.metadata);
        match aws::signer(provider, &vars)? {
            Some(signer) => signer.sign(request, self.now()),
            None => Ok(request),
        }
    }

    /// Sends a signed STS call. It gives each reply, also a refusal.
    async fn sts_call(
        &self,
        signer: &Signer,
        request: HttpRequest,
        code: &'static str,
    ) -> Result<HttpResponse> {
        let request = signer.sign(request, self.now())?;
        self.inner
            .transport
            .send(request)
            .await
            .map_err(|e| Error::Provider {
                code,
                status: None,
                message: e.to_string(),
            })
    }

    /// The signer of the owner, for STS in the partition of `role_arn`.
    fn sts_signer(&self, integration: &IntegrationRow, role_arn: &str) -> Result<Signer> {
        let access_key_id = integration
            .client_id
            .clone()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::MissingField("client_id".to_owned()))?;
        let secret_access_key = self
            .client_secret(integration)?
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::MissingField("client_secret".to_owned()))?;
        Ok(Signer {
            access_key_id,
            secret_access_key,
            session_token: None,
            region: integration
                .custom
                .get(AWS_STS_REGION)
                .cloned()
                .unwrap_or_else(|| aws::sts_region(role_arn).to_owned()),
            service: "sts".to_owned(),
        })
    }

    /// Assumes `role_arn` with `external_id`.
    async fn assume_role(
        &self,
        integration: &IntegrationRow,
        connection_id: &str,
        role_arn: &str,
        external_id: &str,
        code: &'static str,
    ) -> Result<AwsCredentials> {
        let signer = self.sts_signer(integration, role_arn)?;
        let name = aws::role_session_name(connection_id);
        let request = aws::assume_role_request(&signer.region, role_arn, &name, Some(external_id));
        let reply = self.sts_call(&signer, request, code).await?;
        if !(200..300).contains(&reply.status) {
            return Err(sts_error(code, &reply));
        }
        let keys = aws::role_keys(&reply.body).ok_or_else(|| Error::Provider {
            code,
            status: None,
            message: "the STS reply has no keys".to_owned(),
        })?;
        Ok(AwsCredentials {
            access_key_id: keys.access_key_id,
            secret_access_key: keys.secret_access_key,
            session_token: Some(keys.session_token),
            expires_at: Some(keys.expires_at),
            role_arn: Some(role_arn.to_owned()),
            external_id: Some(external_id.to_owned()),
        })
    }

    /// Assumes the role of a new connection, and checks that the role
    /// requires the external id.
    ///
    /// Each end user can type the ARN of another end user, and the keys of
    /// the owner open both roles. Only the external id tells them apart (the
    /// "confused deputy" of the AWS docs). A role that opens with no external
    /// id does not have that protection, so San Mateo refuses it.
    async fn new_role(
        &self,
        integration: &IntegrationRow,
        connection_id: &str,
        role_arn: &str,
        external_id: &str,
    ) -> Result<Credentials> {
        const CODE: &str = "token_exchange_failed";
        if !aws::is_role_arn(role_arn) {
            return Err(invalid(
                "role_arn must be an IAM role ARN (example: arn:aws:iam::123456789012:role/SanMateo)",
            ));
        }
        let creds = self
            .assume_role(integration, connection_id, role_arn, external_id, CODE)
            .await?;
        let signer = self.sts_signer(integration, role_arn)?;
        let name = aws::role_session_name(connection_id);
        let request = aws::assume_role_request(&signer.region, role_arn, &name, None);
        let reply = self.sts_call(&signer, request, CODE).await?;
        if (200..300).contains(&reply.status) {
            return Err(invalid(
                "the role does not require the external ID: add the condition sts:ExternalId to its trust policy",
            ));
        }
        // Only a refusal proves the condition. A rate limit or an outage does
        // not.
        if aws::error_reply(&reply.body).is_none_or(|(kind, _)| kind != "AccessDenied") {
            return Err(sts_error(CODE, &reply));
        }
        Ok(Credentials::AwsSigV4(creds))
    }

    /// Gets the next keys of a role.
    pub(super) async fn aws_refresh(
        &self,
        integration: &IntegrationRow,
        connection_id: &str,
        old: &AwsCredentials,
    ) -> Result<Credentials> {
        let (Some(role), Some(external_id)) = (&old.role_arn, &old.external_id) else {
            return Err(invalid("these credentials do not refresh"));
        };
        self.assume_role(
            integration,
            connection_id,
            role,
            external_id,
            "refresh_failed",
        )
        .await
        .map(Credentials::AwsSigV4)
    }

    /// Checks an imported role as a new one, and gives its keys. The owner's
    /// keys open the role at each refresh, and the scope of an import does
    /// not give those keys (ADR 0011). Other credentials stay as they are.
    pub(super) async fn import_aws_role(
        &self,
        integration: &IntegrationRow,
        connection_id: &str,
        credentials: Credentials,
    ) -> Result<Credentials> {
        let Credentials::AwsSigV4(AwsCredentials {
            role_arn: Some(role),
            external_id,
            ..
        }) = &credentials
        else {
            return Ok(credentials);
        };
        let external_id = external_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::MissingField("external_id".to_owned()))?;
        self.new_role(integration, connection_id, role, external_id)
            .await
    }

    /// Checks access keys with `GetCallerIdentity`. It does nothing for keys
    /// of a role, which STS just made, and for a store that is not AWS.
    pub(super) async fn verify_aws_keys(
        &self,
        provider: &Provider,
        credentials: &Credentials,
        cfg: &Map<String, Value>,
    ) -> Result<()> {
        if aws::signing(provider).is_none()
            || matches!(credentials, Credentials::AwsSigV4(c) if c.role_arn.is_some())
        {
            return Ok(());
        }
        let vars = Self::vars_for(credentials, cfg, &Map::new());
        let on_aws = provider
            .base_url()
            .map(|b| crate::template::render_url(b, &vars))
            .transpose()?
            .and_then(|b| crate::proxy::host_of(&b))
            .is_some_and(|h| aws::is_aws_host(&h));
        let Some(mut signer) = aws::signer(provider, &vars)?.filter(|_| on_aws) else {
            return Ok(());
        };
        aws::sts_region(&signer.region).clone_into(&mut signer.region);
        "sts".clone_into(&mut signer.service);
        let request = aws::caller_identity_request(&signer.region);
        let code = "connection_test_failed";
        let reply = self.sts_call(&signer, request, code).await?;
        if (200..300).contains(&reply.status) {
            Ok(())
        } else {
            Err(sts_error(code, &reply))
        }
    }

    /// The external id that a role must require for `session`.
    ///
    /// It is the same for each session of one end user, so the end user can
    /// make the role before the connect flow, and one role can serve more
    /// than one integration. Two end users never have the same one. A session
    /// with no end user has its own. A reconnect keeps the id of the stored
    /// connection.
    ///
    /// # Errors
    ///
    /// Store errors.
    pub async fn aws_external_id(&self, session: &ConnectSession) -> Result<String> {
        let env = &session.environment;
        let mut end_user = session.end_user.clone();
        if let Some(key) = &session.reconnect {
            let row = self.connection_row(env, key).await?;
            if let Credentials::AwsSigV4(AwsCredentials {
                external_id: Some(id),
                ..
            }) = self.open_credentials(&row)?
            {
                return Ok(id);
            }
            end_user = end_user.or(row.end_user);
        }
        let session_id = session.id.to_string();
        let (kind, id) = end_user
            .as_ref()
            .map_or(("session", session_id.as_str()), |u| {
                ("end_user", u.id.as_str())
            });
        let hash = self
            .inner
            .keys
            .keyed_hash("aws-external-id", &crate::crypto::aad(&[env, kind, id]));
        Ok(format!("sm-{}", &hash[..40]))
    }

    /// The external id of `session`, when one of its integrations assumes a
    /// role.
    pub(crate) async fn shown_external_id(
        &self,
        session: &ConnectSession,
    ) -> Result<Option<String>> {
        let keys = session.reconnect.as_ref().map_or_else(
            || session.allowed_integrations.clone(),
            |k| vec![k.provider_config_key.clone()],
        );
        let any = self
            .list_integrations(&session.environment)
            .await?
            .iter()
            .filter(|i| keys.is_empty() || keys.contains(&i.unique_key))
            .any(|i| {
                assumes_role(i.client_id.as_deref())
                    && self
                        .catalog()
                        .get(&i.provider)
                        .is_some_and(|p| p.auth_mode == AuthMode::AwsSigV4)
            });
        if any {
            self.aws_external_id(session).await.map(Some)
        } else {
            Ok(None)
        }
    }

    /// The connection config of an AWS connection: the values of the end
    /// user and of the session, and the `custom` values of the integration.
    fn aws_config(&self, t: &Target, mut user: Map<String, Value>) -> Result<Map<String, Value>> {
        let mut defaults = t.defaults.connection_config.clone();
        let custom = |key: &str| t.integration.custom.get(key).filter(|v| !v.is_empty());
        if let Some(service) = custom(AWS_SERVICE) {
            defaults
                .entry("service")
                .or_insert_with(|| Value::String(service.clone()));
        }
        if field(&user, "region").is_none() {
            user.remove("region");
            if let Some(region) = custom(AWS_DEFAULT_REGION) {
                defaults
                    .entry("region")
                    .or_insert_with(|| Value::String(region.clone()));
            }
        }
        self.connection_config(&t.provider, user, &defaults)
    }

    /// Makes an `AWS_SIGV4` connection.
    ///
    /// When the integration has a client id, `fields` has `role_arn`, and the
    /// role must require [`Self::aws_external_id`]. Else `fields` has
    /// `access_key_id` and `secret_access_key`, and can have `session_token`.
    ///
    /// # Errors
    ///
    /// Session errors, [`Error::MissingField`], [`Error::Invalid`] for a bad
    /// ARN or a role that does not require the external id,
    /// [`Error::Provider`] with `token_exchange_failed` when STS refuses the
    /// role, or with `connection_test_failed` when it refuses the keys.
    pub async fn connect_aws_sigv4(
        &self,
        token: &str,
        integration: &str,
        fields: Map<String, Value>,
        options: ConnectOptions,
    ) -> Result<Connection> {
        let t = self
            .target(token, integration, &[AuthMode::AwsSigV4])
            .await?;
        let cfg = self.aws_config(&t, options.connection_config)?;
        let key = ConnectionKey::new(integration, t.connection_id(self));
        let creds = if assumes_role(t.integration.client_id.as_deref()) {
            let role = required(&fields, "role_arn")?;
            let external_id = self.aws_external_id(&t.session).await?;
            self.new_role(&t.integration, &key.connection_id, &role, &external_id)
                .await?
        } else {
            Credentials::AwsSigV4(AwsCredentials {
                access_key_id: required(&fields, "access_key_id")?,
                secret_access_key: Secret::new(required(&fields, "secret_access_key")?),
                session_token: field(&fields, "session_token").map(Secret::new),
                expires_at: None::<DateTime<Utc>>,
                role_arn: None,
                external_id: None,
            })
        };
        // A connection that cannot sign must not be stored.
        aws::signer(&t.provider, &Self::vars_for(&creds, &cfg, &Map::new()))?;
        self.verify_credentials(&t.provider, &creds, &cfg).await?;
        let env = t.session.environment.clone();
        self.save_connection(&env, &key, &t.provider, creds, cfg, Some(&t.session), None)
            .await
    }
}
