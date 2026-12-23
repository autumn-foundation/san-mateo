//! The `san-mateo:` camel component and its endpoint.

use std::sync::Arc;

use async_trait::async_trait;
use camel_api::{BoxProcessor, BoxProcessorExt, CamelError, Exchange};
use camel_component_api::{
    Component, ComponentCapabilities, ComponentContext, ComponentMetadata, Consumer, Endpoint,
    ProducerContext, RuntimeObservability,
};
use san_mateo::SanMateo;
use san_mateo::caller::ProviderCaller;

use crate::options::{EndpointOptions, Operation, uri_options};
use crate::producer::{Backend, Producer};
use crate::webhook::WebhookProducer;
use crate::{DEFAULT_MAX_BODY_SIZE, SCHEME};

/// The `san-mateo:` camel component. It is producer-only. An endpoint calls
/// the proxy, or with `operation=webhook` sends an event into the inbound
/// webhook path.
///
/// A component has a [`SanMateo`] ([`SanMateoComponent::new`]) or the caller
/// of one grant ([`SanMateoComponent::with_caller`]).
///
/// ```no_run
/// # fn demo(san: san_mateo::SanMateo) {
/// let component = san_mateo_camel::SanMateoComponent::new(san).environment("prod");
/// # let _ = component;
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct SanMateoComponent {
    backend: Backend,
    environment: Option<String>,
    max_body_size: usize,
}

impl SanMateoComponent {
    /// Makes a component for a San Mateo service. It has no default
    /// environment, so each URI must set `environment`.
    #[must_use]
    pub const fn new(san: SanMateo) -> Self {
        Self::with_backend(Backend::Service(san))
    }

    /// Makes a component that calls through a grant (ADR 0053): a
    /// [`GrantCaller`] in the same process, or a [`RemoteClient`] of a hosted
    /// San Mateo. The routes are the same for both.
    ///
    /// The grant picks the environment and the connection, so the component
    /// acts for one end user. An endpoint with `connectionId`,
    /// `environment`, `baseUrlOverride` or `operation=webhook` fails at route
    /// start.
    ///
    /// ```no_run
    /// # fn demo(
    /// #     token: san_mateo::Secret,
    /// #     net: std::sync::Arc<dyn san_mateo::HttpTransport>,
    /// # ) -> san_mateo::Result<()> {
    /// use std::sync::Arc;
    /// use san_mateo::caller::RemoteClient;
    /// use san_mateo_camel::SanMateoComponent;
    ///
    /// let caller = RemoteClient::new("https://sm.example.com", token, net)?;
    /// let component = SanMateoComponent::with_caller(Arc::new(caller));
    /// # let _ = component;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// [`GrantCaller`]: san_mateo::caller::GrantCaller
    /// [`RemoteClient`]: san_mateo::caller::RemoteClient
    #[must_use]
    pub const fn with_caller(caller: Arc<dyn ProviderCaller>) -> Self {
        Self::with_backend(Backend::Caller(caller))
    }

    const fn with_backend(backend: Backend) -> Self {
        Self {
            backend,
            environment: None,
            max_body_size: DEFAULT_MAX_BODY_SIZE,
        }
    }

    /// Sets the environment for URIs with no `environment` option. A
    /// component with a caller takes no environment: each endpoint then
    /// fails at route start.
    #[must_use]
    pub fn environment(mut self, environment: impl Into<String>) -> Self {
        self.environment = Some(environment.into());
        self
    }

    /// Sets the largest request body for URIs with no `maxBodySize` option.
    /// The default is [`crate::DEFAULT_MAX_BODY_SIZE`]. A value of 0 allows
    /// only an empty body.
    #[must_use]
    pub const fn max_body_size(mut self, bytes: usize) -> Self {
        self.max_body_size = bytes;
        self
    }

    /// Parses and checks the options of a `san-mateo:` URI.
    ///
    /// # Errors
    ///
    /// [`CamelError::InvalidUri`] for a URI problem. [`CamelError::Config`]
    /// when no environment is set or the environment does not exist, and
    /// when a component with a caller has an environment.
    pub fn endpoint_options(&self, uri: &str) -> Result<EndpointOptions, CamelError> {
        // Fail at route start, not at the first message.
        match &self.backend {
            Backend::Service(san) => {
                let options =
                    EndpointOptions::parse(uri, self.environment.as_deref(), self.max_body_size)?;
                san.environment(&options.environment).map_err(|_| {
                    CamelError::Config(format!(
                        "the San Mateo environment '{}' does not exist",
                        options.environment
                    ))
                })?;
                Ok(options)
            }
            Backend::Caller(_) if self.environment.is_some() => Err(CamelError::Config(
                "SanMateoComponent::environment does not work with \
                 SanMateoComponent::with_caller: the grant has the environment"
                    .to_owned(),
            )),
            Backend::Caller(_) => EndpointOptions::parse_for_caller(uri, self.max_body_size),
        }
    }
}

#[async_trait]
impl Component for SanMateoComponent {
    fn scheme(&self) -> &str {
        SCHEME
    }

    fn metadata(&self) -> ComponentMetadata {
        let mut metadata = ComponentMetadata::minimal(SCHEME)
            .with_description(
                "Calls provider APIs through the San Mateo proxy with stored, refreshed auth, or sends events into its inbound webhook path.",
            )
            .with_capabilities(ComponentCapabilities {
                supports_producer: true,
                ..ComponentCapabilities::default()
            })
            .with_uri_options(uri_options());
        env!("CARGO_PKG_VERSION").clone_into(&mut metadata.version);
        "san-mateo:integration".clone_into(&mut metadata.uri_syntax);
        metadata
    }

    fn create_endpoint(
        &self,
        uri: &str,
        _ctx: &dyn ComponentContext,
    ) -> Result<Box<dyn Endpoint>, CamelError> {
        let options = Arc::new(self.endpoint_options(uri)?);
        let send = match (&self.backend, options.operation) {
            (Backend::Service(san), Operation::Webhook) => {
                Send::Webhook(WebhookProducer::new(san.clone(), options))
            }
            // `endpoint_options` refuses a webhook endpoint with a caller.
            (backend, _) => Send::Proxy(Producer::new(backend.clone(), options)),
        };
        Ok(Box::new(SanMateoEndpoint {
            uri: uri.to_owned(),
            send,
        }))
    }
}

/// The producer of one endpoint, by its operation.
#[derive(Clone)]
enum Send {
    Proxy(Producer),
    Webhook(WebhookProducer),
}

impl Send {
    async fn send(self, exchange: Exchange) -> Result<Exchange, CamelError> {
        match self {
            Self::Proxy(p) => p.send(exchange).await,
            Self::Webhook(w) => w.send(exchange).await,
        }
    }
}

/// One `san-mateo:` endpoint.
struct SanMateoEndpoint {
    uri: String,
    send: Send,
}

impl Endpoint for SanMateoEndpoint {
    fn uri(&self) -> &str {
        &self.uri
    }

    fn create_consumer(
        &self,
        _rt: Arc<dyn RuntimeObservability>,
    ) -> Result<Box<dyn Consumer>, CamelError> {
        Err(CamelError::EndpointCreationFailed(format!(
            "{SCHEME}: is producer-only; use it in to(...), not in from(...)"
        )))
    }

    fn create_producer(
        &self,
        _rt: Arc<dyn RuntimeObservability>,
        _ctx: &ProducerContext,
    ) -> Result<BoxProcessor, CamelError> {
        let send = self.send.clone();
        Ok(BoxProcessor::from_fn(move |exchange| {
            let send = send.clone();
            async move { send.send(exchange).await }
        }))
    }
}
