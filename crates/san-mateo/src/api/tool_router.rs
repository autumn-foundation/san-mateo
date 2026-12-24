//! The REST router that the tools of the two MCP servers call.

use std::sync::{Arc, OnceLock};

use axum::Router;

use super::router;
use crate::service::SanMateo;

/// The REST router for the tool calls of one API router.
///
/// To make the router costs much more than a call through it, so the first
/// tool call makes it and the next calls use it again. The router keeps
/// nothing of a request: the caller of a tool goes in the extensions of the
/// inner request.
#[derive(Clone)]
pub(super) struct ToolRouter(Arc<Inner>);

struct Inner {
    san: SanMateo,
    rest: OnceLock<Router>,
}

impl ToolRouter {
    /// Makes no router yet. Thus [`router`] can call this function.
    pub(super) fn new(san: SanMateo) -> Self {
        Self(Arc::new(Inner {
            san,
            rest: OnceLock::new(),
        }))
    }

    /// The router. The first call makes it.
    pub(super) fn get(&self) -> Router {
        self.0
            .rest
            .get_or_init(|| router(self.0.san.clone()))
            .clone()
    }
}
