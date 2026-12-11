//! Syncs and actions as WebAssembly guests (ADR 0032).
//!
//! A [`WasmSync`] or a [`WasmAction`] runs a WASM module in the sandbox of
//! `autumn-harvest-wasm`. The module never sees a token or a secret. It
//! reaches San Mateo only through named host calls, and each call runs as
//! the connection of the run:
//!
//! | Host call | Capability | Request | Response |
//! |---|---|---|---|
//! | `proxy` | [`WasmCapability::Proxy`] | `{"method", "endpoint", "headers"?, "params"?, "data"?, "retries"?}` | `{"status", "headers", "data"}` |
//! | `batch_save` | [`WasmCapability::Records`] | `{"model", "records"}` | the ids of each change |
//! | `batch_delete` | [`WasmCapability::Records`] | `{"model", "records"}` | the ids of each change |
//! | `get_checkpoint` | [`WasmCapability::Checkpoint`] | `{}` | the checkpoint or `null` |
//! | `save_checkpoint` | [`WasmCapability::Checkpoint`] | `{"checkpoint"}` | `null` |
//! | `clear_checkpoint` | [`WasmCapability::Checkpoint`] | `{}` | `null` |
//! | `metadata` | [`WasmCapability::Metadata`] | `{}` | the connection metadata |
//!
//! A function gets the capabilities that it declares and that its kind
//! allows ([`crate::policy::function_grants`]). An action never writes
//! records or a checkpoint. A sync writes only the models of its spec. A
//! call that the function did not get is denied in-band, and a guest that
//! imports anything else fails to start.
//!
//! # Guest ABI
//!
//! The guest exports `memory`, `alloc(len: i32) -> i32` and
//! `run(ptr: i32, len: i32) -> i64`, and imports
//! `harvest::host_call(name_ptr, name_len, req_ptr, req_len) -> i64`. Read
//! the `autumn-harvest-wasm` crate docs for the packing. The input of a
//! sync is
//! `{"kind": "sync", "environment", "connection_id", "provider_config_key",
//! "sync", "models", "last_sync_date"}`. The input of an action is
//! `{"kind": "action", "environment", "connection_id",
//! "provider_config_key", "action", "input"}`. The output of an action is
//! its result. A sync may return any JSON value.
//!
//! # Limits
//!
//! Each run has CPU fuel, a memory ceiling and a wall-clock ceiling
//! ([`WasmFunctionLimits`]). The guest runs on its own thread, so a busy
//! guest never blocks the async runtime. A dropped run cancels its guest.
//! The host keeps no journal across runs: an in-process run is not durable.

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use autumn_harvest_wasm::wasmtime::Module;
use autumn_harvest_wasm::{
    CancellationToken, HostCall, HostCallError, HostCallGrants, HostCallJournal, HostCallLimits,
    WasmEngine, WasmFailure, WasmLimits, invoke_journaled_with_limits,
};
use futures::StreamExt as _;
use futures::channel::{mpsc, oneshot};
use futures::future::{Either, select};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::error::{Error, Result};
use crate::functions::{
    ActionContext, ActionFunction, ActionSpec, SyncContext, SyncFunction, SyncSpec,
};
use crate::policy;
use crate::proxy::ProxyRequest;

/// A host capability that a WASM function can declare.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WasmCapability {
    /// The `proxy` host call.
    Proxy,
    /// The `batch_save` and `batch_delete` host calls. Syncs only.
    Records,
    /// The checkpoint host calls. Syncs only.
    Checkpoint,
    /// The `metadata` host call.
    Metadata,
}

impl WasmCapability {
    /// Every capability.
    pub const ALL: [Self; 4] = [Self::Proxy, Self::Records, Self::Checkpoint, Self::Metadata];

    /// The bit of the capability in [`crate::policy`].
    #[must_use]
    pub const fn bit(self) -> u8 {
        match self {
            Self::Proxy => policy::FN_CAP_PROXY,
            Self::Records => policy::FN_CAP_RECORDS,
            Self::Checkpoint => policy::FN_CAP_CHECKPOINT,
            Self::Metadata => policy::FN_CAP_METADATA,
        }
    }

    /// Parses a capability name: `proxy`, `records`, `checkpoint` or
    /// `metadata`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for another name.
    pub fn parse(name: &str) -> Result<Self> {
        match name {
            "proxy" => Ok(Self::Proxy),
            "records" => Ok(Self::Records),
            "checkpoint" => Ok(Self::Checkpoint),
            "metadata" => Ok(Self::Metadata),
            other => Err(Error::Invalid(format!("unknown WASM capability {other:?}"))),
        }
    }
}

fn mask(capabilities: &[WasmCapability]) -> u8 {
    capabilities.iter().fold(0, |m, c| m | c.bit())
}

/// The bounds of one run of a WASM function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WasmFunctionLimits {
    /// Fuel, memory and the wall-clock ceiling of the guest.
    pub sandbox: WasmLimits,
    /// The host-call budgets of one run.
    pub calls: HostCallLimits,
}

/// Most host calls of one run, by default.
pub const DEFAULT_MAX_HOST_CALLS: u32 = 1_024;
/// Largest request or response of one host call, by default: 4 MiB.
pub const DEFAULT_MAX_CALL_BYTES: usize = 4 * 1024 * 1024;
/// Largest sum of the host calls of one run, by default: 64 MiB.
pub const DEFAULT_MAX_RUN_BYTES: usize = 64 * 1024 * 1024;

impl Default for WasmFunctionLimits {
    fn default() -> Self {
        Self {
            sandbox: WasmLimits::default(),
            calls: HostCallLimits::new(
                DEFAULT_MAX_HOST_CALLS,
                DEFAULT_MAX_CALL_BYTES,
                DEFAULT_MAX_RUN_BYTES,
            )
            .unwrap_or_default(),
        }
    }
}

/// The shared WASM engine of a process. It compiles each module once.
#[derive(Clone)]
pub struct WasmHost {
    engine: Arc<WasmEngine>,
}

impl std::fmt::Debug for WasmHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasmHost")
            .field("cached_modules", &self.engine.cache_len())
            .finish_non_exhaustive()
    }
}

impl Default for WasmHost {
    fn default() -> Self {
        Self::new()
    }
}

impl WasmHost {
    /// Makes an engine. It starts one epoch thread for its life.
    #[must_use]
    pub fn new() -> Self {
        Self {
            engine: Arc::new(WasmEngine::new()),
        }
    }

    /// Compiles a module from WASM bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the bytes do not compile.
    pub fn load(&self, bytes: &[u8]) -> Result<WasmModule> {
        let hash = WasmEngine::compute_hash(bytes);
        let module = self
            .engine
            .get_or_compile(&hash, bytes)
            .map_err(|e| Error::Invalid(e.to_string()))?;
        Ok(WasmModule {
            engine: Arc::clone(&self.engine),
            module,
            hash,
        })
    }
}

/// A compiled WASM function module.
#[derive(Clone)]
pub struct WasmModule {
    engine: Arc<WasmEngine>,
    module: Arc<Module>,
    hash: String,
}

impl std::fmt::Debug for WasmModule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasmModule")
            .field("hash", &self.hash)
            .finish_non_exhaustive()
    }
}

impl WasmModule {
    /// The SHA-256 of the module bytes, in lower-case hex.
    #[must_use]
    pub fn hash(&self) -> &str {
        &self.hash
    }
}

/// A sync that runs a WASM module.
#[derive(Debug, Clone)]
pub struct WasmSync {
    spec: SyncSpec,
    module: WasmModule,
    declared: u8,
    limits: WasmFunctionLimits,
}

impl WasmSync {
    /// A sync with each capability and the default limits.
    #[must_use]
    pub fn new(spec: SyncSpec, module: WasmModule) -> Self {
        Self {
            spec,
            module,
            declared: mask(&WasmCapability::ALL),
            limits: WasmFunctionLimits::default(),
        }
    }

    /// Declares the capabilities of the sync. The sync gets only these.
    #[must_use]
    pub fn capabilities(mut self, capabilities: &[WasmCapability]) -> Self {
        self.declared = mask(capabilities);
        self
    }

    /// Sets the limits of each run.
    #[must_use]
    pub const fn limits(mut self, limits: WasmFunctionLimits) -> Self {
        self.limits = limits;
        self
    }

    /// The capability bits that a run gets.
    #[must_use]
    pub const fn grants(&self) -> u8 {
        policy::function_grants(true, self.declared)
    }
}

#[async_trait]
impl SyncFunction for WasmSync {
    fn spec(&self) -> SyncSpec {
        self.spec.clone()
    }

    async fn run(&self, ctx: &SyncContext) -> Result<()> {
        let input = json!({
            "kind": "sync",
            "environment": ctx.environment(),
            "connection_id": ctx.connection().connection_id,
            "provider_config_key": ctx.connection().provider_config_key,
            "sync": self.spec.name,
            "models": self.spec.models,
            "last_sync_date": ctx.last_sync_date().map(|d| d.to_rfc3339()),
        });
        let host = Served::Sync {
            ctx,
            models: &self.spec.models,
        };
        run_guest(&self.module, &self.limits, self.grants(), input, &host)
            .await
            .map(drop)
    }
}

/// An action that runs a WASM module.
#[derive(Debug, Clone)]
pub struct WasmAction {
    spec: ActionSpec,
    module: WasmModule,
    declared: u8,
    limits: WasmFunctionLimits,
}

impl WasmAction {
    /// An action with the proxy and metadata capabilities and the default
    /// limits.
    #[must_use]
    pub fn new(spec: ActionSpec, module: WasmModule) -> Self {
        Self {
            spec,
            module,
            declared: mask(&[WasmCapability::Proxy, WasmCapability::Metadata]),
            limits: WasmFunctionLimits::default(),
        }
    }

    /// Declares the capabilities of the action. The action gets the part
    /// of them that an action may hold.
    #[must_use]
    pub fn capabilities(mut self, capabilities: &[WasmCapability]) -> Self {
        self.declared = mask(capabilities);
        self
    }

    /// Sets the limits of each run.
    #[must_use]
    pub const fn limits(mut self, limits: WasmFunctionLimits) -> Self {
        self.limits = limits;
        self
    }

    /// The capability bits that a run gets.
    #[must_use]
    pub const fn grants(&self) -> u8 {
        policy::function_grants(false, self.declared)
    }
}

#[async_trait]
impl ActionFunction for WasmAction {
    fn spec(&self) -> ActionSpec {
        self.spec.clone()
    }

    async fn run(&self, ctx: &ActionContext, input: Value) -> Result<Value> {
        let input = json!({
            "kind": "action",
            "environment": ctx.environment(),
            "connection_id": ctx.connection().connection_id,
            "provider_config_key": ctx.connection().provider_config_key,
            "action": self.spec.name,
            "input": input,
        });
        run_guest(
            &self.module,
            &self.limits,
            self.grants(),
            input,
            &Served::Action(ctx),
        )
        .await
    }
}

/// One host call that the guest can make.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Proxy,
    BatchSave,
    BatchDelete,
    GetCheckpoint,
    SaveCheckpoint,
    ClearCheckpoint,
    Metadata,
}

impl Op {
    const ALL: [Self; 7] = [
        Self::Proxy,
        Self::BatchSave,
        Self::BatchDelete,
        Self::GetCheckpoint,
        Self::SaveCheckpoint,
        Self::ClearCheckpoint,
        Self::Metadata,
    ];

    const fn name(self) -> &'static str {
        match self {
            Self::Proxy => "proxy",
            Self::BatchSave => "batch_save",
            Self::BatchDelete => "batch_delete",
            Self::GetCheckpoint => "get_checkpoint",
            Self::SaveCheckpoint => "save_checkpoint",
            Self::ClearCheckpoint => "clear_checkpoint",
            Self::Metadata => "metadata",
        }
    }

    const fn capability(self) -> WasmCapability {
        match self {
            Self::Proxy => WasmCapability::Proxy,
            Self::BatchSave | Self::BatchDelete => WasmCapability::Records,
            Self::GetCheckpoint | Self::SaveCheckpoint | Self::ClearCheckpoint => {
                WasmCapability::Checkpoint
            }
            Self::Metadata => WasmCapability::Metadata,
        }
    }
}

/// The context that serves the host calls of one run.
enum Served<'a> {
    Sync {
        ctx: &'a SyncContext,
        models: &'a [String],
    },
    Action(&'a ActionContext),
}

/// The `proxy` request of a guest. A guest cannot set the base URL.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GuestProxy {
    method: String,
    endpoint: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    params: BTreeMap<String, String>,
    #[serde(default)]
    data: Option<Value>,
    #[serde(default)]
    retries: Option<u32>,
}

/// The `batch_save` and `batch_delete` request of a guest.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GuestBatch {
    model: String,
    records: Vec<Value>,
}

/// The `save_checkpoint` request of a guest.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GuestCheckpoint {
    checkpoint: Value,
}

fn decode<T: serde::de::DeserializeOwned>(op: Op, request: Value) -> Result<T> {
    serde_json::from_value(request)
        .map_err(|e| Error::Invalid(format!("bad {} request: {e}", op.name())))
}

/// A request error is final, so the guest gets it. Any other error fails
/// the run.
fn host_error(error: Error) -> HostCallError {
    match error {
        Error::Invalid(_) | Error::MissingField(_) | Error::Forbidden(_) => {
            HostCallError::Fatal(error.to_string())
        }
        other => HostCallError::Transient(other.to_string()),
    }
}

impl Served<'_> {
    async fn serve(&self, op: Op, request: Value) -> std::result::Result<Value, HostCallError> {
        self.serve_inner(op, request).await.map_err(host_error)
    }

    async fn serve_inner(&self, op: Op, request: Value) -> Result<Value> {
        match (op, self) {
            (Op::Proxy, _) => self.proxy(decode(op, request)?).await,
            (Op::Metadata, Self::Sync { ctx, .. }) => ctx.metadata().await,
            (Op::Metadata, Self::Action(ctx)) => ctx.metadata().await,
            (Op::BatchSave | Op::BatchDelete, Self::Sync { ctx, models }) => {
                let batch: GuestBatch = decode(op, request)?;
                if !models.contains(&batch.model) {
                    return Err(Error::Forbidden(format!(
                        "the sync does not declare the model {:?}",
                        batch.model
                    )));
                }
                let out = if op == Op::BatchSave {
                    ctx.batch_save(&batch.model, batch.records).await?
                } else {
                    ctx.batch_delete(&batch.model, batch.records).await?
                };
                serde_json::to_value(out).map_err(|e| Error::Internal(e.to_string()))
            }
            (Op::GetCheckpoint, Self::Sync { ctx, .. }) => {
                Ok(ctx.get_checkpoint().await?.unwrap_or(Value::Null))
            }
            (Op::SaveCheckpoint, Self::Sync { ctx, .. }) => {
                let body: GuestCheckpoint = decode(op, request)?;
                ctx.save_checkpoint(body.checkpoint).await?;
                Ok(Value::Null)
            }
            (Op::ClearCheckpoint, Self::Sync { ctx, .. }) => {
                ctx.clear_checkpoint().await?;
                Ok(Value::Null)
            }
            (_, Self::Action(_)) => Err(Error::Forbidden(format!(
                "an action cannot call {}",
                op.name()
            ))),
        }
    }

    async fn proxy(&self, guest: GuestProxy) -> Result<Value> {
        let mut request = ProxyRequest::new(&guest.method, guest.endpoint);
        for (name, value) in guest.headers {
            request = request.header(&name, value);
        }
        for (name, value) in guest.params {
            request = request.query(&name, value);
        }
        if let Some(data) = &guest.data {
            request = request.json(data);
        }
        if let Some(retries) = guest.retries {
            request.retries = retries;
        }
        let response = match self {
            Self::Sync { ctx, .. } => ctx.proxy(request).await?,
            Self::Action(ctx) => ctx.proxy(request).await?,
        };
        let headers: BTreeMap<String, String> = response.headers.iter().cloned().collect();
        let data = serde_json::from_slice::<Value>(&response.body).unwrap_or_else(|_| {
            Value::String(String::from_utf8_lossy(&response.body).into_owned())
        });
        Ok(json!({ "status": response.status, "headers": headers, "data": data }))
    }
}

/// One host call on its way from the guest thread to the async side.
type Call = (
    Op,
    Value,
    oneshot::Sender<std::result::Result<Value, HostCallError>>,
);

fn stopped() -> HostCallError {
    HostCallError::Transient("the function host stopped".to_owned())
}

/// The grants of one run: each granted call goes over `tx` to the async
/// side, and the guest thread waits for its answer.
fn grants_for(grants: u8, tx: &mpsc::UnboundedSender<Call>) -> HostCallGrants {
    let mut out = HostCallGrants::new();
    for op in Op::ALL {
        if !policy::function_may(grants, op.capability().bit()) {
            continue;
        }
        let tx = tx.clone();
        out = out.grant(op.name(), move |call: &HostCall<'_>| {
            let (reply, answer) = oneshot::channel();
            tx.unbounded_send((op, call.request.clone(), reply))
                .map_err(|_| stopped())?;
            futures::executor::block_on(answer).unwrap_or_else(|_| Err(stopped()))
        });
    }
    out
}

fn failed(failure: &WasmFailure) -> Error {
    Error::Function(format!("the WASM function failed: {failure}"))
}

/// Runs a guest on its own thread and serves its host calls here.
async fn run_guest(
    module: &WasmModule,
    limits: &WasmFunctionLimits,
    grants: u8,
    input: Value,
    served: &Served<'_>,
) -> Result<Value> {
    let (tx, mut calls) = mpsc::unbounded::<Call>();
    let host_grants = grants_for(grants, &tx);
    drop(tx);
    let cancel = CancellationToken::new();
    // A dropped run cancels its guest within one epoch tick.
    let _stop = cancel.clone().drop_guard();
    let (done_tx, mut done) = oneshot::channel();
    let engine = Arc::clone(&module.engine);
    let compiled = Arc::clone(&module.module);
    let limits = *limits;
    std::thread::Builder::new()
        .name("san-mateo-wasm".to_owned())
        .spawn(move || {
            let run = invoke_journaled_with_limits(
                &engine,
                &compiled,
                &input,
                &host_grants,
                &limits.sandbox,
                limits.calls,
                None,
                HostCallJournal::default(),
                Some(&cancel),
            );
            drop(host_grants);
            let _ = done_tx.send(run.result);
        })
        .map_err(|e| Error::Internal(format!("cannot start the WASM thread: {e}")))?;
    let result = loop {
        match select(calls.next(), &mut done).await {
            Either::Left((Some((op, request, reply)), _)) => {
                let _ = reply.send(served.serve(op, request).await);
            }
            Either::Left((None, _)) => break (&mut done).await,
            Either::Right((result, _)) => break result,
        }
    };
    match result {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(failure)) => Err(failed(&failure)),
        Err(_) => Err(Error::Internal("the WASM thread stopped".to_owned())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_names_parse() {
        for (name, cap) in [
            ("proxy", WasmCapability::Proxy),
            ("records", WasmCapability::Records),
            ("checkpoint", WasmCapability::Checkpoint),
            ("metadata", WasmCapability::Metadata),
        ] {
            assert_eq!(WasmCapability::parse(name).ok(), Some(cap));
        }
        assert!(matches!(
            WasmCapability::parse("fs"),
            Err(Error::Invalid(_))
        ));
    }

    #[test]
    fn each_op_maps_to_one_capability() {
        assert_eq!(mask(&WasmCapability::ALL), policy::FN_SYNC_CAPS);
        let action = policy::function_grants(false, mask(&WasmCapability::ALL));
        let allowed: Vec<&str> = Op::ALL
            .iter()
            .filter(|op| policy::function_may(action, op.capability().bit()))
            .map(|op| op.name())
            .collect();
        assert_eq!(allowed, ["proxy", "metadata"]);
    }

    #[test]
    fn default_limits_raise_the_call_budgets() {
        let limits = WasmFunctionLimits::default();
        assert_eq!(limits.calls.max_calls(), DEFAULT_MAX_HOST_CALLS);
        assert_eq!(limits.calls.max_call_bytes(), DEFAULT_MAX_CALL_BYTES);
        assert_eq!(limits.calls.max_journal_bytes(), DEFAULT_MAX_RUN_BYTES);
    }

    #[test]
    fn a_request_error_is_final_and_a_store_error_is_not() {
        assert!(matches!(
            host_error(Error::Invalid("x".into())),
            HostCallError::Fatal(_)
        ));
        assert!(matches!(
            host_error(Error::Store("x".into())),
            HostCallError::Transient(_)
        ));
    }

    #[test]
    fn a_module_that_does_not_compile_is_invalid() {
        let host = WasmHost::new();
        assert!(matches!(host.load(b"junk"), Err(Error::Invalid(_))));
        assert!(format!("{host:?}").contains("cached_modules"));
    }
}
