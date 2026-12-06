//! Harvest workflows for San Mateo.
//!
//! A harvest schedule is unique for each workflow name. So a schedule for
//! each connection is not possible. [`san_mateo_sync_loop`] is an entity
//! workflow for one (connection, sync). It runs the sync, waits with a
//! durable timer, and loops. It calls `continue_as_new` from time to time, so
//! its history stays small. [`san_mateo_refresh_sweep`] runs one refresh
//! sweep. Give it one harvest schedule.
//!
//! The workflow bodies use no wall clock and no network. All I/O is in the
//! activities.

use std::time::Duration;

use autumn_harvest::context::WorkflowContext;
use autumn_harvest::failure::WorkflowFailure;
use autumn_harvest::prelude::workflow;
use autumn_harvest::{HarvestError, HarvestResult};
use san_mateo::ConnectionKey;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::activities::{
    RefreshDueInput, RefreshDueOutput, RunSyncInput, SyncRunOutput, san_mateo_refresh_due_info,
    san_mateo_run_sync_info,
};
use crate::failure::INVALID_INPUT_ERROR;

/// The shortest time between two sync runs. A shorter frequency becomes this
/// value. The San Mateo scheduler uses the same minimum.
pub const MIN_FREQUENCY_SECS: u64 = 30;

/// The default number of sync runs before `continue_as_new`.
pub const DEFAULT_ITERATIONS_BEFORE_CONTINUE: u32 = 100;

/// The prefix of the workflow id of a sync loop.
pub const SYNC_WORKFLOW_ID_PREFIX: &str = "san-mateo-sync:";

/// The error type of a harvest error that is not an activity failure, for
/// example a cancel.
pub const WORKFLOW_ERROR: &str = "san_mateo.workflow";

/// The queue that a workflow of this crate sends its activities to.
///
/// JSON: `"default"`, `"workflow"` or `{"named": "<queue>"}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityQueue {
    /// The harvest default queue, `default`. An input with no
    /// `activity_queue` uses it, as in the versions before this field.
    #[default]
    Default,
    /// The queue of the workflow run (`ctx.queue_name()`).
    Workflow,
    /// This queue. An empty name fails with `san_mateo.invalid_input`.
    Named(String),
}

impl ActivityQueue {
    /// Returns `true` for [`ActivityQueue::Default`].
    #[must_use]
    pub const fn is_default(&self) -> bool {
        matches!(self, Self::Default)
    }

    /// Returns the queue override for `execute_activity_with_opts`. `None`
    /// is the harvest default queue.
    #[must_use]
    pub fn resolve<'a>(&'a self, workflow_queue: &'a str) -> Option<&'a str> {
        match self {
            Self::Default => None,
            Self::Workflow => Some(workflow_queue),
            Self::Named(queue) => Some(queue),
        }
    }

    fn check(&self) -> Result<(), WorkflowFailure> {
        match self {
            Self::Named(queue) if queue.trim().is_empty() => Err(WorkflowFailure::new(
                INVALID_INPUT_ERROR,
                "the activity queue has an empty name",
            )
            .non_retryable()),
            _ => Ok(()),
        }
    }
}

/// The input of [`san_mateo_sync_loop`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncLoopInput {
    /// The environment id.
    pub environment: String,
    /// The integration key.
    pub provider_config_key: String,
    /// The connection id.
    pub connection_id: String,
    /// The sync name.
    pub sync_name: String,
    /// The time between two runs, in seconds.
    pub frequency_secs: u64,
    /// The number of runs before `continue_as_new`. Default:
    /// [`DEFAULT_ITERATIONS_BEFORE_CONTINUE`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iterations_before_continue: Option<u32>,
    /// The key of the harvest concurrency limit: one for each (environment,
    /// connection, sync). [`SyncLoopInput::new`] sets it. An input with an
    /// empty key fails.
    #[serde(default)]
    pub sync_key: String,
    /// Successful runs in earlier executions of this loop.
    #[serde(default)]
    pub total_runs: u64,
    /// Failed runs in earlier executions of this loop.
    #[serde(default)]
    pub total_failures: u64,
    /// The queue of the `san_mateo_run_sync` activities. Default: the
    /// harvest queue `default`.
    #[serde(default, skip_serializing_if = "ActivityQueue::is_default")]
    pub activity_queue: ActivityQueue,
}

impl SyncLoopInput {
    /// Makes an input. It sets [`Self::sync_key`].
    #[must_use]
    pub fn new(
        environment: impl Into<String>,
        key: &ConnectionKey,
        sync_name: impl Into<String>,
        frequency: Duration,
    ) -> Self {
        let mut input = Self {
            environment: environment.into(),
            provider_config_key: key.provider_config_key.clone(),
            connection_id: key.connection_id.clone(),
            sync_name: sync_name.into(),
            frequency_secs: frequency.as_secs(),
            iterations_before_continue: None,
            sync_key: String::new(),
            total_runs: 0,
            total_failures: 0,
            activity_queue: ActivityQueue::Default,
        };
        input.sync_key = input.sync_key_of();
        input
    }

    /// Sets [`Self::iterations_before_continue`].
    #[must_use]
    pub const fn iterations_before_continue(mut self, iterations: u32) -> Self {
        self.iterations_before_continue = Some(iterations);
        self
    }

    /// Sets [`Self::activity_queue`].
    #[must_use]
    pub fn activity_queue(mut self, queue: ActivityQueue) -> Self {
        self.activity_queue = queue;
        self
    }

    /// Returns the connection key.
    #[must_use]
    pub fn key(&self) -> ConnectionKey {
        ConnectionKey::new(&self.provider_config_key, &self.connection_id)
    }

    /// Returns the sync key of this (environment, connection, sync).
    ///
    /// The key is a JSON array of the four ids, so two different syncs never
    /// have the same key.
    #[must_use]
    pub fn sync_key_of(&self) -> String {
        json!([
            self.environment,
            self.provider_config_key,
            self.connection_id,
            self.sync_name
        ])
        .to_string()
    }

    /// Returns a stable workflow id for this loop.
    ///
    /// Start the loop with this id and a harvest id conflict policy that
    /// rejects a second live run. Then each (connection, sync) has one loop.
    #[must_use]
    pub fn workflow_id(&self) -> String {
        format!("{SYNC_WORKFLOW_ID_PREFIX}{}", self.sync_key_of())
    }

    fn run_input(&self) -> RunSyncInput {
        RunSyncInput::new(&self.environment, &self.key(), &self.sync_name)
    }

    const fn output(&self, stopped_by: Option<String>) -> SyncLoopOutput {
        SyncLoopOutput {
            total_runs: self.total_runs,
            total_failures: self.total_failures,
            stopped_by,
        }
    }

    fn check(&self) -> Result<(), WorkflowFailure> {
        for (name, value) in [
            ("environment", &self.environment),
            ("provider_config_key", &self.provider_config_key),
            ("connection_id", &self.connection_id),
            ("sync_name", &self.sync_name),
            // The concurrency key. Empty, it joins all such loops in one limit.
            ("sync_key", &self.sync_key),
        ] {
            if value.is_empty() {
                return Err(WorkflowFailure::new(
                    INVALID_INPUT_ERROR,
                    format!("the sync loop input has an empty {name}"),
                )
                .non_retryable());
            }
        }
        self.activity_queue.check()
    }
}

/// The output of [`san_mateo_sync_loop`] when the loop stops.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncLoopOutput {
    /// Successful runs in all executions of this loop.
    pub total_runs: u64,
    /// Failed runs in all executions of this loop.
    pub total_failures: u64,
    /// The error type that stopped the loop, if any.
    pub stopped_by: Option<String>,
}

/// Run failures that are the same on each later run.
const STOPPING_ERRORS: &[&str] = &[
    "san_mateo.unknown_connection",
    "san_mateo.unknown_function",
    "san_mateo.unknown_provider_config",
    "san_mateo.invalid_body",
    INVALID_INPUT_ERROR,
];

/// Returns `true` when a run failure with this error type stops the sync
/// loop. These failures stay the same on each later run: the connection, the
/// integration, the environment or the sync is gone.
#[must_use]
pub fn stops_sync_loop(error_type: &str) -> bool {
    STOPPING_ERRORS.contains(&error_type)
}

/// The error type of a sync run that did not end in time.
pub const RUN_TIMEOUT_ERROR: &str = "san_mateo.run_timeout";

/// Returns the error type of a failed sync run, or `None` for a harvest
/// error that is not a run failure, for example a cancel.
const fn run_failure_type(error: &HarvestError) -> Option<&str> {
    match error {
        // A long run can pass the next time, so a timeout does not end the loop.
        HarvestError::Timeout { .. } => Some(RUN_TIMEOUT_ERROR),
        other => other.activity_error_type(),
    }
}

/// Returns the workflow failure for a harvest error. An activity failure
/// keeps its error type.
fn harvest_failure(error: &HarvestError) -> WorkflowFailure {
    let failure = WorkflowFailure::new(
        error.activity_error_type().unwrap_or(WORKFLOW_ERROR),
        error.to_string(),
    );
    match error.activity_details() {
        Some(details) => failure.with_details(details.clone()),
        None => failure,
    }
}

/// Runs one sync for one connection in a durable loop.
///
/// Each iteration runs `san_mateo_run_sync`, then waits for the frequency
/// with a durable timer. A failed or timed-out run does not stop the loop,
/// except for the failures of [`stops_sync_loop`]. After
/// [`SyncLoopInput::iterations_before_continue`] runs, or when harvest asks
/// for it, the loop calls `continue_as_new` with the totals. The harvest
/// concurrency limit on `sync_key` lets one task run at a time for each
/// (connection, sync).
///
/// # Errors
///
/// A non-retryable `san_mateo.invalid_input` failure for an input with an
/// empty id. A `san_mateo.workflow` failure for a harvest error that is not
/// an activity failure, for example a cancel.
#[workflow(concurrency(key = "input.sync_key", limit = 1))]
pub async fn san_mateo_sync_loop(
    ctx: &WorkflowContext,
    input: SyncLoopInput,
) -> Result<SyncLoopOutput, WorkflowFailure> {
    input.check()?;
    let mut state = input;
    let every = state.frequency_secs.max(MIN_FREQUENCY_SECS);
    let iterations = state
        .iterations_before_continue
        .unwrap_or(DEFAULT_ITERATIONS_BEFORE_CONTINUE)
        .max(1);
    let run = state.run_input();
    let queue = state
        .activity_queue
        .resolve(ctx.queue_name())
        .map(str::to_owned);
    for i in 0..iterations {
        ctx.check_cancellation().map_err(|e| harvest_failure(&e))?;
        let result: HarvestResult<SyncRunOutput> = ctx
            .execute_activity_with_opts(
                &san_mateo_run_sync_info(),
                &run,
                queue.as_deref(),
                None,
                None,
            )
            .await;
        // The frequency of the connection, when the run reports one.
        let mut wait = every;
        match result {
            Ok(out) => {
                state.total_runs = state.total_runs.saturating_add(1);
                if let Some(f) = out.frequency_secs {
                    wait = f.max(MIN_FREQUENCY_SECS);
                }
            }
            Err(e) => {
                let Some(error_type) = run_failure_type(&e) else {
                    return Err(harvest_failure(&e));
                };
                state.total_failures = state.total_failures.saturating_add(1);
                if stops_sync_loop(error_type) {
                    ctx.log_warn(&format!("the sync loop stops: {error_type}"));
                    return Ok(state.output(Some(error_type.to_owned())));
                }
                ctx.log_warn(&format!("a sync run failed: {error_type}"));
            }
        }
        ctx.timer(&format!("san-mateo-sync-wait-{i}"), wait)
            .await
            .map_err(|e| harvest_failure(&e))?;
        // Harvest asks for a new run when the history or the run time is large.
        if ctx.should_continue_as_new() {
            break;
        }
    }
    let next = serde_json::to_value(&state)
        .map_err(|e| WorkflowFailure::new(WORKFLOW_ERROR, e.to_string()))?;
    ctx.continue_as_new(next)
        .await
        .map_err(|e| harvest_failure(&e))?;
    Ok(state.output(None))
}

/// The input of [`san_mateo_refresh_sweep`]: the input of the activity and
/// its queue. The JSON of a [`RefreshDueInput`] is a valid input.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshSweepInput {
    /// The input of `san_mateo_refresh_due`.
    #[serde(flatten)]
    pub due: RefreshDueInput,
    /// The queue of the `san_mateo_refresh_due` activity. Default: the
    /// harvest queue `default`.
    #[serde(default, skip_serializing_if = "ActivityQueue::is_default")]
    pub activity_queue: ActivityQueue,
}

impl From<RefreshDueInput> for RefreshSweepInput {
    fn from(due: RefreshDueInput) -> Self {
        Self {
            due,
            activity_queue: ActivityQueue::Default,
        }
    }
}

/// Runs one refresh sweep: `san_mateo_refresh_due`.
///
/// Give this workflow one harvest schedule, for example every 5 minutes. A
/// `null` input uses the defaults of [`RefreshSweepInput`].
///
/// # Errors
///
/// A failure with the error type of the activity when the sweep fails. A
/// non-retryable `san_mateo.invalid_input` failure for an empty queue name.
#[workflow]
pub async fn san_mateo_refresh_sweep(
    ctx: &WorkflowContext,
    input: Option<RefreshSweepInput>,
) -> Result<RefreshDueOutput, WorkflowFailure> {
    let input = input.unwrap_or_default();
    input.activity_queue.check()?;
    let queue = input.activity_queue.resolve(ctx.queue_name());
    ctx.execute_activity_with_opts(&san_mateo_refresh_due_info(), input.due, queue, None, None)
        .await
        .map_err(|e| harvest_failure(&e))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use serde_json::json;

    fn input() -> SyncLoopInput {
        SyncLoopInput::new(
            "dev",
            &ConnectionKey::new("crm", "c-1"),
            "contacts",
            Duration::from_secs(300),
        )
    }

    #[test]
    fn new_sets_the_sync_key() {
        let i = input();
        assert_eq!(i.frequency_secs, 300);
        assert_eq!(i.iterations_before_continue, None);
        assert_eq!(i.sync_key, i.sync_key_of());
        assert_eq!(i.sync_key, r#"["dev","crm","c-1","contacts"]"#);
        assert_eq!(i.key(), ConnectionKey::new("crm", "c-1"));
        assert_eq!(i.total_runs, 0);
        let i = i.iterations_before_continue(7);
        assert_eq!(i.iterations_before_continue, Some(7));
    }

    #[test]
    fn workflow_ids_are_stable_and_distinct() {
        let a = input();
        assert_eq!(a.workflow_id(), input().workflow_id());
        assert!(a.workflow_id().starts_with(SYNC_WORKFLOW_ID_PREFIX));
        let b = SyncLoopInput::new(
            "dev",
            &ConnectionKey::new("crm", "c-1"),
            "deals",
            Duration::from_secs(300),
        );
        assert_ne!(a.workflow_id(), b.workflow_id());
        // Separators in ids do not make two keys the same.
        let c = SyncLoopInput::new(
            "dev",
            &ConnectionKey::new("crm/c", "1"),
            "contacts",
            Duration::from_secs(1),
        );
        let d = SyncLoopInput::new(
            "dev",
            &ConnectionKey::new("crm", "c/1"),
            "contacts",
            Duration::from_secs(1),
        );
        assert_ne!(c.sync_key, d.sync_key);
    }

    #[test]
    fn input_json_defaults() {
        let i: SyncLoopInput = serde_json::from_value(json!({
            "environment": "dev",
            "provider_config_key": "crm",
            "connection_id": "c-1",
            "sync_name": "contacts",
            "frequency_secs": 60
        }))
        .unwrap();
        assert_eq!(i.sync_key, "");
        assert_eq!(i.total_runs, 0);
        assert_eq!(i.total_failures, 0);
        assert_eq!(i.iterations_before_continue, None);
    }

    #[test]
    fn stopping_failures() {
        for t in [
            "san_mateo.unknown_connection",
            "san_mateo.unknown_function",
            "san_mateo.unknown_provider_config",
            "san_mateo.invalid_body",
            "san_mateo.invalid_input",
        ] {
            assert!(stops_sync_loop(t), "{t}");
        }
        for t in [
            "san_mateo.sync_failed",
            "san_mateo.conflict",
            "san_mateo.config",
            "san_mateo.upstream_error",
            "san_mateo.http_503",
            "Error",
            "CircuitOpen",
        ] {
            assert!(!stops_sync_loop(t), "{t}");
        }
    }

    #[test]
    fn run_failure_types() {
        use autumn_harvest::TimeoutType;
        use autumn_harvest::failure::{ActivityFailure, IntoActivityErrorString};

        let timeout = HarvestError::Timeout {
            timeout_type: TimeoutType::StartToClose,
            task_name: "san_mateo_run_sync".into(),
        };
        assert_eq!(run_failure_type(&timeout), Some(RUN_TIMEOUT_ERROR));
        let payload = ActivityFailure::retryable("san_mateo.sync_failed", "x").into_error_payload();
        let failed = HarvestError::activity_failed("san_mateo_run_sync", 3, &payload);
        assert_eq!(run_failure_type(&failed), Some("san_mateo.sync_failed"));
        assert_eq!(
            run_failure_type(&HarvestError::Cancelled("stop".into())),
            None
        );
        assert!(!stops_sync_loop(RUN_TIMEOUT_ERROR));
    }

    #[test]
    fn activity_queue_json_and_resolve() {
        for (queue, text) in [
            (ActivityQueue::Default, json!("default")),
            (ActivityQueue::Workflow, json!("workflow")),
            (ActivityQueue::Named("q".into()), json!({"named": "q"})),
        ] {
            assert_eq!(serde_json::to_value(&queue).unwrap(), text);
            assert_eq!(
                serde_json::from_value::<ActivityQueue>(text).unwrap(),
                queue
            );
        }
        assert_eq!(ActivityQueue::Default.resolve("w"), None);
        assert_eq!(ActivityQueue::Workflow.resolve("w"), Some("w"));
        assert_eq!(ActivityQueue::Named("q".into()).resolve("w"), Some("q"));
        assert!(ActivityQueue::Default.is_default());
        assert!(!ActivityQueue::Workflow.is_default());
        assert!(ActivityQueue::Named(" ".into()).check().is_err());
        assert!(ActivityQueue::Named("q".into()).check().is_ok());
        // The default is not written, so the JSON of a new input is the same
        // as before the field.
        let v = serde_json::to_value(input()).unwrap();
        assert!(v.get("activity_queue").is_none());
        let v = serde_json::to_value(input().activity_queue(ActivityQueue::Workflow)).unwrap();
        assert_eq!(v["activity_queue"], json!("workflow"));
    }

    #[test]
    fn workflow_infos() {
        let info = san_mateo_sync_loop_info();
        assert_eq!(info.name, "san_mateo_sync_loop");
        let c = info.concurrency.unwrap();
        assert_eq!(c.key_expr, "input.sync_key");
        assert_eq!(c.limit, 1);
        assert_eq!(
            san_mateo_refresh_sweep_info().name,
            "san_mateo_refresh_sweep"
        );
    }
}
