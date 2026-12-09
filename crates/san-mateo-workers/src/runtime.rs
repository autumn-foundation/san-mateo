//! [`WorkerRuntime`]: tasks and timers of a Worker isolate.

use std::time::Duration;

use san_mateo::runtime::{Runtime, Task};
use worker::Delay;
use worker::send::SendFuture;

/// Runs tasks with `spawn_local` and sleeps with `setTimeout`.
///
/// A task runs while the isolate lives. In a Durable Object, the object
/// lives while a request or an alarm runs. So the fetch handler gives
/// `SanMateo::flush` to `state.wait_until`, and webhook deliveries end
/// before the object can go.
#[derive(Debug, Clone, Copy, Default)]
pub struct WorkerRuntime;

impl Runtime for WorkerRuntime {
    fn spawn(&self, task: Task) {
        wasm_bindgen_futures::spawn_local(task);
    }

    fn sleep(&self, duration: Duration) -> Task {
        // The isolate has one thread, so the timer is safe to mark `Send`.
        Box::pin(SendFuture::new(Delay::from(duration)))
    }
}
