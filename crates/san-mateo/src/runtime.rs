//! The task and timer seam (ADR 0028).
//!
//! The core spawns background tasks and waits: retry backoff, lease polls,
//! time limits and the background loop. A [`Runtime`] does both. A server
//! uses [`TokioRuntime`]. A WebAssembly host, such as a Cloudflare Worker,
//! supplies its own.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use futures::future::{Either, select};

/// A task that a [`Runtime`] runs.
pub type Task = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

/// Spawns tasks and makes timers.
pub trait Runtime: Send + Sync + 'static {
    /// Runs `task` in the background. The task runs to its end even when
    /// the caller stops waiting.
    fn spawn(&self, task: Task);

    /// Returns a future that ends after `duration`.
    fn sleep(&self, duration: Duration) -> Task;
}

/// The runtime of a Tokio app. Its sleep uses the Tokio timer, so a test
/// with paused time runs fast.
#[cfg(feature = "tokio")]
#[derive(Debug, Clone, Copy, Default)]
pub struct TokioRuntime;

#[cfg(feature = "tokio")]
impl Runtime for TokioRuntime {
    fn spawn(&self, task: Task) {
        drop(tokio::spawn(task));
    }

    fn sleep(&self, duration: Duration) -> Task {
        Box::pin(tokio::time::sleep(duration))
    }
}

/// The time limit of [`timeout`] passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Elapsed;

/// Runs `future` for at most `limit`.
///
/// # Errors
///
/// [`Elapsed`] when the limit passes first. The future is dropped then.
pub async fn timeout<F: Future>(
    runtime: &dyn Runtime,
    limit: Duration,
    future: F,
) -> Result<F::Output, Elapsed> {
    let future = std::pin::pin!(future);
    match select(future, runtime.sleep(limit)).await {
        Either::Left((out, _)) => Ok(out),
        Either::Right(((), _)) => Err(Elapsed),
    }
}

/// The spawned task stopped before it gave a result: it panicked or the
/// runtime dropped it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stopped;

/// Spawns `future` and returns its result. The task runs to its end even
/// when the caller drops the returned future.
pub(crate) fn spawn_with_result<T: Send + 'static>(
    runtime: &dyn Runtime,
    future: impl Future<Output = T> + Send + 'static,
) -> impl Future<Output = Result<T, Stopped>> + Send + 'static {
    let (tx, rx) = futures::channel::oneshot::channel();
    runtime.spawn(Box::pin(async move {
        // The caller can be gone. Then nobody reads the result.
        let _ = tx.send(future.await);
    }));
    async move { rx.await.map_err(|_| Stopped) }
}

/// Returns the default runtime: [`TokioRuntime`] with the `tokio` feature,
/// else none.
#[must_use]
pub fn default_runtime() -> Option<Arc<dyn Runtime>> {
    #[cfg(feature = "tokio")]
    {
        Some(Arc::new(TokioRuntime))
    }
    #[cfg(not(feature = "tokio"))]
    {
        None
    }
}

#[cfg(all(test, feature = "tokio"))]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn timeout_gives_the_output_when_the_future_ends_first() {
        let rt = TokioRuntime;
        let out = timeout(&rt, Duration::from_secs(5), async { 7 }).await;
        assert_eq!(out, Ok(7));
    }

    #[tokio::test(start_paused = true)]
    async fn timeout_reports_elapsed_when_the_limit_passes_first() {
        let rt = TokioRuntime;
        let slow = rt.sleep(Duration::from_secs(10));
        let out = timeout(&rt, Duration::from_secs(1), slow).await;
        assert_eq!(out, Err(Elapsed));
    }

    #[tokio::test(start_paused = true)]
    async fn a_zero_limit_still_lets_a_ready_future_win() {
        let rt = TokioRuntime;
        let out = timeout(&rt, Duration::ZERO, async { "ready" }).await;
        assert_eq!(out, Ok("ready"));
    }

    #[tokio::test]
    async fn spawn_with_result_gives_the_result() {
        let rt = TokioRuntime;
        assert_eq!(spawn_with_result(&rt, async { 3 + 4 }).await, Ok(7));
    }

    #[tokio::test]
    async fn a_dropped_waiter_does_not_stop_the_task() {
        let rt = TokioRuntime;
        let (tx, rx) = tokio::sync::oneshot::channel();
        drop(spawn_with_result(&rt, async move {
            tx.send(1).unwrap();
        }));
        assert_eq!(rx.await, Ok(1));
    }

    #[tokio::test]
    async fn a_panic_in_the_task_reports_stopped() {
        let rt = TokioRuntime;
        let boom = std::hint::black_box(true);
        let out = spawn_with_result(&rt, async move {
            assert!(!boom, "boom");
        })
        .await;
        assert_eq!(out, Err(Stopped));
    }

    #[test]
    fn the_default_runtime_is_tokio() {
        assert!(default_runtime().is_some());
    }

    /// Counts spawns and sleeps, then hands them to Tokio.
    #[derive(Default)]
    struct Counting {
        spawns: std::sync::atomic::AtomicUsize,
        sleeps: std::sync::atomic::AtomicUsize,
    }

    impl Runtime for Counting {
        fn spawn(&self, task: Task) {
            self.spawns
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            TokioRuntime.spawn(task);
        }

        fn sleep(&self, duration: Duration) -> Task {
            self.sleeps
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            TokioRuntime.sleep(duration)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_service_spawns_and_waits_on_the_runtime_of_the_builder() {
        use std::sync::atomic::Ordering::SeqCst;

        let rt = Arc::new(Counting::default());
        let san = crate::SanMateo::builder()
            .server_url("https://sm.example.com")
            .environment(crate::EnvironmentConfig::new("prod", "sk_test"))
            .key_ring(crate::KeyRing::new("k1", rand::random()).unwrap())
            .transport(Arc::new(crate::MemoryTransport::new()))
            .runtime(rt.clone())
            .build()
            .unwrap();
        let bg = san.start_background(crate::BackgroundSettings {
            tick: Duration::from_secs(30),
            ..crate::BackgroundSettings::default()
        });
        // The loop task, then a wait of one tick after the first tick.
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(rt.spawns.load(SeqCst), 1);
        assert!(rt.sleeps.load(SeqCst) >= 1);
        bg.stop().await;
        assert!(san.flush_within(Duration::from_secs(1)).await);
    }
}
