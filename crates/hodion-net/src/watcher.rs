//! Portable dynamic network interface watcher.
//!
//! This Phase 2 baseline polls [`discover_interfaces`] at a configurable
//! interval and emits [`InterfaceEvent`] diffs. It is intentionally designed
//! behind a small API so it can be upgraded internally to event-driven
//! `rtnetlink` (Linux) or `SCDynamicStore` (macOS) without breaking callers.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tokio::sync::{broadcast, watch};
use tokio::task::AbortHandle;

use crate::error::NetError;
use crate::interface::{InterfaceEvent, NetworkInterface, diff_snapshots, discover_interfaces};

const EVENT_CHANNEL_CAPACITY: usize = 64;

/// Live handle observing local OS network interface changes.
///
/// Cloning is cheap (reference-counted). When the last handle drops, the
/// background polling task is aborted immediately so no tasks leak.
#[derive(Debug, Clone)]
pub struct InterfaceWatcher {
    inner: Arc<WatcherInner>,
}

#[derive(Debug)]
struct WatcherInner {
    snapshot: watch::Sender<Vec<NetworkInterface>>,
    events: broadcast::Sender<InterfaceEvent>,
    task_abort: OnceLock<AbortHandle>,
}

impl Drop for WatcherInner {
    fn drop(&mut self) {
        if let Some(abort) = self.task_abort.get() {
            abort.abort();
        }
    }
}

impl InterfaceWatcher {
    /// Captures an initial interface snapshot and starts watching for changes
    /// every `poll_interval`.
    ///
    /// # Errors
    ///
    /// Returns [`NetError::Discovery`] if the initial OS interface query fails.
    pub fn start(poll_interval: Duration) -> Result<Self, NetError> {
        let initial = discover_interfaces()?;
        let (snapshot_tx, _) = watch::channel(initial);
        let (events_tx, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);

        let inner = Arc::new(WatcherInner {
            snapshot: snapshot_tx,
            events: events_tx,
            task_abort: OnceLock::new(),
        });

        let weak = Arc::downgrade(&inner);
        let interval_dur = poll_interval.max(Duration::from_millis(10));
        let task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval_dur);
            // Skip immediate first tick since we already captured `initial`.
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let Some(inner) = weak.upgrade() else {
                    break;
                };
                match discover_interfaces() {
                    Ok(next) => {
                        let prev = inner.snapshot.borrow().clone();
                        let diffs = diff_snapshots(&prev, &next);
                        if !diffs.is_empty() {
                            inner.snapshot.send_replace(next);
                            for event in diffs {
                                tracing::info!(?event, "network interface change detected");
                                let _ = inner.events.send(event);
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "failed to poll network interfaces");
                    }
                }
            }
        });
        let _ = inner.task_abort.set(task.abort_handle());

        Ok(Self { inner })
    }

    /// Returns the most recently observed interface snapshot.
    #[must_use]
    pub fn snapshot(&self) -> Vec<NetworkInterface> {
        self.inner.snapshot.borrow().clone()
    }

    /// Subscribes to subsequent [`InterfaceEvent`] notifications.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<InterfaceEvent> {
        self.inner.events.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::interface::InterfaceKind;

    #[tokio::test]
    async fn watcher_starts_exposes_loopback_and_drops_cleanly() {
        let watcher = match InterfaceWatcher::start(Duration::from_millis(50)) {
            Ok(w) => w,
            Err(err) => panic!("watcher start failed: {err}"),
        };
        let _rx = watcher.subscribe();
        let snap = watcher.snapshot();
        assert!(
            snap.iter().any(|i| i.kind == InterfaceKind::Loopback),
            "expected loopback in initial snapshot: {snap:?}"
        );
        // Allow at least one background poll tick before dropping.
        tokio::time::sleep(Duration::from_millis(75)).await;
        drop(watcher);
    }
}
