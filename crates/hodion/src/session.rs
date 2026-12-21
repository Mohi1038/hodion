//! Logical session handle orchestrating lifecycle state, path migration,
//! health evaluation, and authenticated outage recovery.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};

use bytes::Bytes;
use hodion_core::{
    CloseReason, EndpointFilterPolicy, ObservedPathMetrics, PathEndpoint, PathHealthConfig, PathId,
    PathManagerConfig, PathRecord, PathRegistry, PathState, PeerId, RecoveryPolicy, SessionEvent,
    SessionId, SessionState, StreamIntent, TransportCapabilities,
};
use hodion_transport::{QuicConnection, QuicEndpoint};
use tokio::sync::{OnceCell, broadcast, watch};
use tokio::task::AbortHandle;

use crate::error::HodionError;
use crate::locator::PeerLocator;
use crate::path_manager::spawn_session_health_monitor;
use crate::stream::BidiStream;

const EVENT_CHANNEL_CAPACITY: usize = 64;

/// Configuration enabling automatic authenticated recovery for a [`Session`].
#[derive(Clone)]
pub(crate) struct RecoveryDriver {
    pub(crate) endpoint: QuicEndpoint,
    pub(crate) local_interface: Option<String>,
    pub(crate) locator: Arc<dyn PeerLocator>,
    pub(crate) filter: EndpointFilterPolicy,
    pub(crate) policy: RecoveryPolicy,
}

/// A mutually authenticated logical communication session with a remote peer.
///
/// Cloning a `Session` is cheap (reference-counted handle). When the last
/// handle is dropped, the internal connection watcher task is aborted
/// immediately so no background tasks leak.
#[derive(Debug, Clone)]
pub struct Session {
    inner: Arc<SessionInner>,
}

/// Non-owning handle used by background tasks so dropping the last public
/// [`Session`] aborts them instead of creating an `Arc` cycle.
#[derive(Debug, Clone)]
pub(crate) struct WeakSession(Weak<SessionInner>);

impl WeakSession {
    pub(crate) fn upgrade(&self) -> Option<Session> {
        self.0.upgrade().map(|inner| Session { inner })
    }
}

#[derive(Debug)]
struct SessionInner {
    id: SessionId,
    remote_peer: PeerId,
    conn: RwLock<QuicConnection>,
    local_addr: RwLock<SocketAddr>,
    paths: RwLock<PathRegistry>,
    active_path: RwLock<Option<PathId>>,
    state: watch::Sender<SessionState>,
    events: broadcast::Sender<SessionEvent>,
    close_reason: OnceCell<CloseReason>,
    watcher_abort: Mutex<Option<AbortHandle>>,
    monitor_abort: Mutex<Option<AbortHandle>>,
}

impl Drop for SessionInner {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.watcher_abort.lock()
            && let Some(abort) = guard.take()
        {
            abort.abort();
        }
        if let Ok(mut guard) = self.monitor_abort.lock()
            && let Some(abort) = guard.take()
        {
            abort.abort();
        }
    }
}

impl Session {
    pub(crate) fn from_active_connection(
        id: SessionId,
        local_addr: SocketAddr,
        local_interface: Option<String>,
        conn: QuicConnection,
    ) -> Result<Self, HodionError> {
        Self::from_active_connection_with_recovery(id, local_addr, local_interface, conn, None)
    }

    pub(crate) fn from_active_connection_with_recovery(
        id: SessionId,
        local_addr: SocketAddr,
        local_interface: Option<String>,
        conn: QuicConnection,
        recovery: Option<RecoveryDriver>,
    ) -> Result<Self, HodionError> {
        let mut initial = SessionState::Idle;
        initial.transition(SessionState::Connecting)?;
        initial.transition(SessionState::Active)?;

        let remote_peer = conn.remote_peer();
        let remote_addr = conn.remote_addr();
        let mut registry = PathRegistry::default();
        let active_path_id = register_active_path(
            &mut registry,
            PathEndpoint {
                local_interface,
                local_addr,
                remote_addr,
            },
        );

        let (state_tx, _) = watch::channel(initial);
        let (events_tx, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);

        let inner = Arc::new(SessionInner {
            id,
            remote_peer,
            conn: RwLock::new(conn.clone()),
            local_addr: RwLock::new(local_addr),
            paths: RwLock::new(registry),
            active_path: RwLock::new(active_path_id),
            state: state_tx,
            events: events_tx,
            close_reason: OnceCell::new(),
            watcher_abort: Mutex::new(None),
            monitor_abort: Mutex::new(None),
        });

        spawn_watcher(&inner, conn, recovery);

        tracing::info!(
            session_id = %id,
            peer_id = %remote_peer.short_hex(),
            %local_addr,
            %remote_addr,
            from = %SessionState::Connecting,
            to = %SessionState::Active,
            "session active"
        );

        Ok(Self { inner })
    }

    /// Returns the opaque logical identifier of this session.
    #[must_use]
    pub fn id(&self) -> SessionId {
        self.inner.id
    }

    /// Returns the cryptographically authenticated remote [`PeerId`].
    #[must_use]
    pub fn remote_peer(&self) -> PeerId {
        self.inner.remote_peer
    }

    /// Returns the remote socket address of the current transport path.
    #[must_use]
    pub fn remote_addr(&self) -> SocketAddr {
        self.inner
            .current_conn()
            .map_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)), |c| c.remote_addr())
    }

    /// Returns the local socket address currently bound for this session.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.inner
            .local_addr
            .read()
            .map_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)), |guard| *guard)
    }

    /// Returns the currently active [`PathId`], if any.
    #[must_use]
    pub fn active_path_id(&self) -> Option<PathId> {
        self.inner.active_path.read().ok().and_then(|g| *g)
    }

    /// Returns a snapshot of all paths tracked in this session's registry.
    #[must_use]
    pub fn path_snapshot(&self) -> Vec<PathRecord> {
        self.inner
            .paths
            .read()
            .map(|g| g.paths().cloned().collect())
            .unwrap_or_default()
    }

    /// Returns the current logical [`SessionState`].
    #[must_use]
    pub fn state(&self) -> SessionState {
        *self.inner.state.borrow()
    }

    /// Returns the honest capability contract of the underlying transport.
    #[must_use]
    pub fn capabilities(&self) -> TransportCapabilities {
        self.inner
            .current_conn()
            .map_or(hodion_transport::TransportKind::Quic.capabilities(), |c| {
                c.capabilities()
            })
    }

    /// Returns the transport's current smoothed round-trip time estimate.
    #[must_use]
    pub fn rtt(&self) -> Duration {
        self.inner
            .current_conn()
            .map_or(Duration::ZERO, |c| c.rtt())
    }

    /// Reads live observed transport metrics directly from the underlying
    /// connection's ACK/loss counters.
    #[must_use]
    pub fn observed_metrics(&self, now: Duration) -> ObservedPathMetrics {
        self.inner
            .current_conn()
            .map_or_else(ObservedPathMetrics::default, |c| c.observed_metrics(now))
    }

    /// Evaluates live path health against `config` and updates both the
    /// session's [`PathRegistry`] and [`SessionState`] (`Active <-> Degraded`).
    ///
    /// Returns `Some((from, to))` if the active path changed state.
    #[must_use]
    pub fn evaluate_health(
        &self,
        now: Duration,
        config: &PathHealthConfig,
    ) -> Option<(PathState, PathState)> {
        let active_id = self.active_path_id()?;
        let observed = self.observed_metrics(now);
        let transition = self
            .inner
            .paths
            .write()
            .ok()?
            .update_observed(active_id, observed, now, config)
            .ok()
            .flatten()?;

        let _ = self.inner.events.send(SessionEvent::PathStateChanged {
            path_id: active_id,
            from: transition.0,
            to: transition.1,
        });

        match transition.1 {
            PathState::Degraded | PathState::Suspect => {
                self.inner.transition_state(SessionState::Degraded);
            }
            PathState::Active => {
                self.inner.transition_state(SessionState::Active);
            }
            _ => {}
        }

        Some(transition)
    }

    /// Attaches (or replaces) a background health-monitoring task that
    /// periodically runs [`Self::evaluate_health`] and emits
    /// [`SessionEvent::PathStateChanged`] / [`SessionEvent::StateChanged`].
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::SessionClosed`] if the session is already closed.
    pub fn enable_health_monitor(&self, config: PathManagerConfig) -> Result<(), HodionError> {
        if self.state().is_terminal() {
            return Err(HodionError::SessionClosed);
        }
        let abort = spawn_session_health_monitor(self.downgrade(), config);
        if let Ok(mut guard) = self.inner.monitor_abort.lock()
            && let Some(prev) = guard.replace(abort)
        {
            prev.abort();
        }
        Ok(())
    }

    pub(crate) fn downgrade(&self) -> WeakSession {
        WeakSession(Arc::downgrade(&self.inner))
    }

    /// Subscribes to lifecycle events emitted by this session.
    #[must_use]
    pub fn subscribe_events(&self) -> broadcast::Receiver<SessionEvent> {
        self.inner.events.subscribe()
    }

    /// Opens a new bidirectional stream annotated with `intent`.
    ///
    /// In Phases 1–3 (single-path QUIC), `intent` is recorded for metadata
    /// and structured tracing only; multipath scheduling takes effect in
    /// **Phase 4**.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::SessionClosed`] if the session is already closed,
    /// or [`HodionError::Transport`] if opening the stream fails.
    pub async fn open_stream(&self, intent: StreamIntent) -> Result<BidiStream, HodionError> {
        if self.state().is_terminal() {
            return Err(HodionError::SessionClosed);
        }
        let conn = self
            .inner
            .current_conn()
            .ok_or(HodionError::SessionClosed)?;
        let (send, recv) = conn.open_bi().await?;
        tracing::debug!(
            session_id = %self.inner.id,
            peer_id = %self.inner.remote_peer.short_hex(),
            ?intent,
            "opened bidirectional stream"
        );
        Ok(BidiStream::new(send, recv, Some(intent)))
    }

    /// Accepts the next bidirectional stream initiated by the remote peer.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::Transport`] if accepting fails or the session
    /// closes.
    pub async fn accept_stream(&self) -> Result<BidiStream, HodionError> {
        let conn = self
            .inner
            .current_conn()
            .ok_or(HodionError::SessionClosed)?;
        let (send, recv) = conn.accept_bi().await?;
        tracing::debug!(
            session_id = %self.inner.id,
            peer_id = %self.inner.remote_peer.short_hex(),
            "accepted bidirectional stream"
        );
        Ok(BidiStream::new(send, recv, None))
    }

    /// Sends an unreliable, unordered datagram to the remote peer.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::SessionClosed`] if closed, or
    /// [`HodionError::Transport`] if sending fails.
    pub fn send_datagram(&self, data: Bytes) -> Result<(), HodionError> {
        if self.state().is_terminal() {
            return Err(HodionError::SessionClosed);
        }
        let conn = self
            .inner
            .current_conn()
            .ok_or(HodionError::SessionClosed)?;
        Ok(conn.send_datagram(data)?)
    }

    /// Receives the next unreliable datagram from the remote peer.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::Transport`] if the session closes.
    pub async fn recv_datagram(&self) -> Result<Bytes, HodionError> {
        let conn = self
            .inner
            .current_conn()
            .ok_or(HodionError::SessionClosed)?;
        Ok(conn.recv_datagram().await?)
    }

    /// Returns the largest datagram payload currently permitted, if available.
    #[must_use]
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.inner
            .current_conn()
            .and_then(|c| c.max_datagram_size())
    }

    /// Waits until the session reaches [`SessionState::Closed`] and returns
    /// the recorded [`CloseReason`].
    pub async fn closed(&self) -> CloseReason {
        let mut rx = self.inner.state.subscribe();
        while !rx.borrow().is_terminal() {
            if rx.changed().await.is_err() {
                break;
            }
        }
        if let Some(reason) = self.inner.close_reason.get() {
            return reason.clone();
        }
        let Some(conn) = self.inner.current_conn() else {
            return CloseReason::LocalClose {
                reason: String::from("session dropped"),
            };
        };
        let reason = conn.closed().await;
        self.inner.mark_closed(reason.clone());
        reason
    }

    /// Gracefully closes the session and notifies the remote peer.
    pub fn close(&self, reason: &str) {
        let close_reason = CloseReason::LocalClose {
            reason: reason.to_owned(),
        };
        self.inner.mark_closed(close_reason);
        if let Some(conn) = self.inner.current_conn() {
            conn.close(0, reason.as_bytes());
        }
    }

    pub(crate) fn record_path_migration(
        &self,
        from_local: SocketAddr,
        to_local: SocketAddr,
        interface: Option<&str>,
    ) {
        let remote_addr = self.remote_addr();
        if let Ok(mut guard) = self.inner.local_addr.write() {
            *guard = to_local;
        }
        self.inner
            .replace_active_path(to_local, remote_addr, interface, PathState::Closed);

        tracing::info!(
            session_id = %self.inner.id,
            peer_id = %self.inner.remote_peer.short_hex(),
            %from_local,
            %to_local,
            %remote_addr,
            ?interface,
            "session migrated to new local path"
        );
        let _ = self.inner.events.send(SessionEvent::PathMigrated {
            from_local,
            to_local,
            remote_addr,
        });
    }
}

impl SessionInner {
    fn current_conn(&self) -> Option<QuicConnection> {
        self.conn.read().ok().map(|guard| guard.clone())
    }

    fn transition_state(&self, next: SessionState) -> bool {
        let mut transitioned = None;
        self.state.send_if_modified(|current| {
            let from = *current;
            if current.transition(next).is_ok() {
                transitioned = Some((from, next));
                true
            } else {
                false
            }
        });

        if let Some((from, to)) = transitioned {
            tracing::info!(
                session_id = %self.id,
                peer_id = %self.remote_peer.short_hex(),
                %from,
                %to,
                "session state changed"
            );
            let _ = self.events.send(SessionEvent::StateChanged { from, to });
            true
        } else {
            false
        }
    }

    fn replace_active_path(
        &self,
        new_local: SocketAddr,
        new_remote: SocketAddr,
        interface: Option<&str>,
        prev_target: PathState,
    ) {
        let new_id = if let Ok(mut paths) = self.paths.write() {
            if let Ok(active_guard) = self.active_path.read()
                && let Some(prev_id) = *active_guard
            {
                let _ = paths.transition(prev_id, prev_target);
            }
            register_active_path(
                &mut paths,
                PathEndpoint {
                    local_interface: interface.map(str::to_owned),
                    local_addr: new_local,
                    remote_addr: new_remote,
                },
            )
        } else {
            None
        };
        if let Some(id) = new_id
            && let Ok(mut active_guard) = self.active_path.write()
        {
            *active_guard = Some(id);
        }
    }

    fn mark_closed(&self, reason: CloseReason) {
        if let Ok(mut guard) = self.monitor_abort.lock()
            && let Some(abort) = guard.take()
        {
            abort.abort();
        }
        let _ = self.close_reason.set(reason.clone());

        let mut transitioned = None;
        self.state.send_if_modified(|current| {
            let from = *current;
            if current.transition(SessionState::Closed).is_ok() {
                transitioned = Some((from, SessionState::Closed));
                true
            } else {
                false
            }
        });

        if let Some((from, to)) = transitioned {
            tracing::info!(
                session_id = %self.id,
                peer_id = %self.remote_peer.short_hex(),
                %from,
                %to,
                ?reason,
                "session closed"
            );
            let _ = self.events.send(SessionEvent::StateChanged { from, to });
            let _ = self.events.send(SessionEvent::Closed { reason });
        }
    }

    async fn run_recovery(self: &Arc<Self>, driver: RecoveryDriver) {
        if self.state.borrow().is_terminal() {
            return;
        }
        self.transition_state(SessionState::Recovering);
        if let Ok(mut paths) = self.paths.write()
            && let Ok(active_guard) = self.active_path.read()
            && let Some(prev_id) = *active_guard
        {
            let _ = paths.transition(prev_id, PathState::Failed);
        }

        let started = Instant::now();
        let mut attempts_done = 0_u32;

        for attempt in 1..=driver.policy.max_attempts {
            if self.state.borrow().is_terminal() {
                return;
            }
            if !driver.policy.can_retry(attempt, started.elapsed()) {
                break;
            }
            if attempt > 1
                && let Some(delay) = driver.policy.backoff_for_attempt(attempt)
            {
                tokio::time::sleep(delay).await;
                if self.state.borrow().is_terminal() {
                    return;
                }
            }

            attempts_done = attempt;
            let raw_candidates = driver.locator.resolve(&self.remote_peer).await;
            let candidates = driver.filter.filter(&raw_candidates);

            for candidate in candidates {
                if self.state.borrow().is_terminal() {
                    return;
                }
                tracing::info!(
                    session_id = %self.id,
                    peer_id = %self.remote_peer.short_hex(),
                    attempt,
                    candidate = %candidate.addr,
                    "attempting authenticated session recovery"
                );
                if let Ok(new_conn) = driver
                    .endpoint
                    .connect(self.remote_peer, candidate.addr)
                    .await
                {
                    if self.state.borrow().is_terminal() {
                        new_conn.close(0, b"session closed during recovery");
                        return;
                    }
                    let new_local = driver
                        .endpoint
                        .local_addr()
                        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
                    let new_remote = new_conn.remote_addr();
                    if let Ok(mut guard) = self.conn.write() {
                        *guard = new_conn.clone();
                    }
                    if let Ok(mut guard) = self.local_addr.write() {
                        *guard = new_local;
                    }
                    self.replace_active_path(
                        new_local,
                        new_remote,
                        driver.local_interface.as_deref(),
                        PathState::Failed,
                    );
                    self.transition_state(SessionState::Active);
                    let _ = self.events.send(SessionEvent::Recovered {
                        attempt,
                        remote_addr: new_remote,
                    });
                    tracing::info!(
                        session_id = %self.id,
                        peer_id = %self.remote_peer.short_hex(),
                        attempt,
                        %new_remote,
                        "session recovered"
                    );
                    spawn_watcher(self, new_conn, Some(driver));
                    return;
                }
            }
        }

        self.mark_closed(CloseReason::TransportError(format!(
            "recovery exhausted after {attempts_done} attempts"
        )));
    }
}

fn spawn_watcher(
    inner: &Arc<SessionInner>,
    conn: QuicConnection,
    recovery: Option<RecoveryDriver>,
) {
    let weak: Weak<SessionInner> = Arc::downgrade(inner);
    let task = tokio::spawn(async move {
        let reason = conn.closed().await;
        let Some(inner) = weak.upgrade() else {
            return;
        };
        if inner.state.borrow().is_terminal() {
            return;
        }
        let recoverable = matches!(
            reason,
            CloseReason::IdleTimeout | CloseReason::TransportError(_)
        );
        if recoverable
            && let Some(driver) = recovery
            && driver.policy.enabled
        {
            inner.run_recovery(driver).await;
        } else {
            inner.mark_closed(reason);
        }
    });
    if let Ok(mut guard) = inner.watcher_abort.lock() {
        *guard = Some(task.abort_handle());
    }
}

fn register_active_path(registry: &mut PathRegistry, endpoint: PathEndpoint) -> Option<PathId> {
    let id = registry.register_candidate(endpoint).ok()?;
    let _ = registry.transition(id, PathState::Validating);
    let _ = registry.transition(id, PathState::Active);
    Some(id)
}
