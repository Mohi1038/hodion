//! Logical session handle orchestrating lifecycle state, path migration,
//! and events.

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use bytes::Bytes;
use hodion_core::{
    CloseReason, ObservedPathMetrics, PathEndpoint, PathId, PathRecord, PathRegistry, PathState,
    PeerId, SessionEvent, SessionId, SessionState, StreamIntent, TransportCapabilities,
};
use hodion_transport::QuicConnection;
use tokio::sync::{OnceCell, broadcast, watch};
use tokio::task::AbortHandle;

use crate::error::HodionError;
use crate::stream::BidiStream;

const EVENT_CHANNEL_CAPACITY: usize = 64;

/// A mutually authenticated logical communication session with a remote peer.
///
/// Cloning a `Session` is cheap (reference-counted handle). When the last
/// handle is dropped, the internal connection-close watcher task is aborted
/// immediately so no background tasks leak.
#[derive(Debug, Clone)]
pub struct Session {
    inner: Arc<SessionInner>,
}

#[derive(Debug)]
struct SessionInner {
    id: SessionId,
    remote_peer: PeerId,
    conn: QuicConnection,
    local_addr: RwLock<SocketAddr>,
    paths: RwLock<PathRegistry>,
    active_path: RwLock<Option<PathId>>,
    state: watch::Sender<SessionState>,
    events: broadcast::Sender<SessionEvent>,
    close_reason: OnceCell<CloseReason>,
    watcher_abort: OnceLock<AbortHandle>,
}

impl Drop for SessionInner {
    fn drop(&mut self) {
        if let Some(abort) = self.watcher_abort.get() {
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
            conn: conn.clone(),
            local_addr: RwLock::new(local_addr),
            paths: RwLock::new(registry),
            active_path: RwLock::new(active_path_id),
            state: state_tx,
            events: events_tx,
            close_reason: OnceCell::new(),
            watcher_abort: OnceLock::new(),
        });

        let weak = Arc::downgrade(&inner);
        let watcher = tokio::spawn(async move {
            let reason = conn.closed().await;
            if let Some(inner) = weak.upgrade() {
                inner.mark_closed(reason);
            }
        });
        let _ = inner.watcher_abort.set(watcher.abort_handle());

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
        self.inner.conn.remote_addr()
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
        self.inner.conn.capabilities()
    }

    /// Returns the transport's current smoothed round-trip time estimate.
    #[must_use]
    pub fn rtt(&self) -> Duration {
        self.inner.conn.rtt()
    }

    /// Reads live observed transport metrics directly from the underlying
    /// connection's ACK/loss counters.
    #[must_use]
    pub fn observed_metrics(&self, now: Duration) -> ObservedPathMetrics {
        self.inner.conn.observed_metrics(now)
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
        let (send, recv) = self.inner.conn.open_bi().await?;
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
        let (send, recv) = self.inner.conn.accept_bi().await?;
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
        Ok(self.inner.conn.send_datagram(data)?)
    }

    /// Receives the next unreliable datagram from the remote peer.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::Transport`] if the session closes.
    pub async fn recv_datagram(&self) -> Result<Bytes, HodionError> {
        Ok(self.inner.conn.recv_datagram().await?)
    }

    /// Returns the largest datagram payload currently permitted, if available.
    #[must_use]
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.inner.conn.max_datagram_size()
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
        let reason = self.inner.conn.closed().await;
        self.inner.mark_closed(reason.clone());
        reason
    }

    /// Gracefully closes the session and notifies the remote peer.
    pub fn close(&self, reason: &str) {
        let close_reason = CloseReason::LocalClose {
            reason: reason.to_owned(),
        };
        self.inner.mark_closed(close_reason);
        self.inner.conn.close(0, reason.as_bytes());
    }

    pub(crate) fn record_path_migration(
        &self,
        from_local: SocketAddr,
        to_local: SocketAddr,
        interface: Option<&str>,
    ) {
        let remote_addr = self.inner.conn.remote_addr();
        if let Ok(mut guard) = self.inner.local_addr.write() {
            *guard = to_local;
        }
        let new_id = if let Ok(mut paths) = self.inner.paths.write() {
            if let Ok(active_guard) = self.inner.active_path.read()
                && let Some(prev_id) = *active_guard
            {
                let _ = paths.transition(prev_id, PathState::Closed);
            }
            register_active_path(
                &mut paths,
                PathEndpoint {
                    local_interface: interface.map(str::to_owned),
                    local_addr: to_local,
                    remote_addr,
                },
            )
        } else {
            None
        };
        if let Some(id) = new_id
            && let Ok(mut active_guard) = self.inner.active_path.write()
        {
            *active_guard = Some(id);
        }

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
    fn mark_closed(&self, reason: CloseReason) {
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
}

fn register_active_path(registry: &mut PathRegistry, endpoint: PathEndpoint) -> Option<PathId> {
    let id = registry.register_candidate(endpoint).ok()?;
    let _ = registry.transition(id, PathState::Validating);
    let _ = registry.transition(id, PathState::Active);
    Some(id)
}
