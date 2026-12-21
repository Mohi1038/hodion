//! Concurrent Multipath QUIC node, session, and intent-driven stream API
//! backed by `noq` (`draft-ietf-quic-multipath`).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Instant;

use hodion_core::{
    CloseReason, EstimatedPathMetrics, Keypair, MultipathScheduler, PathCost, PathDirective,
    PathHealthConfig, PathId, PathSnapshot, PathState, PeerAuthPolicy, PeerId,
    RedundantDeduplicator, SchedulerPolicy, SessionEvent, SessionId, SessionState, StreamIntent,
    TransportCapabilities, evaluate_path_health,
};
use hodion_net::{NetworkInterface, bind_udp_to_interface};
use hodion_transport::{
    MultipathAffinity, MultipathConfig, MultipathConnection, MultipathEndpoint, MultipathPathStats,
    MultipathPathStatus, MultipathRecvStream, MultipathSendStream,
};
use tokio::sync::{Mutex as AsyncMutex, OnceCell, broadcast, mpsc, watch};
use tokio::task::{AbortHandle, JoinSet};

use crate::config::NodeConfig;
use crate::error::HodionError;

const EVENT_CHANNEL_CAPACITY: usize = 64;
const REDUNDANT_HEADER_LEN: usize = 8;
const MAX_CONCURRENT_REDUNDANT_READERS: usize = 64;
const REDUNDANT_CHANNEL_CAPACITY: usize = 64;

type RedundantResult = Result<Vec<u8>, HodionError>;

/// Builder for configuring and binding a [`MultipathNode`].
#[derive(Debug)]
pub struct MultipathNodeBuilder {
    identity: Option<Keypair>,
    bind_addr: SocketAddr,
    bind_interface: Option<NetworkInterface>,
    multipath_config: MultipathConfig,
    scheduler: SchedulerPolicy,
}

impl Default for MultipathNodeBuilder {
    fn default() -> Self {
        Self {
            identity: None,
            bind_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
            bind_interface: None,
            multipath_config: MultipathConfig::default(),
            scheduler: SchedulerPolicy::default(),
        }
    }
}

impl MultipathNodeBuilder {
    /// Validates `config` and initializes a [`MultipathNodeBuilder`] from its
    /// multipath and scheduler settings.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::Config`] if `config` fails validation.
    pub fn from_config(config: &NodeConfig) -> Result<Self, HodionError> {
        config.validate()?;
        Ok(Self {
            identity: None,
            bind_addr: config.bind_addr,
            bind_interface: None,
            multipath_config: config.multipath.clone(),
            scheduler: config.scheduler,
        })
    }

    /// Sets the Ed25519 identity keypair (randomly generated if omitted).
    #[must_use]
    pub fn identity(mut self, identity: Keypair) -> Self {
        self.identity = Some(identity);
        self
    }

    /// Sets the local UDP bind address (default: `127.0.0.1:0`).
    #[must_use]
    pub const fn bind_addr(mut self, addr: SocketAddr) -> Self {
        self.bind_addr = addr;
        self
    }

    /// Pins the endpoint's UDP socket to `interface` at `local_addr`.
    #[must_use]
    pub fn bind_interface(mut self, interface: NetworkInterface, local_addr: SocketAddr) -> Self {
        self.bind_interface = Some(interface);
        self.bind_addr = local_addr;
        self
    }

    /// Sets the peer authorization policy applied to incoming clients.
    #[must_use]
    pub fn auth_policy(mut self, policy: PeerAuthPolicy) -> Self {
        self.multipath_config.auth_policy = policy;
        self
    }

    /// Replaces the underlying `noq` multipath configuration.
    #[must_use]
    pub fn multipath_config(mut self, config: MultipathConfig) -> Self {
        self.multipath_config = config;
        self
    }

    /// Sets the default [`SchedulerPolicy`] applied to new sessions.
    #[must_use]
    pub const fn scheduler(mut self, policy: SchedulerPolicy) -> Self {
        self.scheduler = policy;
        self
    }

    /// Builds and binds the [`MultipathNode`].
    ///
    /// # Errors
    ///
    /// Returns [`HodionError`] if key generation, interface pinning, TLS
    /// setup, or UDP binding fails.
    pub fn build(self) -> Result<MultipathNode, HodionError> {
        let keypair = match self.identity {
            Some(kp) => kp,
            None => Keypair::generate()?,
        };
        let local_peer_id = keypair.peer_id();
        let endpoint = if let Some(interface) = self.bind_interface {
            let socket = bind_udp_to_interface(&interface, self.bind_addr)?;
            MultipathEndpoint::from_udp_socket(socket, keypair, &self.multipath_config)?
        } else {
            MultipathEndpoint::bind(self.bind_addr, keypair, &self.multipath_config)?
        };
        let local_addr = endpoint.local_addr()?;

        tracing::info!(
            peer_id = %local_peer_id.short_hex(),
            %local_addr,
            max_paths = self.multipath_config.max_concurrent_paths,
            "hodion multipath node bound"
        );

        Ok(MultipathNode {
            local_peer_id,
            endpoint,
            scheduler: self.scheduler,
        })
    }
}

/// Local HODION endpoint supporting concurrent Multipath QUIC sessions and
/// intent-driven scheduling.
#[derive(Debug, Clone)]
pub struct MultipathNode {
    local_peer_id: PeerId,
    endpoint: MultipathEndpoint,
    scheduler: SchedulerPolicy,
}

impl MultipathNode {
    /// Creates a new [`MultipathNodeBuilder`] with safe defaults.
    #[must_use]
    pub fn builder() -> MultipathNodeBuilder {
        MultipathNodeBuilder::default()
    }

    /// Returns this node's cryptographic [`PeerId`].
    #[must_use]
    pub const fn local_peer_id(&self) -> PeerId {
        self.local_peer_id
    }

    /// Returns the local UDP socket address bound by this node.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::Transport`] if querying the address fails.
    pub fn local_addr(&self) -> Result<SocketAddr, HodionError> {
        Ok(self.endpoint.local_addr()?)
    }

    /// Connects to `remote_addr`, negotiating Multipath QUIC and pinning
    /// `remote_peer`.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError`] if session ID generation, handshake, or
    /// identity verification fails.
    pub async fn connect(
        &self,
        remote_peer: PeerId,
        remote_addr: SocketAddr,
    ) -> Result<MultipathSession, HodionError> {
        let session_id = SessionId::generate()?;
        let conn = self.endpoint.connect(remote_peer, remote_addr).await?;
        MultipathSession::from_connection(session_id, conn, self.scheduler)
    }

    /// Accepts the next authenticated incoming Multipath QUIC session.
    ///
    /// Returns `Ok(None)` when [`Self::close`] has been called.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError`] if session initialization fails.
    pub async fn accept(&self) -> Result<Option<MultipathSession>, HodionError> {
        let Some(conn) = self.endpoint.accept().await else {
            return Ok(None);
        };
        let session_id = SessionId::generate()?;
        let session = MultipathSession::from_connection(session_id, conn, self.scheduler)?;
        Ok(Some(session))
    }

    /// Closes the local multipath endpoint cleanly.
    pub fn close(&self) {
        self.endpoint.close(0, b"multipath node shutdown");
    }
}

/// Authenticated logical session carrying traffic concurrently across
/// multiple Multipath QUIC paths under a [`SchedulerPolicy`].
#[derive(Debug, Clone)]
pub struct MultipathSession {
    inner: Arc<MultipathSessionInner>,
}

#[derive(Debug)]
struct MultipathSessionInner {
    id: SessionId,
    remote_peer: PeerId,
    conn: MultipathConnection,
    started_at: Instant,
    scheduler: RwLock<SchedulerPolicy>,
    path_costs: RwLock<BTreeMap<PathId, PathCost>>,
    path_states: RwLock<BTreeMap<PathId, PathState>>,
    health_config: PathHealthConfig,
    next_redundant_seq: AtomicU64,
    dedup: Mutex<RedundantDeduplicator>,
    redundant_rx: AsyncMutex<Option<mpsc::Receiver<RedundantResult>>>,
    redundant_abort: Mutex<Option<AbortHandle>>,
    state: watch::Sender<SessionState>,
    events: broadcast::Sender<SessionEvent>,
    close_reason: OnceCell<CloseReason>,
    watcher_abort: OnceLock<AbortHandle>,
}

impl Drop for MultipathSessionInner {
    fn drop(&mut self) {
        if let Some(abort) = self.watcher_abort.get() {
            abort.abort();
        }
        if let Ok(mut guard) = self.redundant_abort.lock()
            && let Some(abort) = guard.take()
        {
            abort.abort();
        }
    }
}

impl MultipathSession {
    fn from_connection(
        id: SessionId,
        conn: MultipathConnection,
        scheduler: SchedulerPolicy,
    ) -> Result<Self, HodionError> {
        let mut initial = SessionState::Idle;
        initial.transition(SessionState::Connecting)?;
        initial.transition(SessionState::Active)?;

        let remote_peer = conn.remote_peer();
        let mut costs = BTreeMap::new();
        costs.insert(PathId::new(0), PathCost::Unmetered);
        let mut states = BTreeMap::new();
        states.insert(PathId::new(0), PathState::Active);

        let (state_tx, _) = watch::channel(initial);
        let (events_tx, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);

        let inner = Arc::new(MultipathSessionInner {
            id,
            remote_peer,
            conn: conn.clone(),
            started_at: Instant::now(),
            scheduler: RwLock::new(scheduler),
            path_costs: RwLock::new(costs),
            path_states: RwLock::new(states),
            health_config: PathHealthConfig::default(),
            next_redundant_seq: AtomicU64::new(1),
            dedup: Mutex::new(RedundantDeduplicator::default()),
            redundant_rx: AsyncMutex::new(None),
            redundant_abort: Mutex::new(None),
            state: state_tx,
            events: events_tx,
            close_reason: OnceCell::new(),
            watcher_abort: OnceLock::new(),
        });

        let weak = Arc::downgrade(&inner);
        let task = tokio::spawn(async move {
            let reason = conn.closed().await;
            if let Some(inner) = weak.upgrade() {
                inner.mark_closed(reason);
            }
        });
        let _ = inner.watcher_abort.set(task.abort_handle());

        tracing::info!(
            session_id = %id,
            peer_id = %remote_peer.short_hex(),
            multipath = inner.conn.is_multipath_enabled(),
            "multipath session active"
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

    /// Returns the current logical [`SessionState`].
    #[must_use]
    pub fn state(&self) -> SessionState {
        *self.inner.state.borrow()
    }

    /// Returns the honest capability contract for Multipath QUIC.
    #[must_use]
    pub fn capabilities(&self) -> TransportCapabilities {
        self.inner.conn.capabilities()
    }

    /// Returns `true` if `draft-ietf-quic-multipath` was negotiated.
    #[must_use]
    pub fn is_multipath_enabled(&self) -> bool {
        self.inner.conn.is_multipath_enabled()
    }

    /// Subscribes to lifecycle events emitted by this session.
    #[must_use]
    pub fn subscribe_events(&self) -> broadcast::Receiver<SessionEvent> {
        self.inner.events.subscribe()
    }

    /// Replaces the active [`SchedulerPolicy`] used for subsequent streams.
    pub fn set_scheduler(&self, policy: SchedulerPolicy) {
        if let Ok(mut guard) = self.inner.scheduler.write() {
            *guard = policy;
        }
    }

    /// Opens an additional concurrent path with an explicit [`PathCost`] and
    /// [`MultipathPathStatus`].
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::SessionClosed`] or [`HodionError::Transport`].
    pub async fn add_path(
        &self,
        remote_addr: SocketAddr,
        local_ip: Option<IpAddr>,
        cost: PathCost,
        status: MultipathPathStatus,
    ) -> Result<PathId, HodionError> {
        if self.state().is_terminal() {
            return Err(HodionError::SessionClosed);
        }
        let path_id = self
            .inner
            .conn
            .open_path(remote_addr, local_ip, status)
            .await?;
        if let Ok(mut costs) = self.inner.path_costs.write() {
            costs.insert(path_id, cost);
        }
        if let Ok(mut states) = self.inner.path_states.write() {
            states.insert(path_id, PathState::Active);
        }
        tracing::info!(
            session_id = %self.inner.id,
            %path_id,
            %remote_addr,
            ?cost,
            ?status,
            "opened multipath path"
        );
        Ok(path_id)
    }

    /// Updates the operator/OS [`PathCost`] classification for `path_id`.
    pub fn set_path_cost(&self, path_id: PathId, cost: PathCost) {
        if let Ok(mut costs) = self.inner.path_costs.write() {
            costs.insert(path_id, cost);
        }
    }

    /// Updates the advertised [`MultipathPathStatus`] for `path_id`.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::Transport`] if updating the path fails.
    pub fn set_path_status(
        &self,
        path_id: PathId,
        status: MultipathPathStatus,
    ) -> Result<(), HodionError> {
        Ok(self.inner.conn.set_path_status(path_id, status)?)
    }

    /// Closes an individual path without tearing down the session.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::Transport`] if closing fails.
    pub fn close_path(&self, path_id: PathId) -> Result<(), HodionError> {
        self.inner.conn.close_path(path_id)?;
        if let Ok(mut states) = self.inner.path_states.write() {
            states.insert(path_id, PathState::Closed);
        }
        Ok(())
    }

    /// Emits a ping probe on `path_id` to refresh RTT estimates.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::Transport`] if the path is closed or unknown.
    pub fn ping_path(&self, path_id: PathId) -> Result<(), HodionError> {
        Ok(self.inner.conn.ping_path(path_id)?)
    }

    /// Reads live per-path counters from `noq`.
    #[must_use]
    pub fn path_stats(&self, path_id: PathId) -> Option<MultipathPathStats> {
        self.inner
            .conn
            .path_stats(path_id, self.inner.started_at.elapsed())
    }

    /// Builds current [`PathSnapshot`]s for all known paths.
    #[must_use]
    pub fn path_snapshots(&self) -> Vec<PathSnapshot> {
        let now = self.inner.started_at.elapsed();
        let ids = self.inner.conn.path_ids();
        let costs = self
            .inner
            .path_costs
            .read()
            .map_or_else(|_| BTreeMap::new(), |g| g.clone());
        let states = self
            .inner
            .path_states
            .read()
            .map_or_else(|_| BTreeMap::new(), |g| g.clone());

        let mut snapshots = Vec::with_capacity(ids.len());
        let mut updates = Vec::new();
        for id in ids {
            let Some(path_counters) = self.inner.conn.path_stats(id, now) else {
                continue;
            };
            let current = states.get(&id).copied().unwrap_or(PathState::Active);
            let estimated = EstimatedPathMetrics::derive(&path_counters.observed, 0, 0);
            let next = evaluate_path_health(
                current,
                &path_counters.observed,
                &estimated,
                now,
                &self.inner.health_config,
            );
            if next != current {
                updates.push((id, next));
            }
            snapshots.push(PathSnapshot {
                id,
                state: current,
                cost: costs.get(&id).copied().unwrap_or(PathCost::Unknown),
                observed: path_counters.observed,
                estimated,
            });
        }
        if !updates.is_empty()
            && let Ok(mut guard) = self.inner.path_states.write()
        {
            for (id, next) in updates {
                guard.insert(id, next);
            }
        }
        snapshots
    }

    /// Opens a bidirectional stream scheduled according to `intent` and the
    /// session's active [`SchedulerPolicy`].
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::SessionClosed`],
    /// [`HodionError::NoPermittedPathForIntent`], or [`HodionError::Transport`].
    pub async fn open_stream(
        &self,
        intent: StreamIntent,
    ) -> Result<MultipathBidiStream, HodionError> {
        if self.state().is_terminal() {
            return Err(HodionError::SessionClosed);
        }
        let policy = self
            .inner
            .scheduler
            .read()
            .map_or_else(|_| SchedulerPolicy::default(), |g| *g);
        let snapshots = self.path_snapshots();
        let directive = policy.schedule(&snapshots, intent);

        let affinity = match &directive {
            PathDirective::Pin(id) => MultipathAffinity::Sticky(*id),
            PathDirective::Aggregate(_) | PathDirective::Duplicate(_) => MultipathAffinity::Any,
            PathDirective::Defer => return Err(HodionError::NoPermittedPathForIntent(intent)),
        };

        let (send, recv) = self.inner.conn.open_bi_with_affinity(affinity).await?;
        tracing::debug!(
            session_id = %self.inner.id,
            peer_id = %self.inner.remote_peer.short_hex(),
            ?intent,
            ?directive,
            "opened scheduled multipath stream"
        );
        Ok(MultipathBidiStream::new(
            send,
            recv,
            Some(intent),
            Some(directive),
        ))
    }

    /// Accepts the next incoming bidirectional stream.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::Transport`] if accepting fails or closes.
    pub async fn accept_stream(&self) -> Result<MultipathBidiStream, HodionError> {
        let (send, recv) = self.inner.conn.accept_bi().await?;
        Ok(MultipathBidiStream::new(send, recv, None, None))
    }

    /// Replicates a small critical payload across distinct paths selected for
    /// [`StreamIntent::Redundant`], framed with an 8-byte sequence header so
    /// [`Self::recv_redundant`] can deduplicate arrivals.
    ///
    /// Succeeds as long as at least one replica transmits without error, and
    /// returns the list of [`PathId`]s transmitted on.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::SessionClosed`],
    /// [`HodionError::NoPermittedPathForIntent`], or [`HodionError::Transport`]
    /// if every replica fails.
    pub async fn send_redundant(&self, payload: &[u8]) -> Result<Vec<PathId>, HodionError> {
        if self.state().is_terminal() {
            return Err(HodionError::SessionClosed);
        }
        let policy = self
            .inner
            .scheduler
            .read()
            .map_or_else(|_| SchedulerPolicy::default(), |g| *g);
        let snapshots = self.path_snapshots();
        let directive = policy.schedule(&snapshots, StreamIntent::Redundant);

        let targets = match directive {
            PathDirective::Duplicate(ids) | PathDirective::Aggregate(ids) => ids,
            PathDirective::Pin(id) => vec![id],
            PathDirective::Defer => {
                return Err(HodionError::NoPermittedPathForIntent(
                    StreamIntent::Redundant,
                ));
            }
        };

        let seq = self
            .inner
            .next_redundant_seq
            .fetch_add(1, Ordering::Relaxed);
        let mut framed = Vec::with_capacity(REDUNDANT_HEADER_LEN + payload.len());
        framed.extend_from_slice(&seq.to_be_bytes());
        framed.extend_from_slice(payload);

        let mut sent_on = Vec::new();
        let mut last_err = None;
        for path_id in targets {
            match self
                .inner
                .conn
                .open_bi_with_affinity(MultipathAffinity::Sticky(path_id))
                .await
            {
                Ok((mut send, _recv)) => {
                    if let Err(err) = send.write_all(&framed).await {
                        tracing::warn!(%path_id, seq, error = %err, "redundant replica write failed");
                        last_err = Some(err);
                        continue;
                    }
                    if let Err(err) = send.finish() {
                        tracing::warn!(%path_id, seq, error = %err, "redundant replica finish failed");
                        last_err = Some(err);
                        continue;
                    }
                    sent_on.push(path_id);
                }
                Err(err) => {
                    tracing::warn!(%path_id, seq, error = %err, "redundant replica open failed");
                    last_err = Some(err);
                }
            }
        }

        if sent_on.is_empty() {
            return Err(last_err.map_or(
                HodionError::NoPermittedPathForIntent(StreamIntent::Redundant),
                HodionError::Transport,
            ));
        }

        Ok(sent_on)
    }

    /// Receives the next unseen redundant payload sent by
    /// [`Self::send_redundant`], skipping duplicate sequence numbers via the
    /// bounded [`RedundantDeduplicator`].
    ///
    /// Incoming replica streams are drained concurrently (bounded to
    /// 64 in-flight readers) so a lower-numbered stream ID stuck on a
    /// blackholed path never head-of-line blocks a higher-numbered replica
    /// arriving on a healthy path (RFC 9000 Section 2.1).
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::InvalidRedundantFrame`] if a frame is shorter
    /// than 8 bytes, [`HodionError::SessionClosed`] if the session closed, or
    /// [`HodionError::Transport`] if accepting fails.
    pub async fn recv_redundant(&self, max_bytes: usize) -> Result<Vec<u8>, HodionError> {
        let cap = max_bytes.saturating_add(REDUNDANT_HEADER_LEN);
        let mut rx_guard = self.inner.redundant_rx.lock().await;
        if rx_guard.is_none() {
            let (tx, rx) = mpsc::channel(REDUNDANT_CHANNEL_CAPACITY);
            let weak = Arc::downgrade(&self.inner);
            let conn = self.inner.conn.clone();
            let acceptor = tokio::spawn(async move {
                run_redundant_acceptor(weak, conn, tx, cap).await;
            });
            if let Ok(mut abort_guard) = self.inner.redundant_abort.lock() {
                *abort_guard = Some(acceptor.abort_handle());
            }
            *rx_guard = Some(rx);
        }

        let Some(rx) = rx_guard.as_mut() else {
            return Err(HodionError::SessionClosed);
        };
        rx.recv().await.unwrap_or(Err(HodionError::SessionClosed))
    }

    /// Waits until the session reaches [`SessionState::Closed`].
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
        self.inner.mark_closed(CloseReason::LocalClose {
            reason: reason.to_owned(),
        });
        self.inner.conn.close(0, reason.as_bytes());
    }
}

impl MultipathSessionInner {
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
                "multipath session closed"
            );
            let _ = self.events.send(SessionEvent::StateChanged { from, to });
            let _ = self.events.send(SessionEvent::Closed { reason });
        }
    }
}

async fn run_redundant_acceptor(
    weak: std::sync::Weak<MultipathSessionInner>,
    conn: MultipathConnection,
    tx: mpsc::Sender<RedundantResult>,
    cap: usize,
) {
    let mut readers = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = readers.join_next(), if !readers.is_empty() => {}
            accepted = conn.accept_bi(), if readers.len() < MAX_CONCURRENT_REDUNDANT_READERS => {
                match accepted {
                    Ok((_send, mut recv)) => {
                        let weak_reader = weak.clone();
                        let tx_reader = tx.clone();
                        readers.spawn(async move {
                            let frame = match recv.read_to_end(cap).await {
                                Ok(bytes) => bytes,
                                Err(err) => {
                                    tracing::debug!(error = %err, "redundant replica read ended with error");
                                    return;
                                }
                            };
                            if frame.len() < REDUNDANT_HEADER_LEN {
                                let _ = tx_reader.send(Err(HodionError::InvalidRedundantFrame)).await;
                                return;
                            }
                            let Ok(seq_bytes) = <[u8; REDUNDANT_HEADER_LEN]>::try_from(&frame[..REDUNDANT_HEADER_LEN]) else {
                                let _ = tx_reader.send(Err(HodionError::InvalidRedundantFrame)).await;
                                return;
                            };
                            let seq = u64::from_be_bytes(seq_bytes);
                            let Some(inner) = weak_reader.upgrade() else {
                                return;
                            };
                            let is_new = inner
                                .dedup
                                .lock()
                                .map_or(true, |mut dedup| dedup.check_and_insert(seq));
                            if is_new {
                                let _ = tx_reader.send(Ok(frame[REDUNDANT_HEADER_LEN..].to_vec())).await;
                            } else {
                                tracing::debug!(
                                    session_id = %inner.id,
                                    seq,
                                    "discarded duplicate redundant message"
                                );
                            }
                        });
                    }
                    Err(err) => {
                        let _ = tx.send(Err(HodionError::Transport(err))).await;
                        break;
                    }
                }
            }
        }
    }
}

/// Bidirectional stream belonging to a [`MultipathSession`].
#[derive(Debug)]
pub struct MultipathBidiStream {
    send: MultipathSendStream,
    recv: MultipathRecvStream,
    intent: Option<StreamIntent>,
    directive: Option<PathDirective>,
}

impl MultipathBidiStream {
    const fn new(
        send: MultipathSendStream,
        recv: MultipathRecvStream,
        intent: Option<StreamIntent>,
        directive: Option<PathDirective>,
    ) -> Self {
        Self {
            send,
            recv,
            intent,
            directive,
        }
    }

    /// Returns the locally declared [`StreamIntent`], if opened locally.
    #[must_use]
    pub const fn intent(&self) -> Option<StreamIntent> {
        self.intent
    }

    /// Returns the [`PathDirective`] chosen by the scheduler when opened.
    #[must_use]
    pub const fn scheduled_directive(&self) -> Option<&PathDirective> {
        self.directive.as_ref()
    }

    /// Splits this stream into independent send and receive halves.
    #[must_use]
    pub fn split(self) -> (MultipathSendStream, MultipathRecvStream) {
        (self.send, self.recv)
    }

    /// Writes all bytes in `data` into the sending half.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::Transport`] if writing fails.
    pub async fn write_all(&mut self, data: &[u8]) -> Result<(), HodionError> {
        Ok(self.send.write_all(data).await?)
    }

    /// Gracefully finishes the sending half.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::Transport`] if already closed.
    pub fn finish(&mut self) -> Result<(), HodionError> {
        Ok(self.send.finish()?)
    }

    /// Reads up to `buf.len()` bytes, returning `Ok(None)` at EOF.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::Transport`] if reading fails.
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<Option<usize>, HodionError> {
        Ok(self.recv.read(buf).await?)
    }

    /// Reads all remaining bytes up to `max_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::Transport`] if reading fails or exceeds
    /// `max_bytes`.
    pub async fn read_to_end(&mut self, max_bytes: usize) -> Result<Vec<u8>, HodionError> {
        Ok(self.recv.read_to_end(max_bytes).await?)
    }
}
