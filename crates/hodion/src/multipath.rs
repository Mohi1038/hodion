//! Concurrent Multipath QUIC node, session, and intent-driven stream API
//! backed by `noq` (`draft-ietf-quic-multipath`).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::Instant;

use bytes::Bytes;
use hodion_core::{
    CloseReason, DynamicAuthPolicy, EndpointFilterPolicy, EstimatedPathMetrics, Keypair,
    MultipathScheduler, PathCost, PathDirective, PathHealthConfig, PathId, PathManagerConfig,
    PathSnapshot, PathState, PeerAuthPolicy, PeerId, REDUNDANT_FRAME_HEADER_LEN, RecoveryPolicy,
    RedundantDeduplicator, SchedulerPolicy, SessionEvent, SessionId, SessionState, StreamIntent,
    TransportCapabilities, decode_redundant_frame, encode_redundant_frame, evaluate_path_health,
};
use hodion_net::{InterfaceCost, NetworkInterface, bind_udp_to_interface};
use hodion_transport::{
    MultipathAffinity, MultipathConfig, MultipathConnection, MultipathEndpoint, MultipathPathStats,
    MultipathPathStatus, MultipathRecvStream, MultipathSendStream,
};
use tokio::sync::{Mutex as AsyncMutex, OnceCell, broadcast, mpsc, watch};
use tokio::task::{AbortHandle, JoinSet};

use crate::config::NodeConfig;
use crate::error::HodionError;
use crate::locator::PeerLocator;
use crate::path_manager::spawn_multipath_path_manager;

const EVENT_CHANNEL_CAPACITY: usize = 64;
const MAX_CONCURRENT_REDUNDANT_READERS: usize = 64;
const REDUNDANT_CHANNEL_CAPACITY: usize = 64;

type RedundantResult = Result<Vec<u8>, HodionError>;

/// Converts an OS [`InterfaceCost`] reported by `hodion-net` into the
/// scheduler's [`PathCost`].
#[must_use]
pub const fn interface_cost_to_path_cost(cost: InterfaceCost) -> PathCost {
    match cost {
        InterfaceCost::Unmetered => PathCost::Unmetered,
        InterfaceCost::Metered => PathCost::Metered,
        InterfaceCost::Unknown => PathCost::Unknown,
    }
}

#[derive(Clone)]
struct SchedulerHandle(Arc<dyn MultipathScheduler>);

impl std::fmt::Debug for SchedulerHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MultipathScheduler(..)")
    }
}

impl SchedulerHandle {
    fn from_policy(policy: SchedulerPolicy) -> Self {
        Self(Arc::new(policy))
    }

    fn from_arc(scheduler: Arc<dyn MultipathScheduler>) -> Self {
        Self(scheduler)
    }

    fn schedule(&self, paths: &[PathSnapshot], intent: StreamIntent) -> PathDirective {
        self.0.schedule(paths, intent)
    }
}

/// Builder for configuring and binding a [`MultipathNode`].
#[derive(Debug)]
pub struct MultipathNodeBuilder {
    identity: Option<Keypair>,
    bind_addr: SocketAddr,
    bind_interface: Option<NetworkInterface>,
    prebound_socket: Option<UdpSocket>,
    multipath_config: MultipathConfig,
    scheduler: SchedulerHandle,
}

impl Default for MultipathNodeBuilder {
    fn default() -> Self {
        Self {
            identity: None,
            bind_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
            bind_interface: None,
            prebound_socket: None,
            multipath_config: MultipathConfig::default(),
            scheduler: SchedulerHandle::from_policy(SchedulerPolicy::default()),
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
            prebound_socket: None,
            multipath_config: config.multipath.clone(),
            scheduler: SchedulerHandle::from_policy(config.scheduler),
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

    /// Reuses an existing non-blocking UDP socket (for example, a socket
    /// returned from [`crate::punch_udp_hole`]).
    #[must_use]
    pub fn udp_socket(mut self, socket: UdpSocket) -> Self {
        self.prebound_socket = Some(socket);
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
    pub fn scheduler(mut self, policy: SchedulerPolicy) -> Self {
        self.scheduler = SchedulerHandle::from_policy(policy);
        self
    }

    /// Installs a custom [`MultipathScheduler`] implementation (such as
    /// [`crate::AdaptiveHedgedScheduler`]) as the default for new sessions.
    #[must_use]
    pub fn custom_scheduler(mut self, scheduler: Arc<dyn MultipathScheduler>) -> Self {
        self.scheduler = SchedulerHandle::from_arc(scheduler);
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
        let (endpoint, local_interface, initial_path_cost) = if let Some(socket) =
            self.prebound_socket
        {
            let ep = MultipathEndpoint::from_udp_socket(socket, keypair, &self.multipath_config)?;
            let (name, cost) = self
                .bind_interface
                .map_or((None, PathCost::Unmetered), |iface| {
                    (Some(iface.name), interface_cost_to_path_cost(iface.cost))
                });
            (ep, name, cost)
        } else if let Some(interface) = self.bind_interface {
            let cost = interface_cost_to_path_cost(interface.cost);
            let socket = bind_udp_to_interface(&interface, self.bind_addr)?;
            let ep = MultipathEndpoint::from_udp_socket(socket, keypair, &self.multipath_config)?;
            (ep, Some(interface.name), cost)
        } else {
            let ep = MultipathEndpoint::bind(self.bind_addr, keypair, &self.multipath_config)?;
            (ep, None, PathCost::Unmetered)
        };
        let local_addr = endpoint.local_addr()?;

        tracing::info!(
            peer_id = %local_peer_id.short_hex(),
            %local_addr,
            max_paths = self.multipath_config.max_concurrent_paths,
            ?initial_path_cost,
            "hodion multipath node bound"
        );

        Ok(MultipathNode {
            local_peer_id,
            local_interface,
            initial_path_cost,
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
    local_interface: Option<String>,
    initial_path_cost: PathCost,
    endpoint: MultipathEndpoint,
    scheduler: SchedulerHandle,
}

#[derive(Clone)]
pub(crate) struct MultipathRecoveryDriver {
    endpoint: MultipathEndpoint,
    locator: Arc<dyn PeerLocator>,
    filter: EndpointFilterPolicy,
    policy: RecoveryPolicy,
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

    /// Returns the shared hot-reloadable [`DynamicAuthPolicy`] enforced on
    /// incoming TLS 1.3 handshakes.
    #[must_use]
    pub fn auth_policy(&self) -> DynamicAuthPolicy {
        self.endpoint.auth_policy()
    }

    /// Returns the local UDP socket address bound by this node.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::Transport`] if querying the address fails.
    pub fn local_addr(&self) -> Result<SocketAddr, HodionError> {
        Ok(self.endpoint.local_addr()?)
    }

    /// Returns the local interface name pinned on this node, if any.
    #[must_use]
    pub fn local_interface(&self) -> Option<&str> {
        self.local_interface.as_deref()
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
        let local_addr = self.endpoint.local_addr()?;
        MultipathSession::from_connection_with_recovery(
            session_id,
            local_addr,
            conn,
            self.scheduler.clone(),
            self.initial_path_cost,
            None,
        )
    }

    /// Resolves candidate addresses for `peer_id` via `locator`, filters them
    /// through `filter`, and attempts to establish a mutually authenticated
    /// Multipath QUIC session against each permitted candidate in order.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::NoReachableEndpoints`] if no candidate passes
    /// `filter` or every permitted candidate fails to connect.
    pub async fn connect_peer(
        &self,
        peer_id: PeerId,
        locator: &dyn PeerLocator,
        filter: &EndpointFilterPolicy,
    ) -> Result<MultipathSession, HodionError> {
        let raw_candidates = locator.resolve(&peer_id).await;
        let allowed = filter.filter(&raw_candidates);
        if allowed.is_empty() {
            tracing::warn!(
                peer_id = %peer_id.short_hex(),
                discovered = raw_candidates.len(),
                "no candidate endpoints permitted by filter policy"
            );
            return Err(HodionError::NoReachableEndpoints(peer_id));
        }

        for candidate in allowed {
            match self.connect(peer_id, candidate.addr).await {
                Ok(session) => return Ok(session),
                Err(err) => {
                    tracing::warn!(
                        peer_id = %peer_id.short_hex(),
                        addr = %candidate.addr,
                        source = ?candidate.source,
                        error = %err,
                        "multipath candidate endpoint failed, trying next"
                    );
                }
            }
        }

        Err(HodionError::NoReachableEndpoints(peer_id))
    }

    /// Connects via `locator` and `filter`, attaching an automatic
    /// authenticated recovery driver driven by `recovery`.
    ///
    /// Explicit local or remote closes never trigger recovery. Total outages
    /// (`IdleTimeout` or `TransportError`) transition the logical session
    /// through `Active -> Recovering -> Active` while pinning the same
    /// [`PeerId`] and preserving the same [`SessionId`].
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::NoReachableEndpoints`] if no candidate passes
    /// `filter` or every permitted candidate fails initial connection.
    pub async fn connect_peer_with_recovery(
        &self,
        peer_id: PeerId,
        locator: Arc<dyn PeerLocator>,
        filter: EndpointFilterPolicy,
        recovery: RecoveryPolicy,
    ) -> Result<MultipathSession, HodionError> {
        let raw_candidates = locator.resolve(&peer_id).await;
        let allowed = filter.filter(&raw_candidates);
        if allowed.is_empty() {
            tracing::warn!(
                peer_id = %peer_id.short_hex(),
                discovered = raw_candidates.len(),
                "no candidate endpoints permitted by filter policy"
            );
            return Err(HodionError::NoReachableEndpoints(peer_id));
        }

        for candidate in allowed {
            let session_id = SessionId::generate()?;
            match self.endpoint.connect(peer_id, candidate.addr).await {
                Ok(conn) => {
                    let local_addr = self.endpoint.local_addr()?;
                    let driver = MultipathRecoveryDriver {
                        endpoint: self.endpoint.clone(),
                        locator: Arc::clone(&locator),
                        filter,
                        policy: recovery,
                    };
                    return MultipathSession::from_connection_with_recovery(
                        session_id,
                        local_addr,
                        conn,
                        self.scheduler.clone(),
                        self.initial_path_cost,
                        Some(driver),
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        %session_id,
                        peer_id = %peer_id.short_hex(),
                        addr = %candidate.addr,
                        source = ?candidate.source,
                        error = %err,
                        "multipath candidate endpoint failed, trying next"
                    );
                }
            }
        }

        Err(HodionError::NoReachableEndpoints(peer_id))
    }

    /// Connects via `locator` and `filter`, attaching both automatic Tier 2
    /// outage recovery and an autonomous background path manager driven by
    /// `path_manager`.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError`] if initial connection or path-manager setup
    /// fails.
    pub async fn connect_managed(
        &self,
        peer_id: PeerId,
        locator: Arc<dyn PeerLocator>,
        filter: EndpointFilterPolicy,
        recovery: RecoveryPolicy,
        path_manager: PathManagerConfig,
    ) -> Result<MultipathSession, HodionError> {
        let session = self
            .connect_peer_with_recovery(peer_id, Arc::clone(&locator), filter, recovery)
            .await?;
        session.enable_path_manager(locator, filter, path_manager)?;
        Ok(session)
    }

    /// Rebinds this node's endpoint to a new UDP socket.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::Transport`] if rebinding fails.
    pub fn rebind_socket(&self, socket: UdpSocket) -> Result<SocketAddr, HodionError> {
        Ok(self.endpoint.rebind(socket)?)
    }

    /// Pins a fresh UDP socket to `interface` at `local_addr` and rebinds this
    /// node's endpoint to it.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::Net`] if socket creation/pinning fails or
    /// [`HodionError::Transport`] if rebinding fails.
    pub fn rebind_interface(
        &self,
        interface: &NetworkInterface,
        local_addr: SocketAddr,
    ) -> Result<SocketAddr, HodionError> {
        let socket = bind_udp_to_interface(interface, local_addr)?;
        self.rebind_socket(socket)
    }

    /// Rebinds this node's endpoint to `socket` and records a
    /// [`SessionEvent::PathMigrated`] event on `session`.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::MigrationUnsupported`],
    /// [`HodionError::SessionClosed`], or [`HodionError::Transport`].
    pub fn migrate_session_to_socket(
        &self,
        session: &MultipathSession,
        socket: UdpSocket,
    ) -> Result<SocketAddr, HodionError> {
        if !session.capabilities().single_path_migration {
            return Err(HodionError::MigrationUnsupported);
        }
        if session.state().is_terminal() {
            return Err(HodionError::SessionClosed);
        }
        let from_local = self.local_addr()?;
        let to_local = self.rebind_socket(socket)?;
        session.record_path_migration(from_local, to_local, None);
        Ok(to_local)
    }

    /// Pins a fresh UDP socket to `interface` at `local_addr`, rebinds this
    /// node's endpoint to it, and records a [`SessionEvent::PathMigrated`]
    /// event on `session`.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::MigrationUnsupported`],
    /// [`HodionError::SessionClosed`], [`HodionError::Net`], or
    /// [`HodionError::Transport`].
    pub fn migrate_session_to_interface(
        &self,
        session: &MultipathSession,
        interface: &NetworkInterface,
        local_addr: SocketAddr,
    ) -> Result<SocketAddr, HodionError> {
        if !session.capabilities().single_path_migration {
            return Err(HodionError::MigrationUnsupported);
        }
        if session.state().is_terminal() {
            return Err(HodionError::SessionClosed);
        }
        let from_local = self.local_addr()?;
        let to_local = self.rebind_interface(interface, local_addr)?;
        session.record_path_migration(from_local, to_local, Some(&interface.name));
        Ok(to_local)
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
        let local_addr = self.endpoint.local_addr()?;
        let session = MultipathSession::from_connection_with_recovery(
            session_id,
            local_addr,
            conn,
            self.scheduler.clone(),
            self.initial_path_cost,
            None,
        )?;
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

/// Non-owning handle used by background tasks so dropping the last public
/// [`MultipathSession`] aborts them instead of creating an `Arc` cycle.
#[derive(Debug, Clone)]
pub(crate) struct WeakMultipathSession(Weak<MultipathSessionInner>);

impl WeakMultipathSession {
    pub(crate) fn upgrade(&self) -> Option<MultipathSession> {
        self.0.upgrade().map(|inner| MultipathSession { inner })
    }
}

#[derive(Debug)]
struct MultipathSessionInner {
    id: SessionId,
    remote_peer: PeerId,
    conn: RwLock<MultipathConnection>,
    local_addr: RwLock<SocketAddr>,
    started_at: Instant,
    scheduler: RwLock<SchedulerHandle>,
    path_costs: RwLock<BTreeMap<PathId, PathCost>>,
    path_states: RwLock<BTreeMap<PathId, PathState>>,
    path_statuses: RwLock<BTreeMap<PathId, MultipathPathStatus>>,
    path_probe_failures: RwLock<BTreeMap<PathId, u32>>,
    path_recovery_streaks: RwLock<BTreeMap<PathId, u32>>,
    path_healthy_rx: RwLock<BTreeMap<PathId, u64>>,
    health_config: RwLock<PathHealthConfig>,
    next_redundant_seq: AtomicU64,
    dedup: Mutex<RedundantDeduplicator>,
    redundant_rx: AsyncMutex<Option<mpsc::Receiver<RedundantResult>>>,
    redundant_abort: Mutex<Option<AbortHandle>>,
    state: watch::Sender<SessionState>,
    events: broadcast::Sender<SessionEvent>,
    close_reason: OnceCell<CloseReason>,
    watcher_abort: Mutex<Option<AbortHandle>>,
    path_manager_abort: Mutex<Option<AbortHandle>>,
}

impl Drop for MultipathSessionInner {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.watcher_abort.lock()
            && let Some(abort) = guard.take()
        {
            abort.abort();
        }
        if let Ok(mut guard) = self.redundant_abort.lock()
            && let Some(abort) = guard.take()
        {
            abort.abort();
        }
        if let Ok(mut guard) = self.path_manager_abort.lock()
            && let Some(abort) = guard.take()
        {
            abort.abort();
        }
    }
}

impl MultipathSession {
    fn from_connection_with_recovery(
        id: SessionId,
        local_addr: SocketAddr,
        conn: MultipathConnection,
        scheduler: SchedulerHandle,
        initial_path_cost: PathCost,
        recovery: Option<MultipathRecoveryDriver>,
    ) -> Result<Self, HodionError> {
        let mut initial = SessionState::Idle;
        initial.transition(SessionState::Connecting)?;
        initial.transition(SessionState::Active)?;

        let remote_peer = conn.remote_peer();
        let multipath_enabled = conn.is_multipath_enabled();
        let mut costs = BTreeMap::new();
        costs.insert(PathId::new(0), initial_path_cost);
        let mut states = BTreeMap::new();
        states.insert(PathId::new(0), PathState::Active);
        let mut statuses = BTreeMap::new();
        statuses.insert(PathId::new(0), MultipathPathStatus::Available);

        let (state_tx, _) = watch::channel(initial);
        let (events_tx, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);

        let inner = Arc::new(MultipathSessionInner {
            id,
            remote_peer,
            conn: RwLock::new(conn.clone()),
            local_addr: RwLock::new(local_addr),
            started_at: Instant::now(),
            scheduler: RwLock::new(scheduler),
            path_costs: RwLock::new(costs),
            path_states: RwLock::new(states),
            path_statuses: RwLock::new(statuses),
            path_probe_failures: RwLock::new(BTreeMap::new()),
            path_recovery_streaks: RwLock::new(BTreeMap::new()),
            path_healthy_rx: RwLock::new(BTreeMap::new()),
            health_config: RwLock::new(PathHealthConfig::default()),
            next_redundant_seq: AtomicU64::new(1),
            dedup: Mutex::new(RedundantDeduplicator::default()),
            redundant_rx: AsyncMutex::new(None),
            redundant_abort: Mutex::new(None),
            state: state_tx,
            events: events_tx,
            close_reason: OnceCell::new(),
            watcher_abort: Mutex::new(None),
            path_manager_abort: Mutex::new(None),
        });

        spawn_multipath_watcher(&inner, conn, recovery);

        tracing::info!(
            session_id = %id,
            peer_id = %remote_peer.short_hex(),
            %local_addr,
            multipath = multipath_enabled,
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

    /// Returns the primary remote socket address of this session.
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

    /// Returns the recorded remote socket address for `path_id`, if known.
    #[must_use]
    pub fn path_remote_addr(&self, path_id: PathId) -> Option<SocketAddr> {
        self.inner
            .current_conn()
            .and_then(|c| c.path_remote_addr(path_id))
    }

    /// Returns the current logical [`SessionState`].
    #[must_use]
    pub fn state(&self) -> SessionState {
        *self.inner.state.borrow()
    }

    /// Returns the honest capability contract for Multipath QUIC.
    #[must_use]
    pub fn capabilities(&self) -> TransportCapabilities {
        self.inner.current_conn().map_or_else(
            || hodion_transport::TransportKind::MultipathQuic.capabilities(),
            |c| c.capabilities(),
        )
    }

    /// Returns `true` if `draft-ietf-quic-multipath` was negotiated.
    #[must_use]
    pub fn is_multipath_enabled(&self) -> bool {
        self.inner
            .current_conn()
            .is_some_and(|c| c.is_multipath_enabled())
    }

    /// Subscribes to lifecycle events emitted by this session.
    #[must_use]
    pub fn subscribe_events(&self) -> broadcast::Receiver<SessionEvent> {
        self.inner.events.subscribe()
    }

    /// Replaces the active [`SchedulerPolicy`] used for subsequent streams.
    pub fn set_scheduler(&self, policy: SchedulerPolicy) {
        if let Ok(mut guard) = self.inner.scheduler.write() {
            *guard = SchedulerHandle::from_policy(policy);
        }
    }

    /// Replaces the active scheduler with a custom [`MultipathScheduler`]
    /// implementation (such as [`crate::AdaptiveHedgedScheduler`]).
    pub fn set_custom_scheduler(&self, scheduler: Arc<dyn MultipathScheduler>) {
        if let Ok(mut guard) = self.inner.scheduler.write() {
            *guard = SchedulerHandle::from_arc(scheduler);
        }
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
    /// Returns [`HodionError::SessionClosed`] or [`HodionError::Transport`].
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
        let conn = self
            .inner
            .current_conn()
            .ok_or(HodionError::SessionClosed)?;
        let path_id = conn.open_path(remote_addr, local_ip, status).await?;
        if let Ok(mut costs) = self.inner.path_costs.write() {
            costs.insert(path_id, cost);
        }
        if let Ok(mut states) = self.inner.path_states.write() {
            states.insert(path_id, PathState::Active);
        }
        if let Ok(mut statuses) = self.inner.path_statuses.write() {
            statuses.insert(path_id, status);
        }
        let _ = self.inner.events.send(SessionEvent::PathOpened {
            path_id,
            remote_addr,
        });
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
    /// Returns [`HodionError::SessionClosed`] or [`HodionError::Transport`].
    pub fn set_path_status(
        &self,
        path_id: PathId,
        status: MultipathPathStatus,
    ) -> Result<(), HodionError> {
        let conn = self
            .inner
            .current_conn()
            .ok_or(HodionError::SessionClosed)?;
        conn.set_path_status(path_id, status)?;
        if let Ok(mut statuses) = self.inner.path_statuses.write() {
            statuses.insert(path_id, status);
        }
        Ok(())
    }

    /// Closes an individual path without tearing down the session.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::SessionClosed`] or [`HodionError::Transport`].
    pub fn close_path(&self, path_id: PathId) -> Result<(), HodionError> {
        let conn = self
            .inner
            .current_conn()
            .ok_or(HodionError::SessionClosed)?;
        conn.close_path(path_id)?;
        if let Ok(mut states) = self.inner.path_states.write() {
            states.insert(path_id, PathState::Closed);
        }
        if let Ok(mut statuses) = self.inner.path_statuses.write() {
            statuses.remove(&path_id);
        }
        if let Ok(mut failures) = self.inner.path_probe_failures.write() {
            failures.remove(&path_id);
        }
        if let Ok(mut streaks) = self.inner.path_recovery_streaks.write() {
            streaks.remove(&path_id);
        }
        if let Ok(mut healthy_rx) = self.inner.path_healthy_rx.write() {
            healthy_rx.remove(&path_id);
        }
        let _ = self.inner.events.send(SessionEvent::PathClosed { path_id });
        Ok(())
    }

    /// Emits a ping probe on `path_id` to refresh RTT measurements.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::SessionClosed`] or [`HodionError::Transport`].
    pub fn ping_path(&self, path_id: PathId) -> Result<(), HodionError> {
        let conn = self
            .inner
            .current_conn()
            .ok_or(HodionError::SessionClosed)?;
        Ok(conn.ping_path(path_id)?)
    }

    /// Reads live per-path counters from `noq`.
    #[must_use]
    pub fn path_stats(&self, path_id: PathId) -> Option<MultipathPathStats> {
        self.inner
            .current_conn()?
            .path_stats(path_id, self.inner.started_at.elapsed())
    }

    /// Builds current [`PathSnapshot`]s for all known paths, emitting
    /// [`SessionEvent::PathStateChanged`] on transitions and updating
    /// [`SessionState`] between `Active` and `Degraded`.
    #[must_use]
    pub fn path_snapshots(&self) -> Vec<PathSnapshot> {
        let Some(conn) = self.inner.current_conn() else {
            return Vec::new();
        };
        let now = self.inner.started_at.elapsed();
        let ids = conn.path_ids();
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
        let health_config = self
            .inner
            .health_config
            .read()
            .map_or_else(|_| PathHealthConfig::default(), |g| g.clone());
        let probe_failures = self
            .inner
            .path_probe_failures
            .read()
            .map_or_else(|_| BTreeMap::new(), |g| g.clone());
        let recovery_streaks = self
            .inner
            .path_recovery_streaks
            .read()
            .map_or_else(|_| BTreeMap::new(), |g| g.clone());
        let healthy_rx = self
            .inner
            .path_healthy_rx
            .read()
            .map_or_else(|_| BTreeMap::new(), |g| g.clone());

        let mut snapshots = Vec::with_capacity(ids.len());
        let mut updates = Vec::new();
        let mut streak_updates = Vec::new();
        let mut any_active = false;
        let mut any_degraded_or_suspect = false;

        for id in ids {
            let Some(path_counters) = conn.path_stats(id, now) else {
                continue;
            };
            let current = states.get(&id).copied().unwrap_or(PathState::Active);
            let failures = probe_failures.get(&id).copied().unwrap_or(0);
            let prev_streak = recovery_streaks.get(&id).copied().unwrap_or(0);
            let prev_healthy_rx = healthy_rx.get(&id).copied().unwrap_or(0);

            let silent = path_counters
                .observed
                .last_activity_at
                .is_some_and(|last| now.saturating_sub(last) >= health_config.suspect_silence);
            let loss = if path_counters.observed.loss_rate.is_finite() {
                path_counters.observed.loss_rate.clamp(0.0, 1.0)
            } else {
                1.0
            };
            let impaired = loss >= health_config.degraded_loss_rate
                || path_counters
                    .observed
                    .srtt
                    .is_some_and(|rtt| rtt >= health_config.degraded_rtt);

            let mut streak = prev_streak;
            let mut streak_dirty = false;
            let mut next_healthy_rx = None;
            if impaired || silent || failures > 0 {
                streak = 0;
                streak_dirty = prev_streak != 0 || prev_healthy_rx != path_counters.udp_rx_datagrams;
                next_healthy_rx = Some(path_counters.udp_rx_datagrams);
            } else if matches!(current, PathState::Degraded | PathState::Suspect)
                && path_counters.observed.last_activity_at.is_some()
                && path_counters.udp_rx_datagrams > prev_healthy_rx
            {
                streak = prev_streak.saturating_add(1);
                streak_dirty = true;
                next_healthy_rx = Some(path_counters.udp_rx_datagrams);
            }

            let estimated = EstimatedPathMetrics::derive(&path_counters.observed, failures, streak);
            let next = evaluate_path_health(
                current,
                &path_counters.observed,
                &estimated,
                now,
                &health_config,
            );
            if next == PathState::Active && current != PathState::Active {
                streak = 0;
                streak_dirty = true;
                next_healthy_rx = Some(path_counters.udp_rx_datagrams);
            }
            if streak_dirty {
                streak_updates.push((id, streak, next_healthy_rx));
            }
            if next != current {
                updates.push((id, current, next));
            }
            match next {
                PathState::Active => any_active = true,
                PathState::Degraded | PathState::Suspect => any_degraded_or_suspect = true,
                _ => {}
            }
            snapshots.push(PathSnapshot {
                id,
                state: next,
                cost: costs.get(&id).copied().unwrap_or(PathCost::Unknown),
                observed: path_counters.observed,
                estimated,
            });
        }

        if !streak_updates.is_empty() {
            if let Ok(mut guard) = self.inner.path_recovery_streaks.write() {
                for &(id, streak, _) in &streak_updates {
                    guard.insert(id, streak);
                }
            }
            if let Ok(mut guard) = self.inner.path_healthy_rx.write() {
                for &(id, _, rx) in &streak_updates {
                    if let Some(rx_count) = rx {
                        guard.insert(id, rx_count);
                    }
                }
            }
        }

        if !updates.is_empty() {
            if let Ok(mut guard) = self.inner.path_states.write() {
                for &(id, _, next) in &updates {
                    guard.insert(id, next);
                }
            }
            for (path_id, from, to) in updates {
                let _ =
                    self.inner
                        .events
                        .send(SessionEvent::PathStateChanged { path_id, from, to });
            }
        }

        let current_session_state = self.state();
        if matches!(
            current_session_state,
            SessionState::Active | SessionState::Degraded
        ) {
            if any_active && current_session_state == SessionState::Degraded {
                self.inner.transition_state(SessionState::Active);
            } else if !any_active
                && any_degraded_or_suspect
                && current_session_state == SessionState::Active
            {
                self.inner.transition_state(SessionState::Degraded);
            }
        }

        snapshots
    }

    /// Attaches (or replaces) the autonomous background path manager task for
    /// this session.
    ///
    /// The manager stops automatically when the session closes or is dropped.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::SessionClosed`] if the session is already closed.
    pub fn enable_path_manager(
        &self,
        locator: Arc<dyn PeerLocator>,
        filter: EndpointFilterPolicy,
        config: PathManagerConfig,
    ) -> Result<(), HodionError> {
        if self.state().is_terminal() {
            return Err(HodionError::SessionClosed);
        }
        self.set_health_config(config.health.clone());
        let state_rx = self.state_receiver();
        let abort =
            spawn_multipath_path_manager(self.downgrade(), state_rx, locator, filter, config);
        self.replace_path_manager(abort);
        Ok(())
    }

    pub(crate) fn downgrade(&self) -> WeakMultipathSession {
        WeakMultipathSession(Arc::downgrade(&self.inner))
    }

    pub(crate) fn path_ids(&self) -> Vec<PathId> {
        self.inner
            .current_conn()
            .map_or_else(Vec::new, |c| c.path_ids())
    }

    pub(crate) fn record_probe_failure(&self, path_id: PathId) {
        if let Ok(mut failures) = self.inner.path_probe_failures.write() {
            let entry = failures.entry(path_id).or_insert(0);
            *entry = entry.saturating_add(1);
        }
        if let Ok(mut streaks) = self.inner.path_recovery_streaks.write() {
            streaks.insert(path_id, 0);
        }
    }

    pub(crate) fn record_probe_success(&self, path_id: PathId) {
        if let Ok(mut failures) = self.inner.path_probe_failures.write() {
            failures.insert(path_id, 0);
        }
        if let Ok(mut streaks) = self.inner.path_recovery_streaks.write() {
            let entry = streaks.entry(path_id).or_insert(0);
            *entry = entry.saturating_add(1);
        }
    }

    pub(crate) fn path_advertised_status(&self, path_id: PathId) -> MultipathPathStatus {
        self.inner
            .path_statuses
            .read()
            .ok()
            .and_then(|g| g.get(&path_id).copied())
            .unwrap_or(MultipathPathStatus::Available)
    }

    pub(crate) fn state_receiver(&self) -> watch::Receiver<SessionState> {
        self.inner.state.subscribe()
    }

    pub(crate) fn set_health_config(&self, config: PathHealthConfig) {
        if let Ok(mut guard) = self.inner.health_config.write() {
            *guard = config;
        }
    }

    pub(crate) fn replace_path_manager(&self, abort: AbortHandle) {
        if let Ok(mut guard) = self.inner.path_manager_abort.lock()
            && let Some(prev) = guard.replace(abort)
        {
            prev.abort();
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
        tracing::info!(
            session_id = %self.inner.id,
            peer_id = %self.inner.remote_peer.short_hex(),
            %from_local,
            %to_local,
            %remote_addr,
            ?interface,
            "multipath session migrated to new local socket"
        );
        let _ = self.inner.events.send(SessionEvent::PathMigrated {
            from_local,
            to_local,
            remote_addr,
        });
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
        let policy = self.inner.scheduler.read().map_or_else(
            |_| SchedulerHandle::from_policy(SchedulerPolicy::default()),
            |g| g.clone(),
        );
        let snapshots = self.path_snapshots();
        let directive = policy.schedule(&snapshots, intent);

        let affinity = match &directive {
            PathDirective::Pin(id) => MultipathAffinity::Sticky(*id),
            PathDirective::Aggregate(_) | PathDirective::Duplicate(_) => MultipathAffinity::Any,
            PathDirective::Defer => return Err(HodionError::NoPermittedPathForIntent(intent)),
        };

        let conn = self
            .inner
            .current_conn()
            .ok_or(HodionError::SessionClosed)?;
        let (send, recv) = conn.open_bi_with_affinity(affinity).await?;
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
        let conn = self
            .inner
            .current_conn()
            .ok_or(HodionError::SessionClosed)?;
        let (send, recv) = conn.accept_bi().await?;
        Ok(MultipathBidiStream::new(send, recv, None, None))
    }

    /// Replicates a small critical payload across distinct paths selected for
    /// [`StreamIntent::Redundant`], framed with the versioned `HXR1` header so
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
        self.send_hxr1_for_intent(StreamIntent::Redundant, payload)
            .await
    }

    /// Sends a framed `HXR1` payload using the active scheduler's directive for
    /// `intent`, replicating across multiple paths only when the scheduler
    /// emits [`PathDirective::Duplicate`] or [`PathDirective::Aggregate`].
    ///
    /// This pairs directly with [`crate::AdaptiveHedgedScheduler`] and
    /// [`Self::recv_redundant`]: on calm links it transmits a single copy
    /// (`0%` overhead), and on risky links it selectively hedges across a
    /// backup path while deduplicating transparently on the receiver.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::SessionClosed`],
    /// [`HodionError::NoPermittedPathForIntent`], or [`HodionError::Transport`]
    /// if every replica fails.
    pub async fn send_hedged(
        &self,
        intent: StreamIntent,
        payload: &[u8],
    ) -> Result<Vec<PathId>, HodionError> {
        self.send_hxr1_for_intent(intent, payload).await
    }

    async fn send_hxr1_for_intent(
        &self,
        intent: StreamIntent,
        payload: &[u8],
    ) -> Result<Vec<PathId>, HodionError> {
        if self.state().is_terminal() {
            return Err(HodionError::SessionClosed);
        }
        let policy = self.inner.scheduler.read().map_or_else(
            |_| SchedulerHandle::from_policy(SchedulerPolicy::default()),
            |g| g.clone(),
        );
        let snapshots = self.path_snapshots();
        let directive = policy.schedule(&snapshots, intent);

        let targets = match directive {
            PathDirective::Duplicate(ids) | PathDirective::Aggregate(ids) => ids,
            PathDirective::Pin(id) => vec![id],
            PathDirective::Defer => {
                return Err(HodionError::NoPermittedPathForIntent(intent));
            }
        };

        let seq = self
            .inner
            .next_redundant_seq
            .fetch_add(1, Ordering::Relaxed);
        let framed = encode_redundant_frame(seq, payload);

        let conn = self
            .inner
            .current_conn()
            .ok_or(HodionError::SessionClosed)?;
        let mut sent_on = Vec::new();
        let mut last_err = None;
        for path_id in targets {
            match conn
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
                HodionError::NoPermittedPathForIntent(intent),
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
    /// Returns [`HodionError::InvalidRedundantFrame`] if a frame fails `HXR1`
    /// header validation, [`HodionError::SessionClosed`] if the session
    /// closed, or [`HodionError::Transport`] if accepting fails.
    pub async fn recv_redundant(&self, max_bytes: usize) -> Result<Vec<u8>, HodionError> {
        let cap = max_bytes.saturating_add(REDUNDANT_FRAME_HEADER_LEN);
        let mut rx_guard = self.inner.redundant_rx.lock().await;
        if rx_guard.is_none() {
            let (tx, rx) = mpsc::channel(REDUNDANT_CHANNEL_CAPACITY);
            let weak = Arc::downgrade(&self.inner);
            let conn = self
                .inner
                .current_conn()
                .ok_or(HodionError::SessionClosed)?;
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
        self.inner.mark_closed(CloseReason::LocalClose {
            reason: reason.to_owned(),
        });
        if let Some(conn) = self.inner.current_conn() {
            conn.close(0, reason.as_bytes());
        }
    }
}

impl MultipathSessionInner {
    fn current_conn(&self) -> Option<MultipathConnection> {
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
                "multipath session state changed"
            );
            let _ = self.events.send(SessionEvent::StateChanged { from, to });
            true
        } else {
            false
        }
    }

    fn mark_closed(&self, reason: CloseReason) {
        if let Ok(mut guard) = self.path_manager_abort.lock()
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
                "multipath session closed"
            );
            let _ = self.events.send(SessionEvent::StateChanged { from, to });
            let _ = self.events.send(SessionEvent::Closed { reason });
        }
    }

    async fn run_recovery(self: &Arc<Self>, driver: MultipathRecoveryDriver) {
        if self.state.borrow().is_terminal() {
            return;
        }
        self.transition_state(SessionState::Recovering);
        if let Ok(mut states) = self.path_states.write() {
            for state in states.values_mut() {
                if *state != PathState::Closed {
                    *state = PathState::Failed;
                }
            }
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
                    "attempting authenticated multipath session recovery"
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
                    self.install_recovered_connection(new_conn, attempt, driver)
                        .await;
                    return;
                }
            }
        }

        self.mark_closed(CloseReason::TransportError(format!(
            "recovery exhausted after {attempts_done} attempts"
        )));
    }

    async fn install_recovered_connection(
        self: &Arc<Self>,
        new_conn: MultipathConnection,
        attempt: u32,
        driver: MultipathRecoveryDriver,
    ) {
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
        if let Ok(mut costs) = self.path_costs.write() {
            costs.clear();
            costs.insert(PathId::new(0), PathCost::Unmetered);
        }
        if let Ok(mut states) = self.path_states.write() {
            states.clear();
            states.insert(PathId::new(0), PathState::Active);
        }
        if let Ok(mut statuses) = self.path_statuses.write() {
            statuses.clear();
            statuses.insert(PathId::new(0), MultipathPathStatus::Available);
        }
        if let Ok(mut failures) = self.path_probe_failures.write() {
            failures.clear();
        }
        if let Ok(mut streaks) = self.path_recovery_streaks.write() {
            streaks.clear();
        }
        if let Ok(mut healthy_rx) = self.path_healthy_rx.write() {
            healthy_rx.clear();
        }
        if let Ok(mut abort_guard) = self.redundant_abort.lock()
            && let Some(abort) = abort_guard.take()
        {
            abort.abort();
        }
        {
            let mut rx_guard = self.redundant_rx.lock().await;
            *rx_guard = None;
        }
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
            "multipath session recovered"
        );
        spawn_multipath_watcher(self, new_conn, Some(driver));
    }
}

fn spawn_multipath_watcher(
    inner: &Arc<MultipathSessionInner>,
    conn: MultipathConnection,
    recovery: Option<MultipathRecoveryDriver>,
) {
    let weak: Weak<MultipathSessionInner> = Arc::downgrade(inner);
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
                            let Some((seq, payload)) = decode_redundant_frame(&frame) else {
                                let _ = tx_reader.send(Err(HodionError::InvalidRedundantFrame)).await;
                                return;
                            };
                            let Some(inner) = weak_reader.upgrade() else {
                                return;
                            };
                            let is_new = inner
                                .dedup
                                .lock()
                                .map_or(true, |mut dedup| dedup.check_and_insert(seq));
                            if is_new {
                                let _ = tx_reader.send(Ok(payload.to_vec())).await;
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
