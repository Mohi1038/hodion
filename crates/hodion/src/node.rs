//! Local HODION node builder and endpoint runtime.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::Arc;

use hodion_core::{
    DynamicAuthPolicy, EndpointFilterPolicy, Keypair, PeerAuthPolicy, PeerId, RecoveryPolicy,
    SessionId, SessionState,
};
use hodion_net::{NetworkInterface, bind_udp_to_interface};
use hodion_transport::{QuicConfig, QuicEndpoint};

use crate::config::NodeConfig;
use crate::error::HodionError;
use crate::locator::PeerLocator;
use crate::session::{RecoveryDriver, Session};

/// Builder for configuring and binding a local [`Node`].
#[derive(Debug)]
pub struct NodeBuilder {
    identity: Option<Keypair>,
    bind_addr: SocketAddr,
    bind_interface: Option<NetworkInterface>,
    prebound_socket: Option<UdpSocket>,
    transport_config: QuicConfig,
}

impl Default for NodeBuilder {
    fn default() -> Self {
        Self {
            identity: None,
            bind_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
            bind_interface: None,
            prebound_socket: None,
            transport_config: QuicConfig::default(),
        }
    }
}

impl NodeBuilder {
    /// Validates `config` and initializes a [`NodeBuilder`] from its
    /// single-path settings.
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
            transport_config: config.quic.clone(),
        })
    }

    /// Sets the Ed25519 identity keypair for this node.
    ///
    /// If omitted, a fresh random keypair is generated during [`Self::build`].
    #[must_use]
    pub fn identity(mut self, identity: Keypair) -> Self {
        self.identity = Some(identity);
        self
    }

    /// Sets the local UDP address to bind (default: `127.0.0.1:0`).
    #[must_use]
    pub const fn bind_addr(mut self, addr: SocketAddr) -> Self {
        self.bind_addr = addr;
        self
    }

    /// Pins the node's UDP socket directly to `interface` and binds it to
    /// `local_addr` using platform socket options (`IP_BOUND_IF` /
    /// `SO_BINDTODEVICE` / `IP_UNICAST_IF`).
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

    /// Sets the peer authorization policy applied to incoming connections.
    #[must_use]
    pub fn auth_policy(mut self, policy: PeerAuthPolicy) -> Self {
        self.transport_config.auth_policy = policy;
        self
    }

    /// Replaces the underlying single-path QUIC transport configuration.
    #[must_use]
    pub fn transport_config(mut self, config: QuicConfig) -> Self {
        self.transport_config = config;
        self
    }

    /// Builds and binds the [`Node`].
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::Identity`] if key generation fails, or
    /// [`HodionError::Transport`] if TLS setup or socket binding fails.
    pub fn build(self) -> Result<Node, HodionError> {
        let keypair = match self.identity {
            Some(kp) => kp,
            None => Keypair::generate()?,
        };
        let local_peer_id = keypair.peer_id();
        let (endpoint, local_interface) = if let Some(socket) = self.prebound_socket {
            let ep = QuicEndpoint::from_udp_socket(socket, keypair, &self.transport_config)?;
            (ep, self.bind_interface.map(|i| i.name))
        } else if let Some(interface) = self.bind_interface {
            let socket = bind_udp_to_interface(&interface, self.bind_addr)?;
            tracing::info!(
                peer_id = %local_peer_id.short_hex(),
                interface = %interface.name,
                bind_addr = %self.bind_addr,
                "pinned node UDP socket to interface"
            );
            let ep = QuicEndpoint::from_udp_socket(socket, keypair, &self.transport_config)?;
            (ep, Some(interface.name))
        } else {
            let ep = QuicEndpoint::bind(self.bind_addr, keypair, &self.transport_config)?;
            (ep, None)
        };
        let local_addr = endpoint.local_addr()?;

        tracing::info!(
            peer_id = %local_peer_id.short_hex(),
            %local_addr,
            "hodion node bound"
        );

        Ok(Node {
            local_peer_id,
            local_interface,
            endpoint,
        })
    }
}

/// Local HODION endpoint capable of accepting and initiating authenticated
/// logical sessions.
#[derive(Debug, Clone)]
pub struct Node {
    local_peer_id: PeerId,
    local_interface: Option<String>,
    endpoint: QuicEndpoint,
}

impl Node {
    /// Creates a new [`NodeBuilder`] with safe defaults.
    #[must_use]
    pub fn builder() -> NodeBuilder {
        NodeBuilder::default()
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
    /// Returns [`HodionError::Transport`] if the address cannot be queried.
    pub fn local_addr(&self) -> Result<SocketAddr, HodionError> {
        Ok(self.endpoint.local_addr()?)
    }

    /// Connects to `remote_addr` and establishes a mutually authenticated
    /// logical session pinning `remote_peer`.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError`] if session ID generation, handshake, or
    /// identity verification fails.
    pub async fn connect(
        &self,
        remote_peer: PeerId,
        remote_addr: SocketAddr,
    ) -> Result<Session, HodionError> {
        let session_id = SessionId::generate()?;
        let mut state = SessionState::Idle;
        state.transition(SessionState::Connecting)?;

        tracing::info!(
            %session_id,
            peer_id = %remote_peer.short_hex(),
            %remote_addr,
            from = %SessionState::Idle,
            to = %SessionState::Connecting,
            "connecting logical session"
        );

        match self.endpoint.connect(remote_peer, remote_addr).await {
            Ok(conn) => {
                let local_addr = self.endpoint.local_addr()?;
                Session::from_active_connection(
                    session_id,
                    local_addr,
                    self.local_interface.clone(),
                    conn,
                )
            }
            Err(err) => {
                let _ = state.transition(SessionState::Closed);
                tracing::warn!(
                    %session_id,
                    peer_id = %remote_peer.short_hex(),
                    %remote_addr,
                    from = %SessionState::Connecting,
                    to = %SessionState::Closed,
                    error = %err,
                    "session connection failed"
                );
                Err(HodionError::Transport(err))
            }
        }
    }

    /// Resolves candidate addresses for `peer_id` via `locator`, filters them
    /// through `filter`, and attempts to establish a mutually authenticated
    /// session against each permitted candidate in order.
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
    ) -> Result<Session, HodionError> {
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
                        "candidate endpoint failed, trying next"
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
    ) -> Result<Session, HodionError> {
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
            let mut state = SessionState::Idle;
            state.transition(SessionState::Connecting)?;
            match self.endpoint.connect(peer_id, candidate.addr).await {
                Ok(conn) => {
                    let local_addr = self.endpoint.local_addr()?;
                    let driver = RecoveryDriver {
                        endpoint: self.endpoint.clone(),
                        local_interface: self.local_interface.clone(),
                        locator: Arc::clone(&locator),
                        filter,
                        policy: recovery,
                    };
                    return Session::from_active_connection_with_recovery(
                        session_id,
                        local_addr,
                        self.local_interface.clone(),
                        conn,
                        Some(driver),
                    );
                }
                Err(err) => {
                    let _ = state.transition(SessionState::Closed);
                    tracing::warn!(
                        %session_id,
                        peer_id = %peer_id.short_hex(),
                        addr = %candidate.addr,
                        source = ?candidate.source,
                        error = %err,
                        "candidate endpoint failed, trying next"
                    );
                }
            }
        }

        Err(HodionError::NoReachableEndpoints(peer_id))
    }

    /// Accepts the next mutually authenticated incoming logical session.
    ///
    /// Unauthorized or failed handshakes are logged and skipped internally so
    /// the accept loop stays resilient. Returns `Ok(None)` when [`Self::close`]
    /// has been called.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError`] if session ID generation or state
    /// initialization fails.
    pub async fn accept(&self) -> Result<Option<Session>, HodionError> {
        let Some(conn) = self.endpoint.accept().await else {
            return Ok(None);
        };
        let session_id = SessionId::generate()?;
        let local_addr = self.endpoint.local_addr()?;
        let session = Session::from_active_connection(
            session_id,
            local_addr,
            self.local_interface.clone(),
            conn,
        )?;
        Ok(Some(session))
    }

    /// Rebinds this node's endpoint to a new UDP socket, initiating RFC 9000
    /// connection migration on all active sessions.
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
    /// [`hodion_core::SessionEvent::PathMigrated`] event on `session`.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::MigrationUnsupported`] if the transport does not
    /// support live path migration, [`HodionError::SessionClosed`] if closed,
    /// or [`HodionError::Transport`] if rebinding fails.
    pub fn migrate_session_to_socket(
        &self,
        session: &Session,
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
    /// node's endpoint to it, and records a
    /// [`hodion_core::SessionEvent::PathMigrated`] event on `session`.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::MigrationUnsupported`],
    /// [`HodionError::SessionClosed`], [`HodionError::Net`], or
    /// [`HodionError::Transport`].
    pub fn migrate_session_to_interface(
        &self,
        session: &Session,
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

    /// Closes the local endpoint and unblocks any pending [`Self::accept`]
    /// calls.
    pub fn close(&self) {
        tracing::info!(
            peer_id = %self.local_peer_id.short_hex(),
            "closing hodion node"
        );
        self.endpoint.close(0, b"node shutdown");
    }
}
