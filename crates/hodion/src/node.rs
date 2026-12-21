//! Local HODION node builder and endpoint runtime.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use hodion_core::{Keypair, PeerAuthPolicy, PeerId, SessionId, SessionState};
use hodion_transport::{QuicConfig, QuicEndpoint};

use crate::error::HodionError;
use crate::session::Session;

/// Builder for configuring and binding a local [`Node`].
#[derive(Debug)]
pub struct NodeBuilder {
    identity: Option<Keypair>,
    bind_addr: SocketAddr,
    transport_config: QuicConfig,
}

impl Default for NodeBuilder {
    fn default() -> Self {
        Self {
            identity: None,
            bind_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
            transport_config: QuicConfig::default(),
        }
    }
}

impl NodeBuilder {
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
        let endpoint = QuicEndpoint::bind(self.bind_addr, keypair, &self.transport_config)?;
        let local_addr = endpoint.local_addr()?;

        tracing::info!(
            peer_id = %local_peer_id.short_hex(),
            %local_addr,
            "hodion node bound"
        );

        Ok(Node {
            local_peer_id,
            endpoint,
        })
    }
}

/// Local HODION endpoint capable of accepting and initiating authenticated
/// logical sessions.
#[derive(Debug, Clone)]
pub struct Node {
    local_peer_id: PeerId,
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
            Ok(conn) => Session::from_active_connection(session_id, conn),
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
        let session = Session::from_active_connection(session_id, conn)?;
        Ok(Some(session))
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
