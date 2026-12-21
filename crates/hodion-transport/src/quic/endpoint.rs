//! Listening and dialing QUIC endpoint wrapper.

use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;

use hodion_core::{Keypair, PeerId};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Endpoint, EndpointConfig, ServerConfig, TransportConfig, VarInt};

use crate::error::TransportError;
use crate::quic::config::QuicConfig;
use crate::quic::connection::QuicConnection;
use crate::quic::tls::{HODION_SNI, build_client_tls_config, build_server_tls_config};

/// A bound UDP endpoint running single-path QUIC with mutual Ed25519 RPK
/// authentication.
#[derive(Debug, Clone)]
pub struct QuicEndpoint {
    endpoint: Endpoint,
    keypair: Keypair,
    transport_config: Arc<TransportConfig>,
}

impl QuicEndpoint {
    /// Binds a new QUIC endpoint on `bind_addr`.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::TlsConfig`] if configuration fails or
    /// [`TransportError::Bind`] if binding the UDP socket fails.
    pub fn bind(
        bind_addr: SocketAddr,
        keypair: Keypair,
        config: &QuicConfig,
    ) -> Result<Self, TransportError> {
        let transport_config = config.to_quinn_transport()?;
        let server_tls = build_server_tls_config(&keypair, config.auth_policy.clone())?;
        let server_crypto = QuicServerConfig::try_from(server_tls)
            .map_err(|err| TransportError::TlsConfig(err.to_string()))?;
        let mut server_config = ServerConfig::with_crypto(Arc::new(server_crypto));
        server_config.transport_config(Arc::clone(&transport_config));

        let endpoint = Endpoint::server(server_config, bind_addr)?;
        Ok(Self {
            endpoint,
            keypair,
            transport_config,
        })
    }

    /// Constructs a QUIC endpoint over an existing non-blocking UDP socket
    /// (for example, one pinned to a specific OS interface via `hodion-net`).
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::TlsConfig`] if TLS/runtime setup fails or
    /// [`TransportError::Bind`] if initializing the endpoint over `socket`
    /// fails.
    pub fn from_udp_socket(
        socket: UdpSocket,
        keypair: Keypair,
        config: &QuicConfig,
    ) -> Result<Self, TransportError> {
        let transport_config = config.to_quinn_transport()?;
        let server_tls = build_server_tls_config(&keypair, config.auth_policy.clone())?;
        let server_crypto = QuicServerConfig::try_from(server_tls)
            .map_err(|err| TransportError::TlsConfig(err.to_string()))?;
        let mut server_config = ServerConfig::with_crypto(Arc::new(server_crypto));
        server_config.transport_config(Arc::clone(&transport_config));

        let runtime = quinn::default_runtime().ok_or_else(|| {
            TransportError::TlsConfig(String::from("no async runtime available for quinn"))
        })?;
        let endpoint = Endpoint::new(
            EndpointConfig::default(),
            Some(server_config),
            socket,
            runtime,
        )?;
        Ok(Self {
            endpoint,
            keypair,
            transport_config,
        })
    }

    /// Returns the local UDP socket address bound by this endpoint.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Bind`] if the socket address cannot be
    /// queried.
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.endpoint.local_addr()?)
    }

    /// Connects to `remote_addr`, pinning the remote peer's [`PeerId`] inside
    /// the TLS 1.3 handshake.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if TLS setup, dialing, handshake, or peer
    /// identity verification fails.
    pub async fn connect(
        &self,
        expected_peer: PeerId,
        remote_addr: SocketAddr,
    ) -> Result<QuicConnection, TransportError> {
        let client_tls = build_client_tls_config(&self.keypair, expected_peer)?;
        let client_crypto = QuicClientConfig::try_from(client_tls)
            .map_err(|err| TransportError::TlsConfig(err.to_string()))?;
        let mut client_config = ClientConfig::new(Arc::new(client_crypto));
        client_config.transport_config(Arc::clone(&self.transport_config));

        let connecting = self
            .endpoint
            .connect_with(client_config, remote_addr, HODION_SNI)
            .map_err(|err| TransportError::Connect(err.to_string()))?;
        let quinn_conn = connecting
            .await
            .map_err(|err| TransportError::HandshakeFailed(err.to_string()))?;
        let conn = QuicConnection::from_quinn(quinn_conn)?;
        if conn.remote_peer() != expected_peer {
            conn.close(1, b"peer identity mismatch");
            return Err(TransportError::PeerIdentityMismatch {
                expected: expected_peer,
                actual: conn.remote_peer(),
            });
        }
        Ok(conn)
    }

    /// Accepts the next authenticated incoming connection.
    ///
    /// Incoming connections that fail TLS authentication or policy checks are
    /// logged and skipped so a single unauthorized dial cannot terminate the
    /// listener loop. Returns `Ok(None)` only when the endpoint is closed.
    pub async fn accept(&self) -> Option<QuicConnection> {
        loop {
            let incoming = self.endpoint.accept().await?;
            let remote_addr = incoming.remote_address();
            match incoming.await {
                Ok(quinn_conn) => match QuicConnection::from_quinn(quinn_conn) {
                    Ok(conn) => return Some(conn),
                    Err(err) => {
                        tracing::warn!(%remote_addr, error = %err, "rejected incoming connection without valid peer identity");
                    }
                },
                Err(err) => {
                    tracing::warn!(%remote_addr, error = %err, "incoming QUIC handshake failed");
                }
            }
        }
    }

    /// Closes the endpoint and immediately terminates active connections.
    pub fn close(&self, code: u32, reason: &[u8]) {
        self.endpoint.close(VarInt::from_u32(code), reason);
    }
}
