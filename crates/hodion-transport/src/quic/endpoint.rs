//! Listening and dialing QUIC endpoint wrapper.

use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;

use hodion_core::{DynamicAuthPolicy, Keypair, PeerId};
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
    auth_policy: DynamicAuthPolicy,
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
        let auth_policy = config.resolved_auth_policy();
        let server_tls = build_server_tls_config(&keypair, auth_policy.clone())?;
        let server_crypto = QuicServerConfig::try_from(server_tls)
            .map_err(|err| TransportError::TlsConfig(err.to_string()))?;
        let mut server_config = ServerConfig::with_crypto(Arc::new(server_crypto));
        server_config.migration(config.allow_migration);
        server_config.transport_config(Arc::clone(&transport_config));

        let endpoint = Endpoint::server(server_config, bind_addr)?;
        Ok(Self {
            endpoint,
            keypair,
            auth_policy,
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
        let auth_policy = config.resolved_auth_policy();
        let server_tls = build_server_tls_config(&keypair, auth_policy.clone())?;
        let server_crypto = QuicServerConfig::try_from(server_tls)
            .map_err(|err| TransportError::TlsConfig(err.to_string()))?;
        let mut server_config = ServerConfig::with_crypto(Arc::new(server_crypto));
        server_config.migration(config.allow_migration);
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
            auth_policy,
            transport_config,
        })
    }

    /// Returns the shared live [`DynamicAuthPolicy`] enforced by this
    /// endpoint's TLS 1.3 verifier.
    #[must_use]
    pub fn auth_policy(&self) -> DynamicAuthPolicy {
        self.auth_policy.clone()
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

    /// Switches this endpoint to `socket`, initiating RFC 9000 connection
    /// migration on active connections without tearing down open streams.
    ///
    /// On error, the previous UDP socket is retained by `quinn`.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Bind`] if `quinn` rejects the new socket or
    /// its local address cannot be queried.
    pub fn rebind(&self, socket: UdpSocket) -> Result<SocketAddr, TransportError> {
        let prev_addr = self.endpoint.local_addr().ok();
        self.endpoint.rebind(socket)?;
        let new_addr = self.endpoint.local_addr()?;
        tracing::info!(?prev_addr, %new_addr, "rebound QUIC endpoint socket");
        Ok(new_addr)
    }

    /// Closes the endpoint and immediately terminates active connections.
    pub fn close(&self, code: u32, reason: &[u8]) {
        self.endpoint.close(VarInt::from_u32(code), reason);
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn rebind_migrates_active_connection_and_preserves_open_stream() {
        let run = async {
            let server_kp = match Keypair::generate() {
                Ok(kp) => kp,
                Err(err) => panic!("server keygen: {err}"),
            };
            let server_peer = server_kp.peer_id();
            let client_kp = match Keypair::generate() {
                Ok(kp) => kp,
                Err(err) => panic!("client keygen: {err}"),
            };
            let loopback = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));

            let server = match QuicEndpoint::bind(loopback, server_kp, &QuicConfig::default()) {
                Ok(ep) => ep,
                Err(err) => panic!("server bind: {err}"),
            };
            let server_addr = match server.local_addr() {
                Ok(a) => a,
                Err(err) => panic!("server addr: {err}"),
            };
            let client = match QuicEndpoint::bind(loopback, client_kp, &QuicConfig::default()) {
                Ok(ep) => ep,
                Err(err) => panic!("client bind: {err}"),
            };

            let server_clone = server.clone();
            let server_task = tokio::spawn(async move {
                let Some(conn) = server_clone.accept().await else {
                    panic!("expected incoming connection");
                };
                let (mut send, mut recv) = match conn.accept_bi().await {
                    Ok(pair) => pair,
                    Err(err) => panic!("accept_bi: {err}"),
                };
                let mut buf = [0_u8; 64];
                for _ in 0..2 {
                    let Ok(Some(n)) = recv.read(&mut buf).await else {
                        panic!("expected stream message");
                    };
                    assert!(send.write_all(&buf[..n]).await.is_ok());
                }
                assert!(send.finish().is_ok());
                let migrated_addr = conn.remote_addr();
                let _ = conn.closed().await;
                migrated_addr
            });

            let conn = match client.connect(server_peer, server_addr).await {
                Ok(c) => c,
                Err(err) => panic!("client connect: {err}"),
            };
            let (mut send, mut recv) = match conn.open_bi().await {
                Ok(pair) => pair,
                Err(err) => panic!("open_bi: {err}"),
            };
            assert!(send.write_all(b"before").await.is_ok());
            let mut buf = [0_u8; 64];
            let n1 = match recv.read(&mut buf).await {
                Ok(Some(n)) => n,
                other => panic!("unexpected read 1: {other:?}"),
            };
            assert_eq!(&buf[..n1], b"before");

            let old_addr = match client.local_addr() {
                Ok(a) => a,
                Err(err) => panic!("old addr: {err}"),
            };
            let new_sock = match UdpSocket::bind(loopback) {
                Ok(s) => s,
                Err(err) => panic!("new socket bind: {err}"),
            };
            assert!(new_sock.set_nonblocking(true).is_ok());
            let new_addr = match client.rebind(new_sock) {
                Ok(a) => a,
                Err(err) => panic!("rebind failed: {err}"),
            };
            assert_ne!(old_addr, new_addr);

            assert!(send.write_all(b"after").await.is_ok());
            let n2 = match recv.read(&mut buf).await {
                Ok(Some(n)) => n,
                other => panic!("unexpected read 2: {other:?}"),
            };
            assert_eq!(&buf[..n2], b"after");
            assert!(send.finish().is_ok());

            conn.close(0, b"done");
            let server_seen_addr = match server_task.await {
                Ok(addr) => addr,
                Err(err) => panic!("server task join: {err}"),
            };
            assert_eq!(server_seen_addr, new_addr);
            client.close(0, b"done");
            server.close(0, b"done");
        };

        if tokio::time::timeout(Duration::from_secs(5), run)
            .await
            .is_err()
        {
            panic!("rebind migration test timed out");
        }
    }
}
