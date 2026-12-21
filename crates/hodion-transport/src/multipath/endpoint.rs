//! Listening and dialing `noq` Multipath QUIC endpoint wrapper.

use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;

use hodion_core::{DynamicAuthPolicy, Keypair, PeerId};
use noq::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use noq::{ClientConfig, Endpoint, EndpointConfig, ServerConfig, TransportConfig, VarInt};

use crate::error::TransportError;
use crate::multipath::config::MultipathConfig;
use crate::multipath::connection::MultipathConnection;
use crate::quic::tls::{HODION_SNI, build_client_tls_config, build_server_tls_config};

/// A bound UDP endpoint running `noq` Multipath QUIC with mutual Ed25519 RPK
/// authentication.
#[derive(Debug, Clone)]
pub struct MultipathEndpoint {
    endpoint: Endpoint,
    keypair: Keypair,
    auth_policy: DynamicAuthPolicy,
    transport_config: Arc<TransportConfig>,
}

impl MultipathEndpoint {
    /// Binds a new Multipath QUIC endpoint on `bind_addr`.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::TlsConfig`] if configuration fails or
    /// [`TransportError::Bind`] if binding the UDP socket fails.
    pub fn bind(
        bind_addr: SocketAddr,
        keypair: Keypair,
        config: &MultipathConfig,
    ) -> Result<Self, TransportError> {
        let transport_config = config.to_noq_transport()?;
        let auth_policy = config.resolved_auth_policy();
        let server_tls = build_server_tls_config(&keypair, auth_policy.clone())?;
        let server_crypto = QuicServerConfig::try_from(server_tls)
            .map_err(|err| TransportError::TlsConfig(err.to_string()))?;
        let mut server_config = ServerConfig::with_crypto(Arc::new(server_crypto));
        server_config.transport_config(Arc::clone(&transport_config));

        let endpoint = Endpoint::server(server_config, bind_addr)?;
        Ok(Self {
            endpoint,
            keypair,
            auth_policy,
            transport_config,
        })
    }

    /// Constructs a Multipath QUIC endpoint over an existing non-blocking UDP
    /// socket (for example, pinned to a specific OS interface via `hodion-net`).
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::TlsConfig`] if TLS/runtime setup fails or
    /// [`TransportError::Bind`] if initializing the endpoint fails.
    pub fn from_udp_socket(
        socket: UdpSocket,
        keypair: Keypair,
        config: &MultipathConfig,
    ) -> Result<Self, TransportError> {
        let transport_config = config.to_noq_transport()?;
        let auth_policy = config.resolved_auth_policy();
        let server_tls = build_server_tls_config(&keypair, auth_policy.clone())?;
        let server_crypto = QuicServerConfig::try_from(server_tls)
            .map_err(|err| TransportError::TlsConfig(err.to_string()))?;
        let mut server_config = ServerConfig::with_crypto(Arc::new(server_crypto));
        server_config.transport_config(Arc::clone(&transport_config));

        let runtime = noq::default_runtime().ok_or_else(|| {
            TransportError::TlsConfig(String::from("no async runtime available for noq"))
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
    /// Returns [`TransportError::Bind`] if the address cannot be queried.
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.endpoint.local_addr()?)
    }

    /// Connects to `remote_addr`, negotiating Multipath QUIC and pinning
    /// `expected_peer` inside the TLS 1.3 handshake.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if TLS setup, dialing, handshake, or peer
    /// identity verification fails.
    pub async fn connect(
        &self,
        expected_peer: PeerId,
        remote_addr: SocketAddr,
    ) -> Result<MultipathConnection, TransportError> {
        let client_tls = build_client_tls_config(&self.keypair, expected_peer)?;
        let client_crypto = QuicClientConfig::try_from(client_tls)
            .map_err(|err| TransportError::TlsConfig(err.to_string()))?;
        let mut client_config = ClientConfig::new(Arc::new(client_crypto));
        client_config.transport_config(Arc::clone(&self.transport_config));

        let connecting = self
            .endpoint
            .connect_with(client_config, remote_addr, HODION_SNI)
            .map_err(|err| TransportError::Connect(err.to_string()))?;
        let noq_conn = connecting
            .await
            .map_err(|err| TransportError::HandshakeFailed(err.to_string()))?;
        let conn = MultipathConnection::from_noq(noq_conn)?;
        if conn.remote_peer() != expected_peer {
            conn.close(1, b"peer identity mismatch");
            return Err(TransportError::PeerIdentityMismatch {
                expected: expected_peer,
                actual: conn.remote_peer(),
            });
        }
        Ok(conn)
    }

    /// Accepts the next authenticated incoming Multipath QUIC connection.
    ///
    /// Unauthorized or failed handshakes are logged and skipped so the accept
    /// loop remains resilient. Returns `None` when closed.
    pub async fn accept(&self) -> Option<MultipathConnection> {
        loop {
            let incoming = self.endpoint.accept().await?;
            let remote_addr = incoming.remote_address();
            match incoming.await {
                Ok(noq_conn) => match MultipathConnection::from_noq(noq_conn) {
                    Ok(conn) => return Some(conn),
                    Err(err) => {
                        tracing::warn!(%remote_addr, error = %err, "rejected multipath connection without valid peer identity");
                    }
                },
                Err(err) => {
                    tracing::warn!(%remote_addr, error = %err, "incoming multipath QUIC handshake failed");
                }
            }
        }
    }

    /// Rebinds this endpoint to a new UDP socket.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Bind`] if `noq` rejects the new socket.
    pub fn rebind(&self, socket: UdpSocket) -> Result<SocketAddr, TransportError> {
        self.endpoint.rebind(socket)?;
        Ok(self.endpoint.local_addr()?)
    }

    /// Closes the endpoint immediately.
    pub fn close(&self, code: u32, reason: &[u8]) {
        self.endpoint.close(VarInt::from_u32(code), reason);
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::time::Duration;

    use hodion_core::PathId;

    use super::*;
    use crate::multipath::config::{MultipathAffinity, MultipathPathStatus};

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn negotiates_multipath_and_pins_streams_to_distinct_paths() {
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
            let cfg = MultipathConfig::default();

            let server = match MultipathEndpoint::bind(loopback, server_kp, &cfg) {
                Ok(ep) => ep,
                Err(err) => panic!("server bind: {err}"),
            };
            let server_addr = match server.local_addr() {
                Ok(a) => a,
                Err(err) => panic!("server addr: {err}"),
            };
            let client = match MultipathEndpoint::bind(loopback, client_kp, &cfg) {
                Ok(ep) => ep,
                Err(err) => panic!("client bind: {err}"),
            };

            let server_clone = server.clone();
            let server_task = tokio::spawn(async move {
                let Some(conn) = server_clone.accept().await else {
                    panic!("expected incoming multipath connection");
                };
                assert!(conn.is_multipath_enabled());
                for _ in 0..2 {
                    let (mut send, mut recv) = match conn.accept_bi().await {
                        Ok(pair) => pair,
                        Err(err) => panic!("accept_bi: {err}"),
                    };
                    let data = match recv.read_to_end(1024).await {
                        Ok(d) => d,
                        Err(err) => panic!("read_to_end: {err}"),
                    };
                    assert!(send.write_all(&data).await.is_ok());
                    assert!(send.finish().is_ok());
                }
                let _ = conn.closed().await;
            });

            let conn = match client.connect(server_peer, server_addr).await {
                Ok(c) => c,
                Err(err) => panic!("connect failed: {err}"),
            };
            assert!(conn.is_multipath_enabled());
            assert!(conn.capabilities().concurrent_multipath);

            let path0 = PathId::new(0);
            let path1 = match conn
                .open_path(server_addr, None, MultipathPathStatus::Available)
                .await
            {
                Ok(id) => id,
                Err(err) => panic!("open_path failed: {err}"),
            };
            assert_ne!(path0, path1);

            let p0_before = conn
                .path_stats(path0, Duration::ZERO)
                .map_or(0, |s| s.stream_frames_tx);
            let p1_before = conn
                .path_stats(path1, Duration::ZERO)
                .map_or(0, |s| s.stream_frames_tx);

            let (mut s0, mut r0) = match conn
                .open_bi_with_affinity(MultipathAffinity::Sticky(path0))
                .await
            {
                Ok(pair) => pair,
                Err(err) => panic!("open path0 stream: {err}"),
            };
            assert!(s0.write_all(b"on-path-0").await.is_ok());
            assert!(s0.finish().is_ok());
            assert_eq!(
                r0.read_to_end(1024).await.ok().as_deref(),
                Some(&b"on-path-0"[..])
            );

            let p0_mid = conn
                .path_stats(path0, Duration::ZERO)
                .map_or(0, |s| s.stream_frames_tx);
            let p1_mid = conn
                .path_stats(path1, Duration::ZERO)
                .map_or(0, |s| s.stream_frames_tx);
            assert!(p0_mid > p0_before);
            assert_eq!(p1_mid, p1_before);

            let (mut s1, mut r1) = match conn
                .open_bi_with_affinity(MultipathAffinity::Sticky(path1))
                .await
            {
                Ok(pair) => pair,
                Err(err) => panic!("open path1 stream: {err}"),
            };
            assert!(s1.write_all(b"on-path-1").await.is_ok());
            assert!(s1.finish().is_ok());
            assert_eq!(
                r1.read_to_end(1024).await.ok().as_deref(),
                Some(&b"on-path-1"[..])
            );

            let p0_after = conn
                .path_stats(path0, Duration::ZERO)
                .map_or(0, |s| s.stream_frames_tx);
            let p1_after = conn
                .path_stats(path1, Duration::ZERO)
                .map_or(0, |s| s.stream_frames_tx);
            assert_eq!(p0_after, p0_mid);
            assert!(p1_after > p1_mid);

            conn.close(0, b"done");
            let _ = server_task.await;
            client.close(0, b"done");
            server.close(0, b"done");
        };

        if tokio::time::timeout(Duration::from_secs(10), run)
            .await
            .is_err()
        {
            panic!("multipath pin test timed out");
        }
    }
}
