//! Integration tests for Phase 3: live RFC 9000 QUIC connection migration
//! over OS-interface-pinned socket rebind, automatic authenticated session
//! recovery after simulated blackhole outage, exhaustion handling, and explicit
//! remote close semantics.
//!
//! Note: Tests using `hodion::sim::ImpairmentProxy` simulate total path
//! outages over loopback UDP; Linux `netns` link-down and physical multi-NIC
//! roaming tests remain tracked in `ROADMAP.md`.

use core::future::Future;
use core::pin::Pin;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use hodion::sim::{ImpairmentProxy, LinkProfile};
use hodion::{
    CandidateEndpoint, CloseReason, EndpointFilterPolicy, EndpointSource, InterfaceKind, Node,
    PeerId, PeerLocator, QuicConfig, RecoveryPolicy, SessionEvent, SessionState, StreamIntent,
    discover_interfaces,
};
use tokio::time::timeout;

const TEST_TIMEOUT: Duration = Duration::from_secs(10);

struct DynamicLocator {
    entries: RwLock<Vec<CandidateEndpoint>>,
}

impl DynamicLocator {
    fn new(initial: SocketAddr) -> Self {
        Self {
            entries: RwLock::new(vec![CandidateEndpoint::new(
                initial,
                EndpointSource::Static,
            )]),
        }
    }

    fn set_addr(&self, addr: SocketAddr) {
        if let Ok(mut guard) = self.entries.write() {
            *guard = vec![CandidateEndpoint::new(addr, EndpointSource::Static)];
        }
    }
}

impl PeerLocator for DynamicLocator {
    fn resolve<'a>(
        &'a self,
        _peer_id: &'a PeerId,
    ) -> Pin<Box<dyn Future<Output = Vec<CandidateEndpoint>> + Send + 'a>> {
        let out = self
            .entries
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        Box::pin(async move { out })
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn live_quic_connection_migration_preserves_open_stream() {
    let run = async {
        let interfaces =
            discover_interfaces().unwrap_or_else(|e| panic!("discover_interfaces failed: {e}"));
        let Some(loopback) = interfaces
            .iter()
            .find(|i| i.kind == InterfaceKind::Loopback && i.index.is_some())
            .cloned()
        else {
            panic!("expected loopback interface with index: {interfaces:?}");
        };
        let bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));

        #[cfg(target_os = "windows")]
        let (server, client) = {
            let _ = &loopback;
            let server = Node::builder()
                .bind_addr(bind_addr)
                .build()
                .unwrap_or_else(|e| panic!("server bind: {e}"));
            let client = Node::builder()
                .bind_addr(bind_addr)
                .build()
                .unwrap_or_else(|e| panic!("client bind: {e}"));
            (server, client)
        };
        #[cfg(not(target_os = "windows"))]
        let (server, client) = {
            let server = Node::builder()
                .bind_interface(loopback.clone(), bind_addr)
                .build()
                .unwrap_or_else(|e| panic!("server bind: {e}"));
            let client = Node::builder()
                .bind_interface(loopback.clone(), bind_addr)
                .build()
                .unwrap_or_else(|e| panic!("client bind: {e}"));
            (server, client)
        };
        let server_peer = server.local_peer_id();
        let server_addr = server
            .local_addr()
            .unwrap_or_else(|e| panic!("server addr: {e}"));

        let server_node = server.clone();
        let server_task = tokio::spawn(async move {
            let session = server_node
                .accept()
                .await
                .unwrap_or_else(|e| panic!("accept failed: {e}"))
                .unwrap_or_else(|| panic!("expected session"));
            let mut stream = session
                .accept_stream()
                .await
                .unwrap_or_else(|e| panic!("accept stream: {e}"));
            let mut buf = [0_u8; 64];
            for _ in 0..2 {
                let Ok(Some(n)) = stream.read(&mut buf).await else {
                    panic!("expected stream frame");
                };
                stream
                    .write_all(&buf[..n])
                    .await
                    .unwrap_or_else(|e| panic!("server write: {e}"));
            }
            stream
                .finish()
                .unwrap_or_else(|e| panic!("server finish: {e}"));
            let seen_remote = session.remote_addr();
            let _ = session.closed().await;
            server_node.close();
            seen_remote
        });

        let session = client
            .connect(server_peer, server_addr)
            .await
            .unwrap_or_else(|e| panic!("connect failed: {e}"));
        let mut events = session.subscribe_events();
        let old_local = session.local_addr();

        // Keep this single bidirectional stream open across migration.
        let mut stream = session
            .open_stream(StreamIntent::Interactive)
            .await
            .unwrap_or_else(|e| panic!("open stream: {e}"));
        stream
            .write_all(b"before-migration")
            .await
            .unwrap_or_else(|e| panic!("write before: {e}"));
        let mut buf = [0_u8; 64];
        let Some(n1) = stream
            .read(&mut buf)
            .await
            .unwrap_or_else(|e| panic!("read before: {e}"))
        else {
            panic!("unexpected EOF before migration");
        };
        assert_eq!(&buf[..n1], b"before-migration");

        #[cfg(target_os = "windows")]
        let new_local = {
            let migrated_sock = std::net::UdpSocket::bind(bind_addr)
                .unwrap_or_else(|e| panic!("bind migrated socket failed: {e}"));
            migrated_sock
                .set_nonblocking(true)
                .unwrap_or_else(|e| panic!("set_nonblocking failed: {e}"));
            client
                .migrate_session_to_socket(&session, migrated_sock)
                .unwrap_or_else(|e| panic!("migrate failed: {e}"))
        };
        #[cfg(not(target_os = "windows"))]
        let new_local = client
            .migrate_session_to_interface(&session, &loopback, bind_addr)
            .unwrap_or_else(|e| panic!("migrate failed: {e}"));
        assert_ne!(old_local, new_local);

        let ev = events
            .recv()
            .await
            .unwrap_or_else(|e| panic!("expected PathMigrated event: {e}"));
        assert_eq!(
            ev,
            SessionEvent::PathMigrated {
                from_local: old_local,
                to_local: new_local,
                remote_addr: server_addr,
            }
        );

        // Continue exchanging bytes on the exact same open stream.
        stream
            .write_all(b"after-migration")
            .await
            .unwrap_or_else(|e| panic!("write after: {e}"));
        let Some(n2) = stream
            .read(&mut buf)
            .await
            .unwrap_or_else(|e| panic!("read after: {e}"))
        else {
            panic!("unexpected EOF after migration");
        };
        assert_eq!(&buf[..n2], b"after-migration");
        stream
            .finish()
            .unwrap_or_else(|e| panic!("client finish: {e}"));

        session.close("migration test done");
        let server_seen_addr = server_task
            .await
            .unwrap_or_else(|e| panic!("server task join: {e}"));
        assert_eq!(server_seen_addr, new_local);
        assert_eq!(session.path_snapshot().len(), 2);
        client.close();
    };

    timeout(TEST_TIMEOUT, run)
        .await
        .unwrap_or_else(|_| panic!("test timed out"));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn automatic_session_recovery_after_simulated_blackhole_and_endpoint_failover() {
    // SIMULATED outage test over loopback UDP proxy (not netns/physical NIC).
    let run = async {
        let fast_cfg = QuicConfig {
            max_idle_timeout: Duration::from_millis(400),
            keep_alive_interval: Some(Duration::from_millis(100)),
            ..QuicConfig::default()
        };
        let server = Node::builder()
            .transport_config(fast_cfg.clone())
            .build()
            .unwrap_or_else(|e| panic!("server bind: {e}"));
        let client = Node::builder()
            .transport_config(fast_cfg)
            .build()
            .unwrap_or_else(|e| panic!("client bind: {e}"));
        let server_peer = server.local_peer_id();
        let server_addr = server
            .local_addr()
            .unwrap_or_else(|e| panic!("server addr: {e}"));

        let proxy = ImpairmentProxy::start(server_addr, LinkProfile::default(), 99)
            .await
            .unwrap_or_else(|e| panic!("proxy start: {e}"));

        let server_node = server.clone();
        let server_task = tokio::spawn(async move {
            while let Ok(Some(session)) = server_node.accept().await {
                tokio::spawn(async move {
                    while let Ok(mut stream) = session.accept_stream().await {
                        let Ok(data) = stream.read_to_end(1024).await else {
                            break;
                        };
                        if stream.write_all(&data).await.is_err() || stream.finish().is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let locator = Arc::new(DynamicLocator::new(proxy.proxy_addr()));
        let recovery = RecoveryPolicy {
            enabled: true,
            max_attempts: 4,
            initial_backoff: Duration::from_millis(50),
            max_backoff: Duration::from_millis(150),
            total_timeout: Duration::from_secs(5),
        };
        let session = client
            .connect_peer_with_recovery(
                server_peer,
                locator.clone(),
                EndpointFilterPolicy::local_testing(),
                recovery,
            )
            .await
            .unwrap_or_else(|e| panic!("connect_peer_with_recovery failed: {e}"));
        let original_session_id = session.id();
        let mut events = session.subscribe_events();

        // Confirm initial path works through proxy.
        let mut s1 = session
            .open_stream(StreamIntent::Interactive)
            .await
            .unwrap_or_else(|e| panic!("open s1: {e}"));
        s1.write_all(b"initial")
            .await
            .unwrap_or_else(|e| panic!("write s1: {e}"));
        s1.finish().unwrap_or_else(|e| panic!("finish s1: {e}"));
        assert_eq!(
            s1.read_to_end(1024)
                .await
                .unwrap_or_else(|e| panic!("read s1: {e}")),
            b"initial"
        );

        // Trigger blackhole on proxy and point locator to backup direct address.
        proxy.set_blackhole(true);
        locator.set_addr(server_addr);

        let mut saw_recovering = false;
        let mut saw_recovered_event = false;
        let mut saw_active_again = false;
        while !(saw_recovering && saw_recovered_event && saw_active_again) {
            match events
                .recv()
                .await
                .unwrap_or_else(|e| panic!("event recv failed: {e}"))
            {
                SessionEvent::StateChanged {
                    from: SessionState::Active,
                    to: SessionState::Recovering,
                } => saw_recovering = true,
                SessionEvent::StateChanged {
                    from: SessionState::Recovering,
                    to: SessionState::Active,
                } => saw_active_again = true,
                SessionEvent::Recovered { remote_addr, .. } => {
                    assert_eq!(remote_addr, server_addr);
                    saw_recovered_event = true;
                }
                _ => {}
            }
        }

        assert_eq!(session.id(), original_session_id);
        assert_eq!(session.remote_peer(), server_peer);
        assert_eq!(session.state(), SessionState::Active);

        // New stream on the recovered logical session works immediately.
        let mut s2 = session
            .open_stream(StreamIntent::Interactive)
            .await
            .unwrap_or_else(|e| panic!("open s2: {e}"));
        s2.write_all(b"post-recovery")
            .await
            .unwrap_or_else(|e| panic!("write s2: {e}"));
        s2.finish().unwrap_or_else(|e| panic!("finish s2: {e}"));
        assert_eq!(
            s2.read_to_end(1024)
                .await
                .unwrap_or_else(|e| panic!("read s2: {e}")),
            b"post-recovery"
        );

        session.close("recovery test done");
        client.close();
        server.close();
        drop(proxy);
        let _ = server_task.await;
    };

    timeout(TEST_TIMEOUT, run)
        .await
        .unwrap_or_else(|_| panic!("test timed out"));
}

#[tokio::test]
async fn recovery_exhausted_transitions_session_to_closed() {
    let run = async {
        let fast_cfg = QuicConfig {
            max_idle_timeout: Duration::from_millis(300),
            keep_alive_interval: Some(Duration::from_millis(80)),
            ..QuicConfig::default()
        };
        let server = Node::builder()
            .transport_config(fast_cfg.clone())
            .build()
            .unwrap_or_else(|e| panic!("server bind: {e}"));
        let client = Node::builder()
            .transport_config(fast_cfg)
            .build()
            .unwrap_or_else(|e| panic!("client bind: {e}"));
        let server_peer = server.local_peer_id();
        let server_addr = server
            .local_addr()
            .unwrap_or_else(|e| panic!("server addr: {e}"));
        let proxy = ImpairmentProxy::start(server_addr, LinkProfile::default(), 17)
            .await
            .unwrap_or_else(|e| panic!("proxy start: {e}"));

        let server_node = server.clone();
        let server_task = tokio::spawn(async move { server_node.accept().await });

        let locator = Arc::new(DynamicLocator::new(proxy.proxy_addr()));
        let recovery = RecoveryPolicy {
            enabled: true,
            max_attempts: 2,
            initial_backoff: Duration::from_millis(50),
            max_backoff: Duration::from_millis(100),
            total_timeout: Duration::from_secs(2),
        };
        let session = client
            .connect_peer_with_recovery(
                server_peer,
                locator,
                EndpointFilterPolicy::local_testing(),
                recovery,
            )
            .await
            .unwrap_or_else(|e| panic!("connect failed: {e}"));
        let mut events = session.subscribe_events();

        // Permanent outage: both proxy and server disappear.
        proxy.set_blackhole(true);
        server.close();
        let _ = server_task.await;

        let reason = session.closed().await;
        assert!(
            matches!(reason, CloseReason::TransportError(ref msg) if msg.contains("recovery exhausted")),
            "expected recovery exhausted TransportError, got {reason:?}"
        );

        let mut saw_recovering = false;
        while let Ok(ev) = events.try_recv() {
            if matches!(
                ev,
                SessionEvent::StateChanged {
                    from: SessionState::Active,
                    to: SessionState::Recovering,
                }
            ) {
                saw_recovering = true;
            }
        }
        assert!(
            saw_recovering,
            "session must enter Recovering before closing"
        );

        client.close();
        drop(proxy);
    };

    timeout(TEST_TIMEOUT, run)
        .await
        .unwrap_or_else(|_| panic!("test timed out"));
}

#[tokio::test]
async fn explicit_remote_close_does_not_trigger_recovery() {
    let run = async {
        let server = Node::builder()
            .build()
            .unwrap_or_else(|e| panic!("server bind: {e}"));
        let client = Node::builder()
            .build()
            .unwrap_or_else(|e| panic!("client bind: {e}"));
        let server_peer = server.local_peer_id();
        let server_addr = server
            .local_addr()
            .unwrap_or_else(|e| panic!("server addr: {e}"));

        let server_node = server.clone();
        let accept_task = tokio::spawn(async move {
            server_node
                .accept()
                .await
                .unwrap_or_else(|e| panic!("accept failed: {e}"))
                .unwrap_or_else(|| panic!("expected session"))
        });

        let locator = Arc::new(DynamicLocator::new(server_addr));
        let client_session = client
            .connect_peer_with_recovery(
                server_peer,
                locator,
                EndpointFilterPolicy::local_testing(),
                RecoveryPolicy::default(),
            )
            .await
            .unwrap_or_else(|e| panic!("connect failed: {e}"));
        let server_session = accept_task
            .await
            .unwrap_or_else(|e| panic!("accept join: {e}"));
        let mut events = client_session.subscribe_events();

        server_session.close("planned shutdown");
        let reason = client_session.closed().await;
        assert_eq!(
            reason,
            CloseReason::RemoteClose {
                code: 0,
                reason: String::from("planned shutdown"),
            }
        );

        let ev1 = events
            .recv()
            .await
            .unwrap_or_else(|e| panic!("ev1 failed: {e}"));
        assert_eq!(
            ev1,
            SessionEvent::StateChanged {
                from: SessionState::Active,
                to: SessionState::Closed,
            }
        );

        client.close();
        server.close();
    };

    timeout(TEST_TIMEOUT, run)
        .await
        .unwrap_or_else(|_| panic!("test timed out"));
}
