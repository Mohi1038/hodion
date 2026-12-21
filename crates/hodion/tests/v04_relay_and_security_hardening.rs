//! Integration tests for authenticated opaque UDP relay fallback, direct-to-relay
//! multipath failover, live allow-list hot-reload, pluggable `KeyStore`, and
//! adversarial relay/redundant frame fuzzing.
//!
//! > **Environment label:** All tests run over loopback sockets (`lo0`) and the
//! > **simulated** [`hodion::sim::ImpairmentProxy`].

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use hodion::sim::{ImpairmentProxy, LinkProfile};
use hodion::{
    EndpointFilterPolicy, FileKeyStore, KeyStore, Keypair, MultipathConfig, MultipathNode,
    PathHealthConfig, PathId, PathManagerConfig, PeerAuthPolicy, ProbePolicy, RecoveryPolicy,
    RelayClient, RelayClientConfig, RelayServer, RelayServerConfig, SessionEvent, SessionState,
    StaticPeerLocator, StreamIntent, decode_redundant_frame, decode_relay_frame,
    encode_relay_forward,
};
use tokio::net::UdpSocket;

fn ok_or_panic<T, E: std::fmt::Display>(res: Result<T, E>, ctx: &str) -> T {
    match res {
        Ok(v) => v,
        Err(err) => panic!("{ctx}: {err}"),
    }
}

fn spawn_echo_server(server: MultipathNode) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Ok(Some(session)) = server.accept().await {
            let s_stream = session.clone();
            tokio::spawn(async move {
                while let Ok(mut stream) = s_stream.accept_stream().await {
                    let Ok(data) = stream.read_to_end(4096).await else {
                        break;
                    };
                    if stream.write_all(&data).await.is_err() || stream.finish().is_err() {
                        break;
                    }
                }
            });
            let s_dgram = session.clone();
            tokio::spawn(async move {
                while let Ok(dgram) = s_dgram.recv_datagram().await {
                    if s_dgram.send_datagram(dgram).is_err() {
                        break;
                    }
                }
            });
        }
    })
}

async fn echo_stream(session: &hodion::MultipathSession, payload: &[u8]) -> Vec<u8> {
    let mut stream = ok_or_panic(
        session.open_stream(StreamIntent::Interactive).await,
        "open stream",
    );
    ok_or_panic(stream.write_all(payload).await, "write stream");
    ok_or_panic(stream.finish(), "finish stream");
    ok_or_panic(stream.read_to_end(4096).await, "read stream")
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn encrypted_relay_forwards_authenticated_session_and_drops_spoofed_senders() {
    let run = async {
        let loopback = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        let relay = ok_or_panic(
            RelayServer::start(loopback, RelayServerConfig::default()).await,
            "relay start",
        );

        let server_kp = ok_or_panic(Keypair::generate(), "server keygen");
        let server_peer = server_kp.peer_id();
        let client_kp = ok_or_panic(Keypair::generate(), "client keygen");
        let client_peer = client_kp.peer_id();
        let wrong_peer = ok_or_panic(Keypair::generate(), "wrong keygen").peer_id();

        let fast_cfg = MultipathConfig {
            max_idle_timeout: Duration::from_millis(500),
            keep_alive_interval: Some(Duration::from_millis(150)),
            ..MultipathConfig::default()
        };
        let server = ok_or_panic(
            MultipathNode::builder()
                .identity(server_kp.clone())
                .multipath_config(fast_cfg.clone())
                .build(),
            "server build",
        );
        let client = ok_or_panic(
            MultipathNode::builder()
                .identity(client_kp.clone())
                .multipath_config(fast_cfg)
                .build(),
            "client build",
        );
        let server_task = spawn_echo_server(server.clone());

        let server_relay = ok_or_panic(
            RelayClient::connect(
                server_kp,
                ok_or_panic(server.local_addr(), "server addr"),
                relay.local_addr(),
                RelayClientConfig::default(),
            )
            .await,
            "server relay connect",
        );
        let client_relay = ok_or_panic(
            RelayClient::connect(
                client_kp,
                ok_or_panic(client.local_addr(), "client addr"),
                relay.local_addr(),
                RelayClientConfig::default(),
            )
            .await,
            "client relay connect",
        );

        // Rogue unregistered sender attempting to spoof client_peer must be dropped.
        let rogue_sock = ok_or_panic(UdpSocket::bind(loopback).await, "rogue bind");
        let spoofed = ok_or_panic(
            encode_relay_forward(server_peer, client_peer, b"spoofed-packet"),
            "encode spoofed",
        );
        let _ = rogue_sock.send_to(&spoofed, relay.local_addr()).await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(relay.stats().dropped_packets >= 1);

        let tunnel_addr = ok_or_panic(
            client_relay.tunnel_addr_for(server_peer).await,
            "tunnel_addr_for",
        );

        // Wrong expected PeerId must still fail TLS 1.3 authentication over the relay.
        assert!(
            client.connect(wrong_peer, tunnel_addr).await.is_err(),
            "relay must not allow PeerId impersonation"
        );

        // Valid authenticated session over the opaque relay succeeds.
        let session = ok_or_panic(
            client.connect(server_peer, tunnel_addr).await,
            "connect via relay",
        );
        assert_eq!(echo_stream(&session, b"relay-ok").await, b"relay-ok");
        ok_or_panic(
            session.send_datagram(Bytes::from_static(b"relay-dgram")),
            "send relay dgram",
        );
        assert_eq!(
            ok_or_panic(session.recv_datagram().await, "recv relay dgram").as_ref(),
            b"relay-dgram"
        );
        assert!(relay.stats().forwarded_packets > 0);

        session.close("relay test done");
        client_relay.stop();
        server_relay.stop();
        relay.stop();
        client.close();
        server.close();
        let _ = server_task.await;
    };

    assert!(
        tokio::time::timeout(Duration::from_secs(15), run)
            .await
            .is_ok(),
        "encrypted relay test timed out"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn multipath_failover_from_direct_path_to_encrypted_relay_backup() {
    let run = async {
        let loopback = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        let relay = ok_or_panic(
            RelayServer::start(loopback, RelayServerConfig::default()).await,
            "relay start",
        );

        let server_kp = ok_or_panic(Keypair::generate(), "server keygen");
        let server_peer = server_kp.peer_id();
        let client_kp = ok_or_panic(Keypair::generate(), "client keygen");

        let server = ok_or_panic(
            MultipathNode::builder().identity(server_kp.clone()).build(),
            "server build",
        );
        let server_addr = ok_or_panic(server.local_addr(), "server addr");
        let client = ok_or_panic(
            MultipathNode::builder().identity(client_kp.clone()).build(),
            "client build",
        );
        let server_task = spawn_echo_server(server.clone());

        let direct_proxy = ok_or_panic(
            ImpairmentProxy::start(
                server_addr,
                LinkProfile {
                    base_latency: Duration::from_millis(10),
                    ..LinkProfile::default()
                },
                77,
            )
            .await,
            "direct proxy",
        );
        let server_relay = ok_or_panic(
            RelayClient::connect(
                server_kp,
                server_addr,
                relay.local_addr(),
                RelayClientConfig::default(),
            )
            .await,
            "server relay connect",
        );
        let client_relay = ok_or_panic(
            RelayClient::connect(
                client_kp,
                ok_or_panic(client.local_addr(), "client addr"),
                relay.local_addr(),
                RelayClientConfig::default(),
            )
            .await,
            "client relay connect",
        );
        let relay_tunnel = ok_or_panic(
            client_relay.tunnel_addr_for(server_peer).await,
            "relay tunnel",
        );

        let mut locator = StaticPeerLocator::new();
        locator.insert(server_peer, direct_proxy.proxy_addr());
        locator.insert(server_peer, relay_tunnel);

        let pm_cfg = PathManagerConfig {
            health_poll_interval: Duration::from_millis(50),
            interface_poll_interval: Duration::from_secs(1),
            max_managed_paths: 4,
            candidate_retry_cooldown: Duration::from_secs(5),
            auto_open_candidates: true,
            auto_demote_degraded: true,
            auto_close_failed: true,
            health: PathHealthConfig {
                suspect_silence: Duration::from_millis(200),
                suspect_probe_failures: 2,
                failed_probe_failures: 3,
                ..PathHealthConfig::default()
            },
            probe: ProbePolicy {
                base_interval: Duration::from_millis(60),
                validation_interval: Duration::from_millis(80),
                max_interval: Duration::from_millis(200),
                ..ProbePolicy::default()
            },
            ..PathManagerConfig::default()
        };

        let session = ok_or_panic(
            client
                .connect_managed(
                    server_peer,
                    Arc::new(locator),
                    EndpointFilterPolicy::local_testing(),
                    RecoveryPolicy::disabled(),
                    pm_cfg,
                )
                .await,
            "connect_managed",
        );
        let mut events = session.subscribe_events();

        // Wait for PathManager to open the encrypted relay backup path.
        loop {
            let ev = ok_or_panic(events.recv().await, "wait PathOpened relay");
            if let SessionEvent::PathOpened { remote_addr, .. } = ev
                && remote_addr == relay_tunnel
            {
                break;
            }
        }
        assert_eq!(echo_stream(&session, b"via-direct").await, b"via-direct");

        // Blackhole direct path; PathManager should abandon path 0 and survive on relay.
        direct_proxy.set_blackhole(true);
        loop {
            let ev = ok_or_panic(events.recv().await, "wait PathClosed path-0");
            if let SessionEvent::PathClosed { path_id } = ev
                && path_id == PathId::new(0)
            {
                break;
            }
        }
        if session.state() != SessionState::Active {
            while let Ok(ev) = events.recv().await {
                if matches!(
                    ev,
                    SessionEvent::StateChanged {
                        to: SessionState::Active,
                        ..
                    }
                ) {
                    break;
                }
            }
        }
        assert_eq!(session.state(), SessionState::Active);
        assert_eq!(
            echo_stream(&session, b"via-relay-backup").await,
            b"via-relay-backup"
        );
        assert!(relay.stats().forwarded_packets > 0);

        session.close("relay failover done");
        client_relay.stop();
        server_relay.stop();
        relay.stop();
        client.close();
        server.close();
        let _ = server_task.await;
    };

    assert!(
        tokio::time::timeout(Duration::from_secs(15), run)
            .await
            .is_ok(),
        "direct-to-relay failover test timed out"
    );
}

#[tokio::test]
async fn live_allowlist_hot_reload_grants_and_revokes_without_node_restart() {
    let run = async {
        let server_kp = ok_or_panic(Keypair::generate(), "server keygen");
        let server_peer = server_kp.peer_id();
        let client_kp = ok_or_panic(Keypair::generate(), "client keygen");
        let client_peer = client_kp.peer_id();

        let fast_cfg = MultipathConfig {
            max_idle_timeout: Duration::from_millis(400),
            keep_alive_interval: Some(Duration::from_millis(120)),
            auth_policy: PeerAuthPolicy::allow_list([]),
            ..MultipathConfig::default()
        };
        let server = ok_or_panic(
            MultipathNode::builder()
                .identity(server_kp)
                .multipath_config(fast_cfg.clone())
                .build(),
            "server build",
        );
        let server_addr = ok_or_panic(server.local_addr(), "server addr");
        let client = ok_or_panic(
            MultipathNode::builder()
                .identity(client_kp)
                .multipath_config(fast_cfg)
                .build(),
            "client build",
        );
        let server_task = spawn_echo_server(server.clone());

        // 1. Initially unauthorized: TLS 1.3 rejects before any stream succeeds.
        if let Ok(sess) = client.connect(server_peer, server_addr).await {
            let reason = tokio::time::timeout(Duration::from_secs(2), sess.closed()).await;
            assert!(
                matches!(reason, Ok(hodion::CloseReason::TransportError(_))),
                "expected TransportError rejection while unauthorized, got {reason:?}"
            );
        }

        // 2. Grant live WITHOUT restarting the server.
        assert!(server.auth_policy().allow_peer(client_peer));
        let allowed = ok_or_panic(
            client.connect(server_peer, server_addr).await,
            "allowed connect",
        );
        assert_eq!(echo_stream(&allowed, b"granted").await, b"granted");
        allowed.close("done");

        // 3. Revoke live WITHOUT restarting the server.
        assert!(server.auth_policy().revoke_peer(&client_peer));
        if let Ok(sess) = client.connect(server_peer, server_addr).await {
            let reason = tokio::time::timeout(Duration::from_secs(2), sess.closed()).await;
            assert!(
                matches!(reason, Ok(hodion::CloseReason::TransportError(_))),
                "expected TransportError rejection after revoke, got {reason:?}"
            );
        }

        client.close();
        server.close();
        let _ = server_task.await;
    };

    assert!(
        tokio::time::timeout(Duration::from_secs(15), run)
            .await
            .is_ok(),
        "live allow-list hot-reload test timed out"
    );
}

#[test]
fn keystore_roundtrip_and_5k_adversarial_frame_fuzz() {
    let dir = std::env::temp_dir().join(format!("hodion-v04-ks-{}", std::process::id()));
    let store = FileKeyStore::new(dir.join("node.key"));
    assert!(matches!(store.load(), Ok(None)));
    let kp1 = ok_or_panic(store.load_or_generate(), "generate keystore");
    let kp2 = ok_or_panic(store.load(), "reload keystore")
        .unwrap_or_else(|| panic!("expected stored keypair"));
    assert_eq!(kp1.peer_id(), kp2.peer_id());
    ok_or_panic(store.delete(), "delete keystore");
    assert!(matches!(store.load(), Ok(None)));
    let _ = std::fs::remove_dir_all(&dir);

    let mut state = 0xfeed_face_cafe_babe_u64;
    for i in 0..5_000_usize {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let len = usize::try_from(state % 256).unwrap_or(0);
        let mut buf = vec![0_u8; len];
        for b in &mut buf {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = u8::try_from(state & 0xff).unwrap_or(0);
        }
        // Periodically inject valid magic prefixes with garbage tails.
        if i % 3 == 0 && buf.len() >= 5 {
            buf[..4].copy_from_slice(b"HDR1");
            buf[4] = 9;
            assert!(decode_relay_frame(&buf, 1_000, 60, 15).is_err());
        } else {
            let _ = decode_relay_frame(&buf, 1_000, 60, 15);
        }

        if i % 5 == 0 && buf.len() >= 5 {
            buf[..4].copy_from_slice(b"HXR1");
            buf[4] = 99;
            assert!(decode_redundant_frame(&buf).is_none());
        } else {
            let _ = decode_redundant_frame(&buf);
        }
    }
}
