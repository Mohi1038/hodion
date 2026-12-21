//! Integration tests for `v0.2` foundation: `MultipathNode` feature parity
//! (`PeerLocator`, datagrams, outage recovery) and autonomous path management.
//!
//! > **Environment label:** All tests in this file run over loopback sockets
//! > and the **simulated** [`hodion::sim::ImpairmentProxy`].

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use hodion::sim::{ImpairmentProxy, LinkProfile};
use hodion::{
    EndpointFilterPolicy, Keypair, MultipathConfig, MultipathNode, Node, PathHealthConfig, PathId,
    PathManagerConfig, PathState, PeerAuthPolicy, ProbePolicy, QuicConfig, RecoveryPolicy,
    SessionEvent, SessionState, StaticPeerLocator, StreamIntent,
};

fn ok_or_panic<T, E: std::fmt::Display>(res: Result<T, E>, ctx: &str) -> T {
    match res {
        Ok(v) => v,
        Err(err) => panic!("{ctx}: {err}"),
    }
}

#[tokio::test]
async fn multipath_node_connect_peer_and_datagram_exchange() {
    let run = async {
        let server_kp = ok_or_panic(Keypair::generate(), "server keygen");
        let server_peer = server_kp.peer_id();
        let client_kp = ok_or_panic(Keypair::generate(), "client keygen");
        let client_peer = client_kp.peer_id();

        let server = ok_or_panic(
            MultipathNode::builder()
                .identity(server_kp)
                .auth_policy(PeerAuthPolicy::allow_list([client_peer]))
                .build(),
            "server build",
        );
        let server_addr = ok_or_panic(server.local_addr(), "server addr");
        let client = ok_or_panic(
            MultipathNode::builder().identity(client_kp).build(),
            "client build",
        );

        let server_clone = server.clone();
        let server_task = tokio::spawn(async move {
            let Some(session) = ok_or_panic(server_clone.accept().await, "server accept") else {
                panic!("expected incoming multipath session");
            };
            let msg = ok_or_panic(session.recv_datagram().await, "server recv dgram");
            assert_eq!(msg.as_ref(), b"ping-dgram");
            ok_or_panic(
                session.send_datagram(Bytes::from_static(b"pong-dgram")),
                "server send dgram",
            );
            let _ = session.closed().await;
        });

        let mut locator = StaticPeerLocator::new();
        locator.insert(server_peer, server_addr);

        let session = ok_or_panic(
            client
                .connect_peer(
                    server_peer,
                    &locator,
                    &EndpointFilterPolicy::local_testing(),
                )
                .await,
            "connect_peer",
        );
        assert!(session.is_multipath_enabled());
        assert_eq!(session.remote_addr(), server_addr);
        assert_eq!(session.path_remote_addr(PathId::new(0)), Some(server_addr));
        assert!(session.max_datagram_size().is_some());

        ok_or_panic(
            session.send_datagram(Bytes::from_static(b"ping-dgram")),
            "client send dgram",
        );
        let reply = ok_or_panic(session.recv_datagram().await, "client recv dgram");
        assert_eq!(reply.as_ref(), b"pong-dgram");

        session.close("datagram test complete");
        client.close();
        server.close();
        let _ = server_task.await;
    };

    assert!(
        tokio::time::timeout(Duration::from_secs(15), run)
            .await
            .is_ok(),
        "multipath datagram parity test timed out"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn multipath_session_automatic_outage_recovery_and_explicit_close_no_recovery() {
    let run = async {
        let server_kp = ok_or_panic(Keypair::generate(), "server keygen");
        let server_peer = server_kp.peer_id();
        let client_kp = ok_or_panic(Keypair::generate(), "client keygen");

        let fast_cfg = MultipathConfig {
            max_idle_timeout: Duration::from_millis(400),
            keep_alive_interval: Some(Duration::from_millis(100)),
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

        let proxy_primary = ok_or_panic(
            ImpairmentProxy::start(server_addr, LinkProfile::default(), 11).await,
            "proxy_primary",
        );
        let proxy_backup = ok_or_panic(
            ImpairmentProxy::start(server_addr, LinkProfile::default(), 22).await,
            "proxy_backup",
        );

        let mut locator = StaticPeerLocator::new();
        locator.insert(server_peer, proxy_primary.proxy_addr());
        locator.insert(server_peer, proxy_backup.proxy_addr());
        let locator = Arc::new(locator);

        let server_clone = server.clone();
        let server_task = tokio::spawn(async move {
            while let Ok(Some(session)) = server_clone.accept().await {
                let s_stream = session.clone();
                tokio::spawn(async move {
                    while let Ok(mut stream) = s_stream.accept_stream().await {
                        let Ok(data) = stream.read_to_end(1024).await else {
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
        });

        let recovery = RecoveryPolicy {
            enabled: true,
            max_attempts: 5,
            initial_backoff: Duration::from_millis(50),
            max_backoff: Duration::from_millis(200),
            total_timeout: Duration::from_secs(5),
        };
        let session = ok_or_panic(
            client
                .connect_peer_with_recovery(
                    server_peer,
                    locator,
                    EndpointFilterPolicy::local_testing(),
                    recovery,
                )
                .await,
            "connect_peer_with_recovery",
        );
        let original_id = session.id();
        let mut events = session.subscribe_events();

        // Simulate complete outage on the primary proxy.
        proxy_primary.set_blackhole(true);

        let mut saw_recovering = false;
        let mut saw_recovered = false;
        while !saw_recovered {
            let ev = ok_or_panic(events.recv().await, "recv event");
            match ev {
                SessionEvent::StateChanged {
                    to: SessionState::Recovering,
                    ..
                } => saw_recovering = true,
                SessionEvent::Recovered { remote_addr, .. } => {
                    assert_eq!(remote_addr, proxy_backup.proxy_addr());
                    saw_recovered = true;
                }
                _ => {}
            }
        }
        assert!(saw_recovering, "expected Recovering state transition");
        assert_eq!(session.id(), original_id);
        assert_eq!(session.remote_peer(), server_peer);
        assert_eq!(session.state(), SessionState::Active);

        // Fresh stream + datagram succeed on the recovered session.
        let mut stream = ok_or_panic(
            session.open_stream(StreamIntent::Interactive).await,
            "open stream post-recovery",
        );
        ok_or_panic(
            stream.write_all(b"recovered-ok").await,
            "write post-recovery",
        );
        ok_or_panic(stream.finish(), "finish post-recovery");
        let echoed = ok_or_panic(stream.read_to_end(1024).await, "read post-recovery");
        assert_eq!(echoed, b"recovered-ok");

        ok_or_panic(
            session.send_datagram(Bytes::from_static(b"dgram-after-recovery")),
            "send dgram post-recovery",
        );
        let echoed_dgram = ok_or_panic(session.recv_datagram().await, "recv dgram post-recovery");
        assert_eq!(echoed_dgram.as_ref(), b"dgram-after-recovery");

        // Explicit local close must never enter Recovering.
        session.close("done");
        assert_eq!(session.state(), SessionState::Closed);
        while let Ok(ev) = events.try_recv() {
            assert!(
                !matches!(
                    ev,
                    SessionEvent::StateChanged {
                        to: SessionState::Recovering,
                        ..
                    }
                ),
                "explicit close must not trigger recovery: {ev:?}"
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
        "multipath recovery parity test timed out"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn autonomous_path_manager_opens_backup_path_and_handles_blackhole_failover() {
    let run = async {
        let server_kp = ok_or_panic(Keypair::generate(), "server keygen");
        let server_peer = server_kp.peer_id();
        let client_kp = ok_or_panic(Keypair::generate(), "client keygen");

        let server = ok_or_panic(
            MultipathNode::builder().identity(server_kp).build(),
            "server build",
        );
        let server_addr = ok_or_panic(server.local_addr(), "server addr");
        let client = ok_or_panic(
            MultipathNode::builder().identity(client_kp).build(),
            "client build",
        );

        let proxy_a = ok_or_panic(
            ImpairmentProxy::start(
                server_addr,
                LinkProfile {
                    base_latency: Duration::from_millis(10),
                    ..LinkProfile::default()
                },
                33,
            )
            .await,
            "proxy_a",
        );
        let proxy_b = ok_or_panic(
            ImpairmentProxy::start(
                server_addr,
                LinkProfile {
                    base_latency: Duration::from_millis(25),
                    ..LinkProfile::default()
                },
                44,
            )
            .await,
            "proxy_b",
        );

        let mut locator = StaticPeerLocator::new();
        locator.insert(server_peer, proxy_a.proxy_addr());
        locator.insert(server_peer, proxy_b.proxy_addr());
        let locator = Arc::new(locator);

        let server_clone = server.clone();
        let server_task = tokio::spawn(async move {
            let Some(session) = ok_or_panic(server_clone.accept().await, "server accept") else {
                panic!("expected incoming session");
            };
            while let Ok(mut stream) = session.accept_stream().await {
                if let Ok(data) = stream.read_to_end(4096).await {
                    let _ = stream.write_all(&data).await;
                    let _ = stream.finish();
                }
            }
        });

        let pm_cfg = PathManagerConfig {
            health_poll_interval: Duration::from_millis(50),
            interface_poll_interval: Duration::from_secs(1),
            max_managed_paths: 4,
            candidate_retry_cooldown: Duration::from_millis(200),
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
                validation_interval: Duration::from_millis(60),
                max_interval: Duration::from_millis(200),
                ..ProbePolicy::default()
            },
            ..PathManagerConfig::default()
        };

        let session = ok_or_panic(
            client
                .connect_managed(
                    server_peer,
                    locator,
                    EndpointFilterPolicy::local_testing(),
                    RecoveryPolicy::disabled(),
                    pm_cfg,
                )
                .await,
            "connect_managed",
        );
        let mut events = session.subscribe_events();

        // Wait for the autonomous PathManager to open the second candidate path.
        let mut opened_path_b = None;
        while opened_path_b.is_none() {
            let ev = ok_or_panic(events.recv().await, "wait PathOpened");
            if let SessionEvent::PathOpened {
                path_id,
                remote_addr,
            } = ev
                && remote_addr == proxy_b.proxy_addr()
            {
                opened_path_b = Some(path_id);
            }
        }
        assert!(session.path_snapshots().len() >= 2);

        // Exchange an initial stream to populate activity counters on both paths.
        let mut warmup = ok_or_panic(
            session.open_stream(StreamIntent::Interactive).await,
            "warmup open",
        );
        ok_or_panic(warmup.write_all(b"warmup").await, "warmup write");
        ok_or_panic(warmup.finish(), "warmup finish");
        assert_eq!(
            ok_or_panic(warmup.read_to_end(1024).await, "warmup read"),
            b"warmup"
        );

        // Blackhole path 0 (proxy_a). The PathManager should detect probe failures,
        // transition path 0 to Suspect/Failed, and autonomously close (PATH_ABANDON)
        // it while keeping the session alive over proxy_b.
        proxy_a.set_blackhole(true);

        let mut saw_p0_state_change = false;
        let mut saw_p0_closed = false;
        while !saw_p0_closed {
            let ev = ok_or_panic(events.recv().await, "wait PathClosed");
            match ev {
                SessionEvent::PathStateChanged {
                    path_id,
                    to: PathState::Suspect | PathState::Failed,
                    ..
                } if path_id == PathId::new(0) => {
                    saw_p0_state_change = true;
                }
                SessionEvent::PathClosed { path_id } if path_id == PathId::new(0) => {
                    saw_p0_closed = true;
                }
                _ => {}
            }
        }
        assert!(
            saw_p0_state_change,
            "expected Suspect or Failed transition for Path 0 before close"
        );
        assert!(saw_p0_closed);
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

        // A fresh Interactive stream should succeed over the surviving path (proxy_b).
        let mut post = ok_or_panic(
            session.open_stream(StreamIntent::Interactive).await,
            "post-blackhole open",
        );
        ok_or_panic(post.write_all(b"survived").await, "post-blackhole write");
        ok_or_panic(post.finish(), "post-blackhole finish");
        assert_eq!(
            ok_or_panic(post.read_to_end(1024).await, "post-blackhole read"),
            b"survived"
        );

        session.close("autonomous test complete");
        client.close();
        server.close();
        let _ = server_task.await;
    };

    assert!(
        tokio::time::timeout(Duration::from_secs(15), run)
            .await
            .is_ok(),
        "autonomous path manager test timed out"
    );
}

#[tokio::test]
async fn single_path_session_health_monitor_autonomously_detects_degradation() {
    let run = async {
        let server_kp = ok_or_panic(Keypair::generate(), "server keygen");
        let server_peer = server_kp.peer_id();
        let client_kp = ok_or_panic(Keypair::generate(), "client keygen");

        let server = ok_or_panic(
            Node::builder()
                .identity(server_kp)
                .transport_config(QuicConfig::default())
                .build(),
            "server build",
        );
        let server_addr = ok_or_panic(server.local_addr(), "server addr");
        let client = ok_or_panic(Node::builder().identity(client_kp).build(), "client build");

        let proxy = ok_or_panic(
            ImpairmentProxy::start(
                server_addr,
                LinkProfile {
                    base_latency: Duration::from_millis(10),
                    ..LinkProfile::default()
                },
                55,
            )
            .await,
            "proxy start",
        );

        let server_clone = server.clone();
        let server_task = tokio::spawn(async move {
            let Some(session) = ok_or_panic(server_clone.accept().await, "server accept") else {
                panic!("expected incoming session");
            };
            while let Ok(mut stream) = session.accept_stream().await {
                if let Ok(data) = stream.read_to_end(1024).await {
                    let _ = stream.write_all(&data).await;
                    let _ = stream.finish();
                }
            }
        });

        let session = ok_or_panic(
            client.connect(server_peer, proxy.proxy_addr()).await,
            "client connect",
        );
        let mut events = session.subscribe_events();

        ok_or_panic(
            session.enable_health_monitor(PathManagerConfig {
                health_poll_interval: Duration::from_millis(50),
                health: PathHealthConfig {
                    degraded_rtt: Duration::from_millis(80),
                    degraded_loss_rate: 0.05,
                    ..PathHealthConfig::default()
                },
                ..PathManagerConfig::default()
            }),
            "enable_health_monitor",
        );

        // Impair link latency sharply so EWMA RTT crosses 80ms.
        proxy.set_profile(LinkProfile {
            base_latency: Duration::from_millis(180),
            jitter: Duration::ZERO,
            loss_rate: 0.0,
            blackhole: false,
        });

        let driver_session = session.clone();
        let traffic = tokio::spawn(async move {
            for _ in 0..8 {
                if let Ok(mut stream) = driver_session.open_stream(StreamIntent::Interactive).await
                {
                    let _ = stream.write_all(b"probe").await;
                    let _ = stream.finish();
                    let _ = stream.read_to_end(64).await;
                }
            }
        });

        let mut saw_degraded_path = false;
        while !saw_degraded_path {
            let ev = ok_or_panic(events.recv().await, "wait degraded event");
            if matches!(
                ev,
                SessionEvent::PathStateChanged {
                    to: PathState::Degraded,
                    ..
                }
            ) {
                saw_degraded_path = true;
            }
        }
        assert!(saw_degraded_path);
        assert_eq!(session.state(), SessionState::Degraded);

        traffic.abort();
        session.close("health monitor test complete");
        client.close();
        server.close();
        let _ = server_task.await;
    };

    assert!(
        tokio::time::timeout(Duration::from_secs(15), run)
            .await
            .is_ok(),
        "single-path health monitor test timed out"
    );
}
