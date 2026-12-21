//! Integration tests for Phase 2: OS interface discovery/binding, pluggable
//! `PeerLocator` + endpoint filtering, and deterministic simulated network
//! impairment feeding `PathRegistry`.
//!
//! Note: Tests using `hodion::sim::ImpairmentProxy` exercise a **simulated**
//! loopback impairment harness, not Linux `netns`/`tc netem` or real physical
//! multi-NIC link transitions.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use bytes::Bytes;
use hodion::sim::{ImpairmentProxy, LinkProfile};
use hodion::{
    EndpointFilterPolicy, HodionError, InterfaceKind, InterfaceWatcher, Node, PathEndpoint,
    PathHealthConfig, PathRegistry, PathState, StaticPeerLocator, StreamIntent,
    discover_interfaces,
};
use tokio::time::timeout;

const TEST_TIMEOUT: Duration = Duration::from_secs(10);

#[tokio::test]
async fn interface_watcher_discovers_local_interfaces_and_drops_cleanly() {
    let run = async {
        let watcher = InterfaceWatcher::start(Duration::from_millis(50))
            .unwrap_or_else(|e| panic!("watcher start failed: {e}"));
        let _rx = watcher.subscribe();
        let snap = watcher.snapshot();
        assert!(
            snap.iter().any(|i| i.kind == InterfaceKind::Loopback),
            "expected loopback interface in snapshot: {snap:?}"
        );
        tokio::time::sleep(Duration::from_millis(75)).await;
        drop(watcher);
    };

    timeout(TEST_TIMEOUT, run)
        .await
        .unwrap_or_else(|_| panic!("test timed out"));
}

fn build_loopback_pair(loopback: hodion::NetworkInterface, bind_addr: SocketAddr) -> (Node, Node) {
    #[cfg(target_os = "windows")]
    {
        assert!(matches!(
            Node::builder().bind_interface(loopback, bind_addr).build(),
            Err(HodionError::Net(hodion::NetError::UnsupportedPlatform(_)))
        ));
        let server = Node::builder()
            .bind_addr(bind_addr)
            .build()
            .unwrap_or_else(|e| panic!("server bind_addr failed: {e}"));
        let client = Node::builder()
            .bind_addr(bind_addr)
            .build()
            .unwrap_or_else(|e| panic!("client bind_addr failed: {e}"));
        (server, client)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let server = Node::builder()
            .bind_interface(loopback.clone(), bind_addr)
            .build()
            .unwrap_or_else(|e| panic!("server bind_interface failed: {e}"));
        let client = Node::builder()
            .bind_interface(loopback, bind_addr)
            .build()
            .unwrap_or_else(|e| panic!("client bind_interface failed: {e}"));
        (server, client)
    }
}

#[tokio::test]
async fn node_bound_to_os_interface_connects_via_static_locator() {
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
        let (server, client) = build_loopback_pair(loopback, bind_addr);

        let server_peer = server.local_peer_id();
        let server_addr = server
            .local_addr()
            .unwrap_or_else(|e| panic!("server addr: {e}"));

        let mut locator = StaticPeerLocator::new();
        locator.insert(server_peer, server_addr);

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
            let data = stream
                .read_to_end(1024)
                .await
                .unwrap_or_else(|e| panic!("server read: {e}"));
            stream
                .write_all(&data)
                .await
                .unwrap_or_else(|e| panic!("server write: {e}"));
            stream
                .finish()
                .unwrap_or_else(|e| panic!("server finish: {e}"));
            let _ = session.closed().await;
            server_node.close();
        });

        let session = client
            .connect_peer(
                server_peer,
                &locator,
                &EndpointFilterPolicy::local_testing(),
            )
            .await
            .unwrap_or_else(|e| panic!("connect_peer failed: {e}"));
        let mut stream = session
            .open_stream(StreamIntent::Interactive)
            .await
            .unwrap_or_else(|e| panic!("open stream: {e}"));
        stream
            .write_all(b"if-bound-hello")
            .await
            .unwrap_or_else(|e| panic!("client write: {e}"));
        stream
            .finish()
            .unwrap_or_else(|e| panic!("client finish: {e}"));
        let reply = stream
            .read_to_end(1024)
            .await
            .unwrap_or_else(|e| panic!("client read: {e}"));
        assert_eq!(reply, b"if-bound-hello");

        session.close("done");
        client.close();
        server_task
            .await
            .unwrap_or_else(|e| panic!("server join: {e}"));
    };

    timeout(TEST_TIMEOUT, run)
        .await
        .unwrap_or_else(|_| panic!("test timed out"));
}

#[tokio::test]
async fn endpoint_filter_public_only_blocks_loopback_candidates() {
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

        let mut locator = StaticPeerLocator::new();
        locator.insert(server_peer, server_addr);

        let res = client
            .connect_peer(server_peer, &locator, &EndpointFilterPolicy::public_only())
            .await;
        assert!(
            matches!(res, Err(HodionError::NoReachableEndpoints(peer)) if peer == server_peer),
            "expected NoReachableEndpoints({server_peer}), got {res:?}"
        );

        client.close();
        server.close();
    };

    timeout(TEST_TIMEOUT, run)
        .await
        .unwrap_or_else(|_| panic!("test timed out"));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn simulated_impairment_proxy_reflects_latency_loss_and_blackhole_in_path_registry() {
    // SIMULATED impairment test over loopback UDP proxy (not netns/tc netem).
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
        let client_addr = client
            .local_addr()
            .unwrap_or_else(|e| panic!("client addr: {e}"));

        let proxy = ImpairmentProxy::start(
            server_addr,
            LinkProfile {
                base_latency: Duration::from_millis(35),
                jitter: Duration::ZERO,
                loss_rate: 0.0,
                blackhole: false,
            },
            1337,
        )
        .await
        .unwrap_or_else(|e| panic!("proxy start: {e}"));

        let server_node = server.clone();
        let server_task = tokio::spawn(async move {
            let session = server_node
                .accept()
                .await
                .unwrap_or_else(|e| panic!("accept failed: {e}"))
                .unwrap_or_else(|| panic!("expected session"));
            while let Ok(mut stream) = session.accept_stream().await {
                let Ok(data) = stream.read_to_end(1024).await else {
                    break;
                };
                if stream.write_all(&data).await.is_err() || stream.finish().is_err() {
                    break;
                }
            }
            let _ = session.closed().await;
            server_node.close();
        });

        let session = client
            .connect(server_peer, proxy.proxy_addr())
            .await
            .unwrap_or_else(|e| panic!("connect through proxy failed: {e}"));

        // Phase A: 35ms one-way (~70ms RTT) -> healthy Active path.
        let mut s1 = session
            .open_stream(StreamIntent::Interactive)
            .await
            .unwrap_or_else(|e| panic!("open stream 1: {e}"));
        s1.write_all(b"probe-1")
            .await
            .unwrap_or_else(|e| panic!("write 1: {e}"));
        s1.finish().unwrap_or_else(|e| panic!("finish 1: {e}"));
        let echo1 = s1
            .read_to_end(1024)
            .await
            .unwrap_or_else(|e| panic!("read 1: {e}"));
        assert_eq!(echo1, b"probe-1");

        let obs1 = session.observed_metrics(Duration::from_secs(1));
        assert!(
            obs1.srtt
                .is_some_and(|rtt| rtt >= Duration::from_millis(60)),
            "expected srtt >= 60ms under 35ms one-way simulated delay, got {:?}",
            obs1.srtt
        );

        let health_cfg = PathHealthConfig::default();
        let mut registry = PathRegistry::default();
        let path_id = registry
            .register_candidate(PathEndpoint {
                local_interface: Some(String::from("lo0")),
                local_addr: client_addr,
                remote_addr: proxy.proxy_addr(),
            })
            .unwrap_or_else(|e| panic!("register candidate: {e}"));
        registry
            .transition(path_id, PathState::Validating)
            .unwrap_or_else(|e| panic!("to validating: {e}"));
        registry
            .transition(path_id, PathState::Active)
            .unwrap_or_else(|e| panic!("to active: {e}"));
        assert_eq!(
            registry
                .update_observed(path_id, obs1, Duration::from_secs(1), &health_cfg)
                .unwrap_or_else(|e| panic!("update obs1: {e}")),
            None
        );

        // Phase B: increase simulated delay to 120ms one-way (~240ms RTT) + 20% loss.
        // Send probes until QUIC's EWMA RTT / loss rate reflects degradation.
        proxy.set_profile(LinkProfile {
            base_latency: Duration::from_millis(120),
            jitter: Duration::ZERO,
            loss_rate: 0.20,
            blackhole: false,
        });
        let mut transition = None;
        for i in 0..16_u64 {
            let mut s = session
                .open_stream(StreamIntent::Interactive)
                .await
                .unwrap_or_else(|e| panic!("open stream {i}: {e}"));
            s.write_all(b"probe-2")
                .await
                .unwrap_or_else(|e| panic!("write {i}: {e}"));
            s.finish().unwrap_or_else(|e| panic!("finish {i}: {e}"));
            let echo = s
                .read_to_end(1024)
                .await
                .unwrap_or_else(|e| panic!("read {i}: {e}"));
            assert_eq!(echo, b"probe-2");
            let t = Duration::from_secs(2) + Duration::from_millis(i * 10);
            let obs = session.observed_metrics(t);
            if let Some(ev) = registry
                .update_observed(path_id, obs, t, &health_cfg)
                .unwrap_or_else(|e| panic!("update obs {i}: {e}"))
            {
                transition = Some(ev);
                break;
            }
        }
        assert_eq!(
            transition,
            Some((PathState::Active, PathState::Degraded)),
            "expected Active -> Degraded under simulated high RTT/loss"
        );

        // Phase C: blackhole drops traffic -> silence/probe failures drive Suspect -> Failed.
        let drops_before = proxy.stats().dropped_packets;
        proxy.set_blackhole(true);
        for _ in 0..3 {
            let _ = session.send_datagram(Bytes::from_static(b"into-blackhole"));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            proxy.stats().dropped_packets > drops_before,
            "expected blackhole to drop packets"
        );

        let silent_obs = session.observed_metrics(Duration::from_secs(2));
        assert_eq!(
            registry
                .update_observed(path_id, silent_obs, Duration::from_secs(6), &health_cfg)
                .unwrap_or_else(|e| panic!("update silent: {e}")),
            Some((PathState::Degraded, PathState::Suspect))
        );
        for step in 1..health_cfg.failed_probe_failures {
            let _ = registry
                .record_probe_failure(
                    path_id,
                    Duration::from_secs(6 + u64::from(step)),
                    &health_cfg,
                )
                .unwrap_or_else(|e| panic!("probe failure {step}: {e}"));
        }
        assert_eq!(
            registry
                .record_probe_failure(path_id, Duration::from_secs(12), &health_cfg)
                .unwrap_or_else(|e| panic!("final probe failure: {e}")),
            Some((PathState::Suspect, PathState::Failed))
        );

        session.close("test complete");
        client.close();
        server.close();
        drop(proxy);
        let _ = server_task.await;
    };

    timeout(TEST_TIMEOUT, run)
        .await
        .unwrap_or_else(|_| panic!("test timed out"));
}
