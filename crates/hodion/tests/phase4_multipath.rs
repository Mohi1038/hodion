//! Integration tests for Phase 4: real concurrent Multipath QUIC (`noq`),
//! intent-driven scheduling verified directly on wire `stream_frames_tx`
//! counters, metered-cost policy enforcement, asymmetric head-of-line gating,
//! and redundant delivery across a single-path blackhole with deduplication.
//!
//! Note: Tests using `hodion::sim::ImpairmentProxy` run over **simulated**
//! loopback UDP impairment proxies (not Linux `netns`/`tc netem` or real
//! physical multi-NIC hardware).

use std::time::Duration;

use hodion::sim::{ImpairmentProxy, LinkProfile};
use hodion::{
    HodionError, IntentSchedulerConfig, MultipathNode, MultipathPathStatus, MultipathSession,
    PathCost, PathDirective, PathId, SchedulerPolicy, StreamIntent,
};
use tokio::time::timeout;

const TEST_TIMEOUT: Duration = Duration::from_secs(15);

fn stream_tx(session: &MultipathSession, path_id: PathId) -> u64 {
    session
        .path_stats(path_id)
        .map_or(0, |s| s.stream_frames_tx)
}

async fn echo_on_stream(
    session: &MultipathSession,
    intent: StreamIntent,
    payload: &[u8],
) -> PathDirective {
    let mut stream = session
        .open_stream(intent)
        .await
        .unwrap_or_else(|e| panic!("open_stream({intent:?}) failed: {e}"));
    let directive = stream
        .scheduled_directive()
        .cloned()
        .unwrap_or(PathDirective::Defer);
    stream
        .write_all(payload)
        .await
        .unwrap_or_else(|e| panic!("write failed: {e}"));
    stream
        .finish()
        .unwrap_or_else(|e| panic!("finish failed: {e}"));
    let reply = stream
        .read_to_end(4096)
        .await
        .unwrap_or_else(|e| panic!("read failed: {e}"));
    assert_eq!(reply, payload);
    directive
}

fn spawn_echo_server(server: MultipathNode) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Ok(Some(session)) = server.accept().await {
            tokio::spawn(async move {
                while let Ok(mut stream) = session.accept_stream().await {
                    let Ok(data) = stream.read_to_end(4096).await else {
                        break;
                    };
                    if stream.write_all(&data).await.is_err() || stream.finish().is_err() {
                        break;
                    }
                }
            });
        }
    })
}

#[tokio::test]
async fn concurrent_multipath_interactive_pins_to_fastest_path_verified_on_wire() {
    let run = async {
        let server = MultipathNode::builder()
            .build()
            .unwrap_or_else(|e| panic!("server build: {e}"));
        let client = MultipathNode::builder()
            .build()
            .unwrap_or_else(|e| panic!("client build: {e}"));
        let server_peer = server.local_peer_id();
        let server_addr = server
            .local_addr()
            .unwrap_or_else(|e| panic!("server addr: {e}"));

        // Path 0: slow (60ms one-way = ~120ms RTT). Path 1: fast (5ms = ~10ms RTT).
        let proxy_slow = ImpairmentProxy::start(
            server_addr,
            LinkProfile {
                base_latency: Duration::from_millis(60),
                ..LinkProfile::default()
            },
            101,
        )
        .await
        .unwrap_or_else(|e| panic!("proxy_slow start: {e}"));
        let proxy_fast = ImpairmentProxy::start(
            server_addr,
            LinkProfile {
                base_latency: Duration::from_millis(5),
                ..LinkProfile::default()
            },
            102,
        )
        .await
        .unwrap_or_else(|e| panic!("proxy_fast start: {e}"));

        let server_task = spawn_echo_server(server.clone());

        let session = client
            .connect(server_peer, proxy_slow.proxy_addr())
            .await
            .unwrap_or_else(|e| panic!("connect failed: {e}"));
        assert!(session.is_multipath_enabled());
        assert!(session.capabilities().concurrent_multipath);

        let path0 = PathId::new(0);
        let path1 = session
            .add_path(
                proxy_fast.proxy_addr(),
                None,
                PathCost::Unmetered,
                MultipathPathStatus::Available,
            )
            .await
            .unwrap_or_else(|e| panic!("add_path failed: {e}"));

        // Sample RTTs on both paths.
        for _ in 0..3 {
            let _ = session.ping_path(path0);
            let _ = session.ping_path(path1);
            tokio::time::sleep(Duration::from_millis(160)).await;
        }

        let p0_rtt = session.path_stats(path0).and_then(|s| s.observed.srtt);
        let p1_rtt = session.path_stats(path1).and_then(|s| s.observed.srtt);
        assert!(
            matches!((p0_rtt, p1_rtt), (Some(slow), Some(fast)) if fast < slow),
            "expected path1 RTT < path0 RTT, got path0={p0_rtt:?}, path1={p1_rtt:?}"
        );

        let p0_before = stream_tx(&session, path0);
        let p1_before = stream_tx(&session, path1);

        let directive =
            echo_on_stream(&session, StreamIntent::Interactive, b"interactive-ping").await;
        assert_eq!(directive, PathDirective::Pin(path1));
        assert_eq!(stream_tx(&session, path0), p0_before);
        assert!(stream_tx(&session, path1) > p1_before);

        session.close("done");
        client.close();
        server.close();
        drop(proxy_slow);
        drop(proxy_fast);
        let _ = server_task.await;
    };

    timeout(TEST_TIMEOUT, run)
        .await
        .unwrap_or_else(|_| panic!("test timed out"));
}

#[tokio::test]
async fn metered_cost_policy_keeps_background_off_metered_and_enforces_strict_guard() {
    let run = async {
        let server = MultipathNode::builder()
            .build()
            .unwrap_or_else(|e| panic!("server build: {e}"));
        let client = MultipathNode::builder()
            .build()
            .unwrap_or_else(|e| panic!("client build: {e}"));
        let server_peer = server.local_peer_id();
        let server_addr = server
            .local_addr()
            .unwrap_or_else(|e| panic!("server addr: {e}"));

        // Path 0: fast (5ms) but METERED. Path 1: slower (30ms) but UNMETERED.
        let proxy_metered = ImpairmentProxy::start(
            server_addr,
            LinkProfile {
                base_latency: Duration::from_millis(5),
                ..LinkProfile::default()
            },
            201,
        )
        .await
        .unwrap_or_else(|e| panic!("proxy_metered start: {e}"));
        let proxy_unmetered = ImpairmentProxy::start(
            server_addr,
            LinkProfile {
                base_latency: Duration::from_millis(30),
                ..LinkProfile::default()
            },
            202,
        )
        .await
        .unwrap_or_else(|e| panic!("proxy_unmetered start: {e}"));

        let server_task = spawn_echo_server(server.clone());

        let session = client
            .connect(server_peer, proxy_metered.proxy_addr())
            .await
            .unwrap_or_else(|e| panic!("connect failed: {e}"));
        let path0 = PathId::new(0);
        session.set_path_cost(path0, PathCost::Metered);
        let path1 = session
            .add_path(
                proxy_unmetered.proxy_addr(),
                None,
                PathCost::Unmetered,
                MultipathPathStatus::Available,
            )
            .await
            .unwrap_or_else(|e| panic!("add_path failed: {e}"));

        let _ = session.ping_path(path0);
        let _ = session.ping_path(path1);
        tokio::time::sleep(Duration::from_millis(120)).await;

        let p0_before = stream_tx(&session, path0);
        let p1_before = stream_tx(&session, path1);

        let directive = echo_on_stream(&session, StreamIntent::Background, b"bg-sync").await;
        assert_eq!(directive, PathDirective::Pin(path1));
        assert_eq!(stream_tx(&session, path0), p0_before);
        assert!(stream_tx(&session, path1) > p1_before);

        // Now mark BOTH paths metered and enforce strict metered guard.
        session.set_path_cost(path1, PathCost::Metered);
        session.set_scheduler(SchedulerPolicy::IntentAware(IntentSchedulerConfig {
            strict_metered_guard: true,
            ..IntentSchedulerConfig::default()
        }));
        let blocked = session.open_stream(StreamIntent::Background).await;
        assert!(matches!(
            blocked,
            Err(HodionError::NoPermittedPathForIntent(
                StreamIntent::Background
            ))
        ));

        session.close("done");
        client.close();
        server.close();
        drop(proxy_metered);
        drop(proxy_unmetered);
        let _ = server_task.await;
    };

    timeout(TEST_TIMEOUT, run)
        .await
        .unwrap_or_else(|_| panic!("test timed out"));
}

#[tokio::test]
async fn bulk_intent_aggregates_symmetric_paths_and_pins_asymmetric_paths() {
    let run = async {
        let server = MultipathNode::builder()
            .build()
            .unwrap_or_else(|e| panic!("server build: {e}"));
        let client = MultipathNode::builder()
            .build()
            .unwrap_or_else(|e| panic!("client build: {e}"));
        let server_peer = server.local_peer_id();
        let server_addr = server
            .local_addr()
            .unwrap_or_else(|e| panic!("server addr: {e}"));

        let proxy0 = ImpairmentProxy::start(
            server_addr,
            LinkProfile {
                base_latency: Duration::from_millis(10),
                ..LinkProfile::default()
            },
            301,
        )
        .await
        .unwrap_or_else(|e| panic!("proxy0 start: {e}"));
        let proxy1 = ImpairmentProxy::start(
            server_addr,
            LinkProfile {
                base_latency: Duration::from_millis(15),
                ..LinkProfile::default()
            },
            302,
        )
        .await
        .unwrap_or_else(|e| panic!("proxy1 start: {e}"));

        let server_task = spawn_echo_server(server.clone());

        let session = client
            .connect(server_peer, proxy0.proxy_addr())
            .await
            .unwrap_or_else(|e| panic!("connect failed: {e}"));
        let path0 = PathId::new(0);
        let path1 = session
            .add_path(
                proxy1.proxy_addr(),
                None,
                PathCost::Unmetered,
                MultipathPathStatus::Available,
            )
            .await
            .unwrap_or_else(|e| panic!("add_path failed: {e}"));

        let _ = session.ping_path(path0);
        let _ = session.ping_path(path1);
        tokio::time::sleep(Duration::from_millis(100)).await;

        let sym_directive = echo_on_stream(&session, StreamIntent::Bulk, b"bulk-symmetric").await;
        assert!(
            matches!(sym_directive, PathDirective::Aggregate(ref ids) if ids.len() == 2),
            "expected Aggregate of 2 symmetric paths, got {sym_directive:?}"
        );

        // Make path1 highly asymmetric (100ms one-way = ~200ms RTT vs ~20ms).
        proxy1.set_profile(LinkProfile {
            base_latency: Duration::from_millis(100),
            ..LinkProfile::default()
        });
        for _ in 0..12 {
            let _ = session.ping_path(path1);
            tokio::time::sleep(Duration::from_millis(220)).await;
            let p0 = session.path_stats(path0).and_then(|s| s.observed.srtt);
            let p1 = session.path_stats(path1).and_then(|s| s.observed.srtt);
            if matches!((p0, p1), (Some(fast), Some(slow)) if slow.as_secs_f64() > fast.as_secs_f64() * 2.5)
            {
                break;
            }
        }

        let asym_directive = echo_on_stream(&session, StreamIntent::Bulk, b"bulk-asymmetric").await;
        assert_eq!(asym_directive, PathDirective::Pin(path0));

        session.close("done");
        client.close();
        server.close();
        drop(proxy0);
        drop(proxy1);
        let _ = server_task.await;
    };

    timeout(TEST_TIMEOUT, run)
        .await
        .unwrap_or_else(|_| panic!("test timed out"));
}

#[tokio::test]
async fn redundant_delivery_survives_single_path_blackhole_and_deduplicates() {
    let run = async {
        let server = MultipathNode::builder()
            .build()
            .unwrap_or_else(|e| panic!("server build: {e}"));
        let client = MultipathNode::builder()
            .build()
            .unwrap_or_else(|e| panic!("client build: {e}"));
        let server_peer = server.local_peer_id();
        let server_addr = server
            .local_addr()
            .unwrap_or_else(|e| panic!("server addr: {e}"));

        let proxy0 = ImpairmentProxy::start(
            server_addr,
            LinkProfile {
                base_latency: Duration::from_millis(5),
                ..LinkProfile::default()
            },
            401,
        )
        .await
        .unwrap_or_else(|e| panic!("proxy0 start: {e}"));
        let proxy1 = ImpairmentProxy::start(
            server_addr,
            LinkProfile {
                base_latency: Duration::from_millis(15),
                ..LinkProfile::default()
            },
            402,
        )
        .await
        .unwrap_or_else(|e| panic!("proxy1 start: {e}"));

        let server_node = server.clone();
        let server_task = tokio::spawn(async move {
            let session = server_node
                .accept()
                .await
                .unwrap_or_else(|e| panic!("accept failed: {e}"))
                .unwrap_or_else(|| panic!("expected session"));
            let mut received = Vec::new();
            for _ in 0..3 {
                let msg = session
                    .recv_redundant(1024)
                    .await
                    .unwrap_or_else(|e| panic!("recv_redundant failed: {e}"));
                received.push(msg);
            }
            let _ = server_node.local_peer_id();
            received
        });

        let session = client
            .connect(server_peer, proxy0.proxy_addr())
            .await
            .unwrap_or_else(|e| panic!("connect failed: {e}"));
        let path0 = PathId::new(0);
        let path1 = session
            .add_path(
                proxy1.proxy_addr(),
                None,
                PathCost::Unmetered,
                MultipathPathStatus::Available,
            )
            .await
            .unwrap_or_else(|e| panic!("add_path failed: {e}"));

        let p0_before = stream_tx(&session, path0);
        let p1_before = stream_tx(&session, path1);

        let sent1 = session
            .send_redundant(b"crit-1")
            .await
            .unwrap_or_else(|e| panic!("send_redundant 1 failed: {e}"));
        assert_eq!(sent1.len(), 2);
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(stream_tx(&session, path0) > p0_before);
        assert!(stream_tx(&session, path1) > p1_before);

        let _ = session
            .send_redundant(b"crit-2")
            .await
            .unwrap_or_else(|e| panic!("send_redundant 2 failed: {e}"));
        tokio::time::sleep(Duration::from_millis(60)).await;

        // Blackhole path 0 completely; message 3 must still arrive over path 1.
        proxy0.set_blackhole(true);
        let _ = session
            .send_redundant(b"crit-3")
            .await
            .unwrap_or_else(|e| panic!("send_redundant 3 failed: {e}"));

        let received = server_task
            .await
            .unwrap_or_else(|e| panic!("server task join: {e}"));
        assert_eq!(
            received,
            vec![b"crit-1".to_vec(), b"crit-2".to_vec(), b"crit-3".to_vec()]
        );

        session.close("done");
        client.close();
        server.close();
        drop(proxy0);
        drop(proxy1);
    };

    timeout(TEST_TIMEOUT, run)
        .await
        .unwrap_or_else(|_| panic!("test timed out"));
}
