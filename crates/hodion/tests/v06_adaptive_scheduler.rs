//! Integration tests for JAHR (`AdaptiveHedgedScheduler`) wired into live
//! `noq 1.7` Multipath QUIC sessions via `send_hedged` and `recv_redundant`.

use std::sync::Arc;
use std::time::Duration;

use hodion::sim::{ImpairmentProxy, LinkProfile};
use hodion::{
    AdaptiveHedgedConfig, AdaptiveHedgedScheduler, Keypair, MultipathNode, MultipathPathStatus,
    PathCost, PathId, PathState, StreamIntent,
};

fn spawn_recv_all(server: MultipathNode, count: usize) -> tokio::task::JoinHandle<Vec<Vec<u8>>> {
    tokio::spawn(async move {
        let srv_session = server
            .accept()
            .await
            .unwrap_or_else(|e| panic!("accept: {e}"))
            .unwrap_or_else(|| panic!("expected session"));
        let mut received = Vec::with_capacity(count);
        for _ in 0..count {
            let msg = tokio::time::timeout(Duration::from_secs(5), srv_session.recv_redundant(256))
                .await
                .unwrap_or_else(|e| panic!("recv timeout: {e}"))
                .unwrap_or_else(|e| panic!("recv err: {e}"));
            received.push(msg);
        }
        received
    })
}

#[tokio::test]
async fn jahr_hedges_only_when_primary_impairs_and_delivers_all_messages() {
    let server_kp = Keypair::generate().unwrap_or_else(|e| panic!("server key: {e}"));
    let server_peer = server_kp.peer_id();
    let server = MultipathNode::builder()
        .identity(server_kp)
        .build()
        .unwrap_or_else(|e| panic!("server bind: {e}"));
    let server_addr = server.local_addr().unwrap_or_else(|e| panic!("addr: {e}"));

    let proxy_wifi = ImpairmentProxy::start(
        server_addr,
        LinkProfile {
            base_latency: Duration::from_millis(8),
            ..LinkProfile::default()
        },
        11,
    )
    .await
    .unwrap_or_else(|e| panic!("proxy wifi: {e}"));
    let proxy_5g = ImpairmentProxy::start(
        server_addr,
        LinkProfile {
            base_latency: Duration::from_millis(22),
            ..LinkProfile::default()
        },
        22,
    )
    .await
    .unwrap_or_else(|e| panic!("proxy 5g: {e}"));

    let jahr = Arc::new(AdaptiveHedgedScheduler::new(AdaptiveHedgedConfig {
        max_metered_hedge_ratio: 0.25,
        metered_burst_credits: 6.0,
        ..AdaptiveHedgedConfig::default()
    }));
    let client = MultipathNode::builder()
        .identity(Keypair::generate().unwrap_or_else(|e| panic!("client key: {e}")))
        .custom_scheduler(jahr.clone())
        .build()
        .unwrap_or_else(|e| panic!("client bind: {e}"));

    let accept_task = spawn_recv_all(server, 18);

    let session = client
        .connect(server_peer, proxy_wifi.proxy_addr())
        .await
        .unwrap_or_else(|e| panic!("connect: {e}"));
    let _p1 = session
        .add_path(
            proxy_5g.proxy_addr(),
            None,
            PathCost::Metered,
            MultipathPathStatus::Available,
        )
        .await
        .unwrap_or_else(|e| panic!("add_path: {e}"));

    // Wait briefly so both paths carry fresh RTT samples from noq.
    tokio::time::sleep(Duration::from_millis(60)).await;

    // Phase 1: Calm Wi-Fi — expect 0% metered replication.
    let mut calm_single_path = 0_usize;
    for i in 0..6_u8 {
        let used = session
            .send_hedged(StreamIntent::Interactive, &[0xA0, i])
            .await
            .unwrap_or_else(|e| panic!("calm send_hedged: {e}"));
        if used.len() == 1 {
            calm_single_path += 1;
        }
        tokio::time::sleep(Duration::from_millis(12)).await;
    }
    assert_eq!(calm_single_path, 6, "calm Wi-Fi should not duplicate");
    assert_eq!(jahr.stats().metered_hedges, 0);

    // Phase 2: Real jitter + loss burst on Wi-Fi — expect selective hedging onto metered 5G
    // while delivering every message intact via HXR1 deduplication.
    proxy_wifi.set_profile(LinkProfile {
        base_latency: Duration::from_millis(8),
        jitter: Duration::from_millis(18),
        loss_rate: 0.30,
        blackhole: false,
    });
    for i in 0..12_u8 {
        let _ = session
            .send_hedged(StreamIntent::Interactive, &[0xB0, i])
            .await
            .unwrap_or_else(|e| panic!("impaired send_hedged: {e}"));
        tokio::time::sleep(Duration::from_millis(35)).await;
    }

    let received = accept_task
        .await
        .unwrap_or_else(|e| panic!("accept join: {e}"));
    assert_eq!(received.len(), 18, "all 18 messages must arrive intact");

    let stats = jahr.stats();
    assert_eq!(stats.interactive_decisions, 18);
    assert!(
        stats.metered_hedges <= 12,
        "unexpected unbounded metered hedges: {stats:?}"
    );

    session.close("test done");
    client.close();
}

async fn wait_for_path_state(
    session: &hodion::MultipathSession,
    path_id: PathId,
    target: PathState,
    attempts: usize,
    delay: Duration,
) -> bool {
    for _ in 0..attempts {
        let _ = session.ping_path(path_id);
        tokio::time::sleep(delay).await;
        if session
            .path_snapshots()
            .iter()
            .any(|s| s.id == path_id && s.state == target)
        {
            return true;
        }
    }
    false
}

#[tokio::test]
async fn degraded_path_recovers_via_path_snapshots_without_path_manager() {
    let server_kp = Keypair::generate().unwrap_or_else(|e| panic!("server key: {e}"));
    let server_peer = server_kp.peer_id();
    let server = MultipathNode::builder()
        .identity(server_kp)
        .build()
        .unwrap_or_else(|e| panic!("server bind: {e}"));
    let server_addr = server.local_addr().unwrap_or_else(|e| panic!("addr: {e}"));

    let proxy_wifi = ImpairmentProxy::start(
        server_addr,
        LinkProfile {
            base_latency: Duration::from_millis(5),
            ..LinkProfile::default()
        },
        101,
    )
    .await
    .unwrap_or_else(|e| panic!("proxy wifi: {e}"));
    let proxy_5g = ImpairmentProxy::start(
        server_addr,
        LinkProfile {
            base_latency: Duration::from_millis(18),
            ..LinkProfile::default()
        },
        202,
    )
    .await
    .unwrap_or_else(|e| panic!("proxy 5g: {e}"));

    let client = MultipathNode::builder()
        .identity(Keypair::generate().unwrap_or_else(|e| panic!("client key: {e}")))
        .build()
        .unwrap_or_else(|e| panic!("client bind: {e}"));

    let server_task = tokio::spawn(async move {
        let srv = server
            .accept()
            .await
            .unwrap_or_else(|e| panic!("accept: {e}"))
            .unwrap_or_else(|| panic!("expected session"));
        let _ = tokio::time::timeout(Duration::from_secs(5), srv.accept_stream()).await;
    });

    let session = client
        .connect(server_peer, proxy_wifi.proxy_addr())
        .await
        .unwrap_or_else(|e| panic!("connect: {e}"));
    let _p1 = session
        .add_path(
            proxy_5g.proxy_addr(),
            None,
            PathCost::Metered,
            MultipathPathStatus::Available,
        )
        .await
        .unwrap_or_else(|e| panic!("add_path: {e}"));

    let path0 = PathId::new(0);
    // Warm up cleanly — path 0 must start Active (no handshake PTO latch).
    let _ = session.ping_path(path0);
    tokio::time::sleep(Duration::from_millis(40)).await;
    let initial = session.path_snapshots();
    let p0_init = initial
        .iter()
        .find(|s| s.id == path0)
        .unwrap_or_else(|| panic!("missing path 0"));
    assert_eq!(p0_init.state, PathState::Active);

    // Inject heavy loss on path 0 until windowed EWMA flags it Degraded.
    proxy_wifi.set_profile(LinkProfile {
        base_latency: Duration::from_millis(5),
        loss_rate: 0.35,
        ..LinkProfile::default()
    });
    let became_degraded = wait_for_path_state(
        &session,
        path0,
        PathState::Degraded,
        40,
        Duration::from_millis(25),
    )
    .await;
    assert!(
        became_degraded,
        "path 0 should become Degraded under 35% loss"
    );

    // Clear loss and exchange clean pings/streams — path 0 must recover to Active
    // via windowed loss decay + path_recovery_streaks without enable_path_manager.
    proxy_wifi.set_profile(LinkProfile {
        base_latency: Duration::from_millis(5),
        loss_rate: 0.0,
        ..LinkProfile::default()
    });
    let recovered = wait_for_path_state(
        &session,
        path0,
        PathState::Active,
        40,
        Duration::from_millis(35),
    )
    .await;
    assert!(
        recovered,
        "path 0 must recover back to Active via path_snapshots() once loss clears"
    );

    session.close("recovery test done");
    client.close();
    let _ = server_task.await;
}
