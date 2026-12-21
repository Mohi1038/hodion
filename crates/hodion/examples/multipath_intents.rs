//! Phase 4 example: demonstrates concurrent Multipath QUIC (`noq`) with
//! intent-driven scheduling across two simulated loopback paths:
//! - Path 0: fast (5 ms one-way), `Metered`
//! - Path 1: slower (30 ms one-way), `Unmetered`
//!
//! Shows:
//! 1. `StreamIntent::Interactive` pinned to the fastest path (Path 0).
//! 2. `StreamIntent::Background` kept strictly off the metered path (Path 1).
//! 3. `send_redundant` / `recv_redundant` replicating across both paths and
//!    deduplicating arrivals cleanly.

use std::time::Duration;

use hodion::sim::{ImpairmentProxy, LinkProfile};
use hodion::{
    HodionError, MultipathNode, MultipathPathStatus, MultipathSession, PathCost, PathId,
    StreamIntent,
};
use tracing_subscriber::EnvFilter;

fn stream_tx(session: &MultipathSession, id: PathId) -> u64 {
    session.path_stats(id).map_or(0, |s| s.stream_frames_tx)
}

#[tokio::main]
#[allow(clippy::too_many_lines)]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let server = MultipathNode::builder().build()?;
    let client = MultipathNode::builder().build()?;
    let server_peer = server.local_peer_id();
    let server_addr = server.local_addr()?;

    let proxy_metered = ImpairmentProxy::start(
        server_addr,
        LinkProfile {
            base_latency: Duration::from_millis(5),
            ..LinkProfile::default()
        },
        11,
    )
    .await?;
    let proxy_unmetered = ImpairmentProxy::start(
        server_addr,
        LinkProfile {
            base_latency: Duration::from_millis(30),
            ..LinkProfile::default()
        },
        22,
    )
    .await?;

    let server_task = tokio::spawn(async move {
        let Some(session) = server.accept().await? else {
            return Ok::<(), HodionError>(());
        };
        for _ in 0..2 {
            let mut stream = session.accept_stream().await?;
            let data = stream.read_to_end(1024).await?;
            stream.write_all(&data).await?;
            stream.finish()?;
        }
        let redundant = session.recv_redundant(1024).await?;
        println!(
            "server received deduplicated redundant payload: {}",
            String::from_utf8_lossy(&redundant)
        );
        server.close();
        Ok(())
    });

    let session = client
        .connect(server_peer, proxy_metered.proxy_addr())
        .await?;
    let path0 = PathId::new(0);
    session.set_path_cost(path0, PathCost::Metered);
    let path1 = session
        .add_path(
            proxy_unmetered.proxy_addr(),
            None,
            PathCost::Unmetered,
            MultipathPathStatus::Available,
        )
        .await?;

    let _ = session.ping_path(path0);
    let _ = session.ping_path(path1);
    tokio::time::sleep(Duration::from_millis(120)).await;

    // 1. Interactive -> fast Path 0.
    let (p0_a, p1_a) = (stream_tx(&session, path0), stream_tx(&session, path1));
    let mut s_int = session.open_stream(StreamIntent::Interactive).await?;
    let d_int = s_int.scheduled_directive().cloned();
    s_int.write_all(b"telemetry").await?;
    s_int.finish()?;
    let _ = s_int.read_to_end(1024).await?;
    println!(
        "Interactive -> {d_int:?} (tx delta: path0=+{}, path1=+{})",
        stream_tx(&session, path0) - p0_a,
        stream_tx(&session, path1) - p1_a,
    );

    // 2. Background -> unmetered Path 1.
    let (p0_b, p1_b) = (stream_tx(&session, path0), stream_tx(&session, path1));
    let mut s_bg = session.open_stream(StreamIntent::Background).await?;
    let d_bg = s_bg.scheduled_directive().cloned();
    s_bg.write_all(b"background-sync").await?;
    s_bg.finish()?;
    let _ = s_bg.read_to_end(1024).await?;
    println!(
        "Background  -> {d_bg:?} (tx delta: path0=+{}, path1=+{})",
        stream_tx(&session, path0) - p0_b,
        stream_tx(&session, path1) - p1_b,
    );

    // 3. Redundant -> replicates across healthy Active paths (may narrow to
    //    one path if transient handshake loss marked a path Degraded).
    for snap in session.path_snapshots() {
        println!(
            "path {} state={} cost={:?} srtt={:?} loss={:.1}%",
            snap.id,
            snap.state,
            snap.cost,
            snap.observed.srtt,
            snap.observed.loss_rate * 100.0,
        );
    }
    let (p0_c, p1_c) = (stream_tx(&session, path0), stream_tx(&session, path1));
    let targets = session.send_redundant(b"emergency-stop").await?;
    tokio::time::sleep(Duration::from_millis(100)).await;
    println!(
        "Redundant   -> {targets:?} (tx delta: path0=+{}, path1=+{})",
        stream_tx(&session, path0) - p0_c,
        stream_tx(&session, path1) - p1_c,
    );

    server_task.await??;
    session.close("multipath example complete");
    client.close();
    drop(proxy_metered);
    drop(proxy_unmetered);
    Ok(())
}
