//! Reproducible Phase 5 workload benchmark runner comparing single-path `quinn`
//! (`Node`) and concurrent Multipath QUIC `noq` (`MultipathNode`) across
//! equivalent workloads.
//!
//! Run with:
//! `cargo run --release -p hodion --example bench_suite`
//!
//! All impaired/multi-path scenarios here use **simulated** loopback UDP
//! proxies (`hodion::sim::ImpairmentProxy`), NOT kernel `netns`/`tc netem` or
//! physical multi-NIC hardware.

use core::future::Future;
use core::pin::Pin;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use hodion::sim::{ImpairmentProxy, LinkProfile};
use hodion::{
    CandidateEndpoint, EndpointFilterPolicy, EndpointSource, InterfaceKind, MultipathNode,
    MultipathPathStatus, Node, PathCost, PathId, PeerId, PeerLocator, QuicConfig, RecoveryPolicy,
    SessionEvent, SessionState, StreamIntent, discover_interfaces,
};

const BULK_BYTES: usize = 4 * 1024 * 1024;
const ASYM_BYTES: usize = 256 * 1024;

struct DynamicLocator(RwLock<Vec<CandidateEndpoint>>);

impl DynamicLocator {
    fn new(addr: SocketAddr) -> Self {
        Self(RwLock::new(vec![CandidateEndpoint::new(
            addr,
            EndpointSource::Static,
        )]))
    }

    fn set(&self, addr: SocketAddr) {
        if let Ok(mut g) = self.0.write() {
            *g = vec![CandidateEndpoint::new(addr, EndpointSource::Static)];
        }
    }
}

impl PeerLocator for DynamicLocator {
    fn resolve<'a>(
        &'a self,
        _peer_id: &'a PeerId,
    ) -> Pin<Box<dyn Future<Output = Vec<CandidateEndpoint>> + Send + 'a>> {
        let out = self.0.read().map_or_else(|_| Vec::new(), |g| g.clone());
        Box::pin(async move { out })
    }
}

fn percentile(sorted: &[Duration], pct: f64) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    let idx = (((sorted.len() - 1) as f64) * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn fmt_ms(d: Duration) -> String {
    format!("{:.2} ms", d.as_secs_f64() * 1_000.0)
}

#[allow(clippy::cast_precision_loss)]
fn mib_per_sec(bytes: usize, elapsed: Duration) -> f64 {
    let mib = bytes as f64 / (1024.0 * 1024.0);
    mib / elapsed.as_secs_f64().max(1e-9)
}

#[allow(clippy::similar_names)]
async fn bench_handshake() -> Result<(), Box<dyn std::error::Error>> {
    let server_sp = Node::builder().build()?;
    let client_sp = Node::builder().build()?;
    let sp_peer = server_sp.local_peer_id();
    let sp_addr = server_sp.local_addr()?;
    let sp_accept = {
        let s = server_sp.clone();
        tokio::spawn(async move {
            while let Ok(Some(sess)) = s.accept().await {
                let _ = sess;
            }
        })
    };
    let mut sp_times = Vec::with_capacity(20);
    for _ in 0..20 {
        let t0 = Instant::now();
        let sess = client_sp.connect(sp_peer, sp_addr).await?;
        sp_times.push(t0.elapsed());
        sess.close("bench");
    }
    sp_times.sort();
    client_sp.close();
    server_sp.close();
    let _ = sp_accept.await;

    let server_mp = MultipathNode::builder().build()?;
    let client_mp = MultipathNode::builder().build()?;
    let mp_peer = server_mp.local_peer_id();
    let mp_addr = server_mp.local_addr()?;
    let mp_accept = {
        let s = server_mp.clone();
        tokio::spawn(async move {
            while let Ok(Some(sess)) = s.accept().await {
                let _ = sess;
            }
        })
    };
    let mut mp_times = Vec::with_capacity(20);
    for _ in 0..20 {
        let t0 = Instant::now();
        let sess = client_mp.connect(mp_peer, mp_addr).await?;
        mp_times.push(t0.elapsed());
        sess.close("bench");
    }
    mp_times.sort();
    client_mp.close();
    server_mp.close();
    let _ = mp_accept.await;

    println!(
        "| Handshake (single-path `quinn`, 20 runs) | {} | {} | {} |",
        fmt_ms(percentile(&sp_times, 0.50)),
        fmt_ms(percentile(&sp_times, 0.95)),
        fmt_ms(percentile(&sp_times, 0.99)),
    );
    println!(
        "| Handshake (multipath `noq`, 20 runs) | {} | {} | {} |",
        fmt_ms(percentile(&mp_times, 0.50)),
        fmt_ms(percentile(&mp_times, 0.95)),
        fmt_ms(percentile(&mp_times, 0.99)),
    );
    Ok(())
}

#[allow(clippy::similar_names, clippy::too_many_lines)]
async fn bench_bulk_throughput() -> Result<(), Box<dyn std::error::Error>> {
    let payload = vec![0x5a_u8; BULK_BYTES];

    // 1. Single-path quinn direct loopback.
    let s_sp = Node::builder().build()?;
    let c_sp = Node::builder().build()?;
    let sp_task = {
        let s = s_sp.clone();
        tokio::spawn(async move {
            if let Ok(Some(sess)) = s.accept().await {
                while let Ok(mut stream) = sess.accept_stream().await {
                    let _ = stream.read_to_end(BULK_BYTES + 1024).await;
                    let _ = stream.finish();
                }
            }
        })
    };
    let sess_sp = c_sp
        .connect(s_sp.local_peer_id(), s_sp.local_addr()?)
        .await?;
    let mut sp_rates = Vec::with_capacity(3);
    for _ in 0..3 {
        let t0 = Instant::now();
        let mut st = sess_sp.open_stream(StreamIntent::Bulk).await?;
        st.write_all(&payload).await?;
        st.finish()?;
        let _ = st.read_to_end(16).await;
        sp_rates.push(mib_per_sec(BULK_BYTES, t0.elapsed()));
    }
    sp_rates.sort_by(f64::total_cmp);
    sess_sp.close("done");
    c_sp.close();
    s_sp.close();
    let _ = sp_task.await;

    // 2. Multipath noq direct loopback.
    let s_mp = MultipathNode::builder().build()?;
    let c_mp = MultipathNode::builder().build()?;
    let mp_task = {
        let s = s_mp.clone();
        tokio::spawn(async move {
            if let Ok(Some(sess)) = s.accept().await {
                while let Ok(mut stream) = sess.accept_stream().await {
                    let _ = stream.read_to_end(BULK_BYTES + 1024).await;
                    let _ = stream.finish();
                }
            }
        })
    };
    let sess_mp = c_mp
        .connect(s_mp.local_peer_id(), s_mp.local_addr()?)
        .await?;
    let mut mp_rates = Vec::with_capacity(3);
    for _ in 0..3 {
        let t0 = Instant::now();
        let mut st = sess_mp.open_stream(StreamIntent::Bulk).await?;
        st.write_all(&payload).await?;
        st.finish()?;
        let _ = st.read_to_end(16).await;
        mp_rates.push(mib_per_sec(BULK_BYTES, t0.elapsed()));
    }
    mp_rates.sort_by(f64::total_cmp);
    sess_mp.close("done");
    c_mp.close();
    s_mp.close();
    let _ = mp_task.await;

    // 3. Asymmetric 256 KiB: IntentAware Bulk (pins fast 10ms) vs forced slow 80ms path.
    let s_asym = MultipathNode::builder().build()?;
    let c_asym = MultipathNode::builder().build()?;
    let asym_task = {
        let s = s_asym.clone();
        tokio::spawn(async move {
            if let Ok(Some(sess)) = s.accept().await {
                while let Ok(mut stream) = sess.accept_stream().await {
                    let _ = stream.read_to_end(ASYM_BYTES + 1024).await;
                    let _ = stream.finish();
                }
            }
        })
    };
    let p_fast = ImpairmentProxy::start(
        s_asym.local_addr()?,
        LinkProfile {
            base_latency: Duration::from_millis(10),
            ..LinkProfile::default()
        },
        71,
    )
    .await?;
    let p_slow = ImpairmentProxy::start(
        s_asym.local_addr()?,
        LinkProfile {
            base_latency: Duration::from_millis(80),
            ..LinkProfile::default()
        },
        72,
    )
    .await?;
    let sess_a = c_asym
        .connect(s_asym.local_peer_id(), p_fast.proxy_addr())
        .await?;
    let path1 = sess_a
        .add_path(
            p_slow.proxy_addr(),
            None,
            PathCost::Unmetered,
            MultipathPathStatus::Available,
        )
        .await?;
    for _ in 0..3 {
        let _ = sess_a.ping_path(PathId::new(0));
        let _ = sess_a.ping_path(path1);
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
    let asym_payload = vec![0x3c_u8; ASYM_BYTES];
    let t_gate = Instant::now();
    let mut sg = sess_a.open_stream(StreamIntent::Bulk).await?;
    sg.write_all(&asym_payload).await?;
    sg.finish()?;
    let _ = sg.read_to_end(16).await;
    let gate_elapsed = t_gate.elapsed();
    let gate_dir = sg.scheduled_directive().cloned();

    sess_a.close("done");
    c_asym.close();
    s_asym.close();
    drop(p_fast);
    drop(p_slow);
    let _ = asym_task.await;

    println!();
    println!("### Bulk Throughput (4 MiB payload, median of 3 trials, direct loopback)");
    println!();
    println!("| Backend | Median Throughput |");
    println!("| :--- | ---: |");
    println!(
        "| Single-path `quinn` (`Node`) | {:.1} MiB/s |",
        sp_rates[1]
    );
    println!(
        "| Multipath `noq` (`MultipathNode`, 1 path) | {:.1} MiB/s |",
        mp_rates[1]
    );
    println!(
        "| Asymmetric 256 KiB (`10ms` + `80ms`, `IntentAware Bulk` → `{gate_dir:?}`) | {} ({:.1} MiB/s) |",
        fmt_ms(gate_elapsed),
        mib_per_sec(ASYM_BYTES, gate_elapsed),
    );
    Ok(())
}

#[allow(clippy::similar_names, clippy::too_many_lines)]
async fn bench_lossy_tail_latency() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Single-path quinn over 25ms one-way + 15% loss.
    let s_sp = Node::builder().build()?;
    let c_sp = Node::builder().build()?;
    let proxy_loss = ImpairmentProxy::start(
        s_sp.local_addr()?,
        LinkProfile {
            base_latency: Duration::from_millis(25),
            loss_rate: 0.15,
            ..LinkProfile::default()
        },
        303,
    )
    .await?;
    let sp_task = {
        let s = s_sp.clone();
        tokio::spawn(async move {
            if let Ok(Some(sess)) = s.accept().await {
                while let Ok(mut st) = sess.accept_stream().await {
                    let Ok(d) = st.read_to_end(1024).await else {
                        break;
                    };
                    if st.write_all(&d).await.is_err() || st.finish().is_err() {
                        break;
                    }
                }
            }
        })
    };
    let sess_sp = c_sp
        .connect(s_sp.local_peer_id(), proxy_loss.proxy_addr())
        .await?;
    let mut sp_rtts = Vec::with_capacity(20);
    for _ in 0..20 {
        let t0 = Instant::now();
        let mut st = sess_sp.open_stream(StreamIntent::Interactive).await?;
        st.write_all(b"rpc").await?;
        st.finish()?;
        let _ = st.read_to_end(64).await?;
        sp_rtts.push(t0.elapsed());
    }
    sp_rtts.sort();
    sess_sp.close("done");
    c_sp.close();
    s_sp.close();
    drop(proxy_loss);
    let _ = sp_task.await;

    // 2. Multipath Redundant over (25ms + 15% loss) + (20ms + 0% loss).
    let s_mp = MultipathNode::builder().build()?;
    let c_mp = MultipathNode::builder().build()?;
    let p_lossy = ImpairmentProxy::start(
        s_mp.local_addr()?,
        LinkProfile {
            base_latency: Duration::from_millis(25),
            loss_rate: 0.15,
            ..LinkProfile::default()
        },
        404,
    )
    .await?;
    let p_clean = ImpairmentProxy::start(
        s_mp.local_addr()?,
        LinkProfile {
            base_latency: Duration::from_millis(20),
            loss_rate: 0.0,
            ..LinkProfile::default()
        },
        405,
    )
    .await?;
    let (ack_tx, mut ack_rx) = tokio::sync::mpsc::channel::<()>(32);
    let mp_task = {
        let s = s_mp.clone();
        tokio::spawn(async move {
            if let Ok(Some(sess)) = s.accept().await {
                for _ in 0..20 {
                    if sess.recv_redundant(64).await.is_err() {
                        break;
                    }
                    let _ = ack_tx.send(()).await;
                }
            }
        })
    };
    let sess_mp = c_mp
        .connect(s_mp.local_peer_id(), p_lossy.proxy_addr())
        .await?;
    let _ = sess_mp
        .add_path(
            p_clean.proxy_addr(),
            None,
            PathCost::Unmetered,
            MultipathPathStatus::Available,
        )
        .await?;
    let mut mp_rtts = Vec::with_capacity(20);
    for _ in 0..20 {
        let t0 = Instant::now();
        let _ = sess_mp.send_redundant(b"rpc").await?;
        let _ = ack_rx.recv().await;
        mp_rtts.push(t0.elapsed());
    }
    mp_rtts.sort();
    sess_mp.close("done");
    c_mp.close();
    s_mp.close();
    drop(p_lossy);
    drop(p_clean);
    let _ = mp_task.await;

    println!();
    println!("### Lossy Tail Latency (20 messages, simulated UDP proxy)");
    println!();
    println!("| Workload | p50 | p95 | p99 |");
    println!("| :--- | ---: | ---: | ---: |");
    println!(
        "| Single-path `quinn` echo (25ms one-way, 15% loss) | {} | {} | {} |",
        fmt_ms(percentile(&sp_rtts, 0.50)),
        fmt_ms(percentile(&sp_rtts, 0.95)),
        fmt_ms(percentile(&sp_rtts, 0.99)),
    );
    println!(
        "| Multipath `Redundant` one-way (25ms/15% + 20ms/0%) | {} | {} | {} |",
        fmt_ms(percentile(&mp_rtts, 0.50)),
        fmt_ms(percentile(&mp_rtts, 0.95)),
        fmt_ms(percentile(&mp_rtts, 0.99)),
    );
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn bench_migration_and_recovery() -> Result<(), Box<dyn std::error::Error>> {
    let interfaces = discover_interfaces()?;
    let lo = interfaces
        .into_iter()
        .find(|i| i.kind == InterfaceKind::Loopback && i.index.is_some())
        .ok_or("no loopback interface with index")?;
    let bind = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));

    let server = Node::builder().bind_interface(lo.clone(), bind).build()?;
    let client = Node::builder().bind_interface(lo.clone(), bind).build()?;
    let server_task = {
        let s = server.clone();
        tokio::spawn(async move {
            if let Ok(Some(sess)) = s.accept().await
                && let Ok(mut st) = sess.accept_stream().await
            {
                let mut buf = [0_u8; 32];
                while let Ok(Some(n)) = st.read(&mut buf).await {
                    if st.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        })
    };
    let sess = client
        .connect(server.local_peer_id(), server.local_addr()?)
        .await?;
    let mut st = sess.open_stream(StreamIntent::Interactive).await?;
    let mut buf = [0_u8; 32];
    st.write_all(b"warm").await?;
    let _ = st.read(&mut buf).await?;

    let mut mig_times = Vec::with_capacity(5);
    for _ in 0..5 {
        let t0 = Instant::now();
        let _ = client.migrate_session_to_interface(&sess, &lo, bind)?;
        st.write_all(b"migrated").await?;
        let _ = st.read(&mut buf).await?;
        mig_times.push(t0.elapsed());
    }
    mig_times.sort();
    sess.close("done");
    client.close();
    server.close();
    let _ = server_task.await;

    // Outage recovery (3 trials, 300ms idle timeout).
    let mut rec_times = Vec::with_capacity(3);
    for seed in 0..3_u64 {
        let fast_cfg = QuicConfig {
            max_idle_timeout: Duration::from_millis(300),
            keep_alive_interval: Some(Duration::from_millis(80)),
            ..QuicConfig::default()
        };
        let s = Node::builder().transport_config(fast_cfg.clone()).build()?;
        let c = Node::builder().transport_config(fast_cfg).build()?;
        let s_addr = s.local_addr()?;
        let s_peer = s.local_peer_id();
        let proxy = ImpairmentProxy::start(s_addr, LinkProfile::default(), 900 + seed).await?;
        let s_task = {
            let s_clone = s.clone();
            tokio::spawn(async move { while let Ok(Some(_)) = s_clone.accept().await {} })
        };
        let loc = Arc::new(DynamicLocator::new(proxy.proxy_addr()));
        let rec_sess = c
            .connect_peer_with_recovery(
                s_peer,
                loc.clone(),
                EndpointFilterPolicy::local_testing(),
                RecoveryPolicy {
                    enabled: true,
                    max_attempts: 4,
                    initial_backoff: Duration::from_millis(50),
                    max_backoff: Duration::from_millis(100),
                    total_timeout: Duration::from_secs(5),
                },
            )
            .await?;
        let mut events = rec_sess.subscribe_events();
        let t0 = Instant::now();
        proxy.set_blackhole(true);
        loc.set(s_addr);
        while let Ok(ev) = events.recv().await {
            if matches!(
                ev,
                SessionEvent::StateChanged {
                    from: SessionState::Recovering,
                    to: SessionState::Active
                }
            ) {
                rec_times.push(t0.elapsed());
                break;
            }
        }
        rec_sess.close("done");
        c.close();
        s.close();
        drop(proxy);
        let _ = s_task.await;
    }
    rec_times.sort();

    println!();
    println!("### Migration & Outage Recovery");
    println!();
    println!("| Operation | p50 | max |");
    println!("| :--- | ---: | ---: |");
    println!(
        "| Live RFC 9000 `lo0` rebind + open-stream echo (5 runs) | {} | {} |",
        fmt_ms(percentile(&mig_times, 0.50)),
        fmt_ms(percentile(&mig_times, 1.0)),
    );
    println!(
        "| Simulated blackhole recovery (`300ms` idle timeout, 3 runs) | {} | {} |",
        fmt_ms(percentile(&rec_times, 0.50)),
        fmt_ms(percentile(&rec_times, 1.0)),
    );
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("# HODION Phase 5 Workload Benchmark Output");
    println!();
    println!(
        "- OS / Arch: `{}` / `{}`",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    println!(
        "- Build profile: `{}`",
        if cfg!(debug_assertions) {
            "debug (unoptimized)"
        } else {
            "release"
        }
    );
    println!(
        "- Network harness: **Simulated loopback UDP proxy** (not kernel `netns`/`tc netem` or physical multi-NIC hardware)"
    );
    println!();
    println!("### Connection Establishment (Handshake Latency)");
    println!();
    println!("| Workload | p50 | p95 | p99 |");
    println!("| :--- | ---: | ---: | ---: |");
    bench_handshake().await?;
    bench_bulk_throughput().await?;
    bench_lossy_tail_latency().await?;
    bench_migration_and_recovery().await?;
    Ok(())
}
