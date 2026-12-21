//! End-to-end Linux `ip netns` + dual-`veth` + `tc netem` validation runner.
//!
//! Invoked by `scripts/run_netns_validation.sh` inside isolated `hodion-a` and
//! `hodion-b` network namespaces. Exercises real Linux kernel routing,
//! `SO_BINDTODEVICE`, `tc netem` delay/loss/asymmetry, and `ip link set down`.

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hodion::{
    EndpointFilterPolicy, Keypair, MultipathConfig, MultipathNode, MultipathPathStatus, Node,
    PathCost, PathHealthConfig, PathId, PathManagerConfig, PeerId, ProbePolicy, QuicConfig,
    RecoveryPolicy, SessionEvent, SessionState, StaticPeerLocator, StreamIntent,
    bind_udp_to_interface, discover_interfaces, load_or_generate_keypair,
};

const TS_PREFIX: &[u8; 4] = b"TS8:";
const DONE_MARKER: &[u8] = b"DONE";
const SYMMETRIC_PAYLOAD_BYTES: usize = 2 * 1024 * 1024;
const ASYMMETRIC_PAYLOAD_BYTES: usize = 512 * 1024;
const LOSSY_MSG_COUNT: usize = 20;
const LOSSY_MSG_SPACING: Duration = Duration::from_millis(25);
const MAX_ECHO_BYTES: usize = 4 * 1024 * 1024;

type DynErr = Box<dyn std::error::Error>;

fn arg_value(args: &[String], flag: &str) -> Result<String, DynErr> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
        .ok_or_else(|| format!("missing required flag {flag}").into())
}

fn epoch_micros() -> u64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO);
    u64::try_from(dur.as_micros()).unwrap_or(u64::MAX)
}

fn encode_ts_frame() -> [u8; 12] {
    let mut buf = [0_u8; 12];
    buf[..4].copy_from_slice(TS_PREFIX);
    buf[4..].copy_from_slice(&epoch_micros().to_be_bytes());
    buf
}

fn decode_one_way_us(payload: &[u8]) -> Option<u64> {
    if payload.len() != 12 || &payload[..4] != TS_PREFIX {
        return None;
    }
    let bytes: [u8; 8] = payload[4..12].try_into().ok()?;
    let sent_us = u64::from_be_bytes(bytes);
    Some(epoch_micros().saturating_sub(sent_us))
}

fn percentile_us(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (sorted.len() - 1) * pct / 100;
    sorted[idx]
}

fn us_to_ms(us: u64) -> f64 {
    Duration::from_micros(us).as_secs_f64() * 1000.0
}

fn format_latency_summary(label: &str, mut samples_us: Vec<u64>) -> String {
    samples_us.sort_unstable();
    let p50_ms = us_to_ms(percentile_us(&samples_us, 50));
    let p95_ms = us_to_ms(percentile_us(&samples_us, 95));
    let p99_ms = us_to_ms(percentile_us(&samples_us, 99));
    let tail_ratio = if p50_ms > 0.0 { p99_ms / p50_ms } else { 0.0 };
    format!(
        "{label}: count={} p50={p50_ms:.2}ms p95={p95_ms:.2}ms p99={p99_ms:.2}ms tail_ratio={tail_ratio:.2}x",
        samples_us.len()
    )
}

fn fast_quic_config() -> QuicConfig {
    QuicConfig {
        max_idle_timeout: Duration::from_millis(600),
        keep_alive_interval: Some(Duration::from_millis(150)),
        ..QuicConfig::default()
    }
}

fn server_mp_config() -> MultipathConfig {
    MultipathConfig {
        max_idle_timeout: Duration::from_secs(5),
        keep_alive_interval: Some(Duration::from_millis(150)),
        ..MultipathConfig::default()
    }
}

fn print_path_snapshots(label: &str, session: &hodion::MultipathSession) {
    println!("  path snapshots ({label}):");
    for snap in session.path_snapshots() {
        println!(
            "    {} state={:?} cost={:?} srtt={:?} tx_pkts={} lost_pkts={} loss={:.3}",
            snap.id,
            snap.state,
            snap.cost,
            snap.observed.srtt,
            snap.observed.packets_sent,
            snap.observed.packets_lost,
            snap.observed.loss_rate
        );
    }
}

fn spawn_single_echo_loop(node: Node) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Ok(Some(session)) = node.accept().await {
            tokio::spawn(async move {
                while let Ok(mut stream) = session.accept_stream().await {
                    let Ok(data) = stream.read_to_end(MAX_ECHO_BYTES).await else {
                        break;
                    };
                    let reply =
                        decode_one_way_us(&data).map_or(data, |us| us.to_be_bytes().to_vec());
                    if stream.write_all(&reply).await.is_err() || stream.finish().is_err() {
                        break;
                    }
                }
            });
        }
    })
}

fn spawn_mp_echo_loop(node: MultipathNode) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Ok(Some(session)) = node.accept().await {
            tokio::spawn(async move {
                while let Ok(mut stream) = session.accept_stream().await {
                    let Ok(data) = stream.read_to_end(MAX_ECHO_BYTES).await else {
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

fn spawn_redundant_sink_loop(node: MultipathNode) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Ok(Some(session)) = node.accept().await {
            tokio::spawn(async move {
                let mut samples = Vec::new();
                while let Ok(payload) = session.recv_redundant(4096).await {
                    if payload == DONE_MARKER {
                        let summary =
                            format_latency_summary("SERVER_REDUNDANT_ONE_WAY", samples.clone());
                        println!("{summary}");
                        let _ = std::io::stdout().flush();
                        samples.clear();
                    } else if let Some(us) = decode_one_way_us(&payload) {
                        samples.push(us);
                    }
                }
            });
        }
    })
}

async fn run_server(args: &[String]) -> Result<(), DynErr> {
    let single_bind: SocketAddr = arg_value(args, "--single-bind")?.parse()?;
    let mp_bind: SocketAddr = arg_value(args, "--mp-bind")?.parse()?;
    let redundant_bind: SocketAddr = arg_value(args, "--redundant-bind")?.parse()?;
    let key_file = PathBuf::from(arg_value(args, "--key-file")?);

    let kp = load_or_generate_keypair(&key_file)?;
    let peer_id = kp.peer_id();

    let single = Node::builder()
        .identity(kp.clone())
        .bind_addr(single_bind)
        .transport_config(fast_quic_config())
        .build()?;
    let mp = MultipathNode::builder()
        .identity(kp.clone())
        .bind_addr(mp_bind)
        .multipath_config(server_mp_config())
        .build()?;
    let redundant = MultipathNode::builder()
        .identity(kp)
        .bind_addr(redundant_bind)
        .multipath_config(server_mp_config())
        .build()?;

    println!("PEER_ID={}", peer_id.to_hex());
    println!("SINGLE_LISTEN={}", single.local_addr()?);
    println!("MP_LISTEN={}", mp.local_addr()?);
    println!("REDUNDANT_LISTEN={}", redundant.local_addr()?);
    let _ = std::io::stdout().flush();

    let t1 = spawn_single_echo_loop(single);
    let t2 = spawn_mp_echo_loop(mp);
    let t3 = spawn_redundant_sink_loop(redundant);
    let _ = tokio::join!(t1, t2, t3);
    Ok(())
}

fn run_nic_check() -> Result<(), DynErr> {
    println!("=== Linux netns NIC Discovery & SO_BINDTODEVICE Check ===");
    let interfaces = discover_interfaces()?;
    for iface in &interfaces {
        println!(
            "  {:<10} idx={:?} kind={:?} cost={:?} state={:?} addrs={:?}",
            iface.name, iface.index, iface.kind, iface.cost, iface.state, iface.addrs
        );
    }

    for expected in ["veth-a0", "veth-a1"] {
        let iface = interfaces
            .iter()
            .find(|i| i.name == expected)
            .ok_or_else(|| format!("missing expected interface {expected}"))?;
        let ipv4 = iface
            .addrs
            .iter()
            .find_map(|addr| match addr {
                IpAddr::V4(ip) => Some(*ip),
                IpAddr::V6(_) => None,
            })
            .ok_or_else(|| format!("no IPv4 address on {expected}"))?;
        let sock = bind_udp_to_interface(iface, SocketAddr::from((ipv4, 0)))?;
        println!(
            "  [OK] SO_BINDTODEVICE {expected} bound={}",
            sock.local_addr()?
        );
    }
    Ok(())
}

async fn warm_up_dual_paths(session: &hodion::MultipathSession) -> Result<(), DynErr> {
    for idx in 0..3 {
        let mut st = session.open_stream(StreamIntent::Interactive).await?;
        let msg = format!("warmup-{idx}");
        st.write_all(msg.as_bytes()).await?;
        st.finish()?;
        let _ = st.read_to_end(1024).await?;
    }
    let _ = session.ping_path(PathId::new(0));
    let _ = session.ping_path(PathId::new(1));
    tokio::time::sleep(Duration::from_millis(250)).await;
    Ok(())
}

async fn run_bulk_profile(args: &[String], mode: &str, payload_len: usize) -> Result<(), DynErr> {
    let peer: PeerId = arg_value(args, "--peer")?.parse()?;
    let path0: SocketAddr = arg_value(args, "--path0")?.parse()?;
    let path1: SocketAddr = arg_value(args, "--path1")?.parse()?;
    let local1: Ipv4Addr = arg_value(args, "--local1")?.parse()?;

    println!("\n=== Linux tc netem Profile: {mode} ===");
    let client = MultipathNode::builder()
        .identity(Keypair::generate()?)
        .bind_addr(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
        .multipath_config(server_mp_config())
        .build()?;
    let session = client.connect(peer, path0).await?;
    let _p1 = session
        .add_path(
            path1,
            Some(IpAddr::V4(local1)),
            PathCost::Unmetered,
            MultipathPathStatus::Available,
        )
        .await?;

    warm_up_dual_paths(&session).await?;
    print_path_snapshots(mode, &session);

    let interactive = session.open_stream(StreamIntent::Interactive).await?;
    println!(
        "  Interactive directive: {:?}",
        interactive.scheduled_directive()
    );
    drop(interactive);

    let mut bulk = session.open_stream(StreamIntent::Bulk).await?;
    println!("  Bulk directive:        {:?}", bulk.scheduled_directive());
    let payload = vec![0x5a_u8; payload_len];
    let started = Instant::now();
    bulk.write_all(&payload).await?;
    bulk.finish()?;
    let echoed = bulk.read_to_end(MAX_ECHO_BYTES).await?;
    let elapsed = started.elapsed();
    if echoed.len() != payload.len() {
        return Err(format!(
            "bulk echo length mismatch: got {} expected {}",
            echoed.len(),
            payload.len()
        )
        .into());
    }
    let mib_total = f64::from(u32::try_from(payload.len()).unwrap_or(u32::MAX)) / (1024.0 * 1024.0);
    let mib_per_sec = mib_total / elapsed.as_secs_f64();
    println!(
        "  [OK] {mode} echo {mib_total:.2} MiB in {:.2} ms ({mib_per_sec:.2} MiB/s)",
        elapsed.as_secs_f64() * 1000.0
    );

    session.close("profile complete");
    client.close();
    Ok(())
}

async fn run_lossy(args: &[String]) -> Result<(), DynErr> {
    let peer: PeerId = arg_value(args, "--peer")?.parse()?;
    let single_addr: SocketAddr = arg_value(args, "--single-addr")?.parse()?;
    let red_p0: SocketAddr = arg_value(args, "--redundant-path0")?.parse()?;
    let red_p1: SocketAddr = arg_value(args, "--redundant-path1")?.parse()?;
    let local1: Ipv4Addr = arg_value(args, "--local1")?.parse()?;

    println!("\n=== Linux tc netem Profile: lossy (true one-way latency comparison) ===");
    // 1) Single-path baseline on veth-a0 (10% real kernel netem loss)
    let single_client = Node::builder()
        .identity(Keypair::generate()?)
        .bind_addr(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
        .transport_config(fast_quic_config())
        .build()?;
    let single_sess = single_client.connect(peer, single_addr).await?;
    let mut single_samples = Vec::with_capacity(LOSSY_MSG_COUNT);
    for _ in 0..LOSSY_MSG_COUNT {
        let mut st = single_sess.open_stream(StreamIntent::Interactive).await?;
        let frame = encode_ts_frame();
        st.write_all(&frame).await?;
        st.finish()?;
        let reply = st.read_to_end(64).await?;
        let bytes: [u8; 8] = reply
            .try_into()
            .map_err(|_| String::from("unexpected single-path latency reply length"))?;
        single_samples.push(u64::from_be_bytes(bytes));
        tokio::time::sleep(LOSSY_MSG_SPACING).await;
    }
    println!(
        "  {}",
        format_latency_summary("SINGLE_PATH_ONE_WAY", single_samples)
    );
    single_sess.close("lossy single done");
    single_client.close();

    // 2) Multipath Redundant across veth-a0 (10% loss) + veth-a1 (0% loss)
    let mp_client = MultipathNode::builder()
        .identity(Keypair::generate()?)
        .bind_addr(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
        .multipath_config(server_mp_config())
        .build()?;
    let mp_sess = mp_client.connect(peer, red_p0).await?;
    let _p1 = mp_sess
        .add_path(
            red_p1,
            Some(IpAddr::V4(local1)),
            PathCost::Unmetered,
            MultipathPathStatus::Available,
        )
        .await?;
    let _ = mp_sess.ping_path(PathId::new(0));
    let _ = mp_sess.ping_path(PathId::new(1));
    tokio::time::sleep(Duration::from_millis(200)).await;
    print_path_snapshots("lossy", &mp_sess);

    for _ in 0..LOSSY_MSG_COUNT {
        let frame = encode_ts_frame();
        let _sent_on = mp_sess.send_redundant(&frame).await?;
        tokio::time::sleep(LOSSY_MSG_SPACING).await;
    }
    let _ = mp_sess.send_redundant(DONE_MARKER).await?;
    tokio::time::sleep(Duration::from_millis(250)).await;
    mp_sess.close("lossy redundant done");
    mp_client.close();
    Ok(())
}

async fn wait_for_multipath_failover(
    session: &hodion::MultipathSession,
    events: &mut tokio::sync::broadcast::Receiver<SessionEvent>,
) -> Result<(), DynErr> {
    let close_wait = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match events.recv().await {
                Ok(SessionEvent::PathClosed { path_id }) if path_id == PathId::new(0) => break,
                Ok(ev) => println!("  mp event: {ev:?}"),
                Err(_) => return Err(String::from("event channel closed before PathClosed(0)")),
            }
        }
        if session.state() != SessionState::Active {
            loop {
                match events.recv().await {
                    Ok(SessionEvent::StateChanged {
                        to: SessionState::Active,
                        ..
                    }) => break,
                    Ok(ev) => println!("  mp event (post-close): {ev:?}"),
                    Err(_) => {
                        return Err(String::from(
                            "event channel closed waiting for surviving path Active",
                        ));
                    }
                }
            }
        }
        Ok::<(), String>(())
    })
    .await;
    close_wait??;
    Ok(())
}

async fn run_failover_multipath(
    peer: PeerId,
    mp_p0: SocketAddr,
    mp_p1: SocketAddr,
    trigger_file: &std::path::Path,
) -> Result<(), DynErr> {
    println!("\n=== Linux ip link set veth-a0 down: Autonomous Multipath Failover ===");
    let client = MultipathNode::builder()
        .identity(Keypair::generate()?)
        .bind_addr(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
        .multipath_config(server_mp_config())
        .build()?;
    let mut locator = StaticPeerLocator::new();
    locator.insert(peer, mp_p0);
    locator.insert(peer, mp_p1);
    let recovery = RecoveryPolicy {
        enabled: true,
        max_attempts: 4,
        initial_backoff: Duration::from_millis(50),
        max_backoff: Duration::from_millis(200),
        total_timeout: Duration::from_secs(5),
    };
    let pm_cfg = PathManagerConfig {
        health_poll_interval: Duration::from_millis(120),
        interface_poll_interval: Duration::from_millis(200),
        health: PathHealthConfig {
            suspect_silence: Duration::from_millis(500),
            suspect_probe_failures: 1,
            failed_probe_failures: 2,
            recovery_successes_required: 1,
            ..PathHealthConfig::default()
        },
        probe: ProbePolicy {
            base_interval: Duration::from_millis(150),
            max_interval: Duration::from_millis(400),
            validation_interval: Duration::from_millis(200),
            anti_amplification_factor: 3,
        },
        ..PathManagerConfig::default()
    };

    let session = client
        .connect_managed(
            peer,
            Arc::new(locator),
            EndpointFilterPolicy::local_testing(),
            recovery,
            pm_cfg,
        )
        .await?;
    let orig_id = session.id();
    let mut events = session.subscribe_events();

    let wait_deadline = Instant::now() + Duration::from_secs(5);
    while session.path_snapshots().len() < 2 && Instant::now() < wait_deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if session.path_snapshots().len() < 2 {
        return Err(String::from("autonomous path manager did not open second veth path").into());
    }
    let mut pre = session.open_stream(StreamIntent::Interactive).await?;
    pre.write_all(b"pre-link-down").await?;
    pre.finish()?;
    if pre.read_to_end(128).await? != b"pre-link-down" {
        return Err(String::from("pre-link-down echo mismatch").into());
    }

    let drop_started = Instant::now();
    std::fs::write(trigger_file, "DROP_LINK_0\n")?;
    wait_for_multipath_failover(&session, &mut events).await?;
    print_path_snapshots("post-failover", &session);
    let failover_ms = drop_started.elapsed().as_secs_f64() * 1000.0;

    let mut post = session.open_stream(StreamIntent::Interactive).await?;
    post.write_all(b"post-link-down").await?;
    post.finish()?;
    if post.read_to_end(128).await? != b"post-link-down" {
        return Err(String::from("post-link-down echo mismatch").into());
    }
    if session.id() != orig_id {
        return Err(String::from("SessionId changed during multipath failover").into());
    }
    println!(
        "  [PASS] Autonomous PathClosed(0) + stream survival in {failover_ms:.2} ms (SessionId={orig_id})"
    );
    session.close("mp failover done");
    client.close();
    Ok(())
}

async fn run_failover_single(
    peer: PeerId,
    single_p0: SocketAddr,
    single_p1: SocketAddr,
    trigger_file: &std::path::Path,
) -> Result<(), DynErr> {
    println!("\n=== Linux ip link set veth-a0 down: Single-Path Outage Recovery ===");
    std::fs::write(trigger_file, "RESTORE_LINK_0\n")?;
    let restore_deadline = Instant::now() + Duration::from_secs(5);
    while trigger_file.exists() && Instant::now() < restore_deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;

    let client = Node::builder()
        .identity(Keypair::generate()?)
        .bind_addr(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
        .transport_config(fast_quic_config())
        .build()?;
    let mut locator = StaticPeerLocator::new();
    locator.insert(peer, single_p0);
    locator.insert(peer, single_p1);
    let recovery = RecoveryPolicy {
        enabled: true,
        max_attempts: 6,
        initial_backoff: Duration::from_millis(50),
        max_backoff: Duration::from_millis(200),
        total_timeout: Duration::from_secs(5),
    };
    let session = client
        .connect_peer_with_recovery(
            peer,
            Arc::new(locator),
            EndpointFilterPolicy::local_testing(),
            recovery,
        )
        .await?;
    let orig_id = session.id();
    let mut events = session.subscribe_events();

    let mut pre = session.open_stream(StreamIntent::Interactive).await?;
    pre.write_all(b"single-pre-drop").await?;
    pre.finish()?;
    if pre.read_to_end(128).await? != b"single-pre-drop" {
        return Err(String::from("single pre-drop echo mismatch").into());
    }

    let drop_started = Instant::now();
    std::fs::write(trigger_file, "DROP_LINK_0_SINGLE\n")?;
    let rec_wait = tokio::time::timeout(Duration::from_secs(10), async {
        let mut saw_recovering = false;
        loop {
            match events.recv().await {
                Ok(SessionEvent::StateChanged {
                    to: SessionState::Recovering,
                    ..
                }) => saw_recovering = true,
                Ok(SessionEvent::Recovered { remote_addr, .. }) => {
                    return Ok::<(bool, SocketAddr), String>((saw_recovering, remote_addr));
                }
                Ok(_) => {}
                Err(_) => return Err(String::from("event channel closed before Recovered")),
            }
        }
    })
    .await;
    let (saw_recovering, recovered_addr) = rec_wait??;
    let recovery_ms = drop_started.elapsed().as_secs_f64() * 1000.0;

    let mut post = session.open_stream(StreamIntent::Interactive).await?;
    post.write_all(b"single-post-drop").await?;
    post.finish()?;
    if post.read_to_end(128).await? != b"single-post-drop" {
        return Err(String::from("single post-drop echo mismatch").into());
    }
    if session.id() != orig_id {
        return Err(String::from("SessionId changed during single-path recovery").into());
    }
    println!(
        "  [PASS] Single-path recovery to {recovered_addr} in {recovery_ms:.2} ms (saw_recovering={saw_recovering}, SessionId={orig_id})"
    );
    session.close("single recovery done");
    client.close();
    Ok(())
}

async fn run_failover(args: &[String]) -> Result<(), DynErr> {
    let peer: PeerId = arg_value(args, "--peer")?.parse()?;
    let single_p0: SocketAddr = arg_value(args, "--single-p0")?.parse()?;
    let single_p1: SocketAddr = arg_value(args, "--single-p1")?.parse()?;
    let mp_p0: SocketAddr = arg_value(args, "--mp-p0")?.parse()?;
    let mp_p1: SocketAddr = arg_value(args, "--mp-p1")?.parse()?;
    let trigger_file = PathBuf::from(arg_value(args, "--trigger-file")?);

    run_failover_multipath(peer, mp_p0, mp_p1, &trigger_file).await?;
    run_failover_single(peer, single_p0, single_p1, &trigger_file).await?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), DynErr> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = arg_value(&args, "--mode")?;
    match mode.as_str() {
        "server" => run_server(&args).await,
        "nic-check" => run_nic_check(),
        "symmetric" => run_bulk_profile(&args, "symmetric", SYMMETRIC_PAYLOAD_BYTES).await,
        "asymmetric" => run_bulk_profile(&args, "asymmetric", ASYMMETRIC_PAYLOAD_BYTES).await,
        "lossy" => run_lossy(&args).await,
        "failover" => run_failover(&args).await,
        other => Err(format!("unknown --mode '{other}'").into()),
    }
}
