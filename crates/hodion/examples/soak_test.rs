//! Sustained churn soak test measuring process RSS and open file descriptors
//! across single-path `Node`, multipath `MultipathNode`, and `RelayServer` /
//! `RelayClient` sessions to verify clean task/socket teardown.
//!
//! > **Environment label:** Runs over loopback sockets (`lo0` / `lo`) and the
//! > **simulated** [`hodion::sim::ImpairmentProxy`].
//!
//! Usage:
//! ```text
//! cargo run --release -p hodion --example soak_test --offline -- --mode reused --secs 30
//! cargo run --release -p hodion --example soak_test --offline -- --mode all --secs 30
//! ```

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use hodion::sim::{ImpairmentProxy, LinkProfile};
use hodion::{
    Keypair, MultipathConfig, MultipathNode, MultipathPathStatus, Node, PathCost, PathId, PeerId,
    RelayClient, RelayClientConfig, RelayServer, RelayServerConfig, StreamIntent,
    encode_relay_register,
};
use tokio::net::UdpSocket;

const DEFAULT_SECS: u64 = 30;
const STREAM_PAYLOAD_BYTES: usize = 4096;
const MAX_ALLOWED_FD_GROWTH: usize = 6;
const TEARDOWN_SETTLE: Duration = Duration::from_millis(1500);

type DynErr = Box<dyn std::error::Error>;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum SoakMode {
    All,
    Single,
    Multipath,
    Relay,
    Reused,
}

struct CliArgs {
    secs: u64,
    mode: SoakMode,
}

struct SoakCounters {
    single_cycles: u64,
    multipath_cycles: u64,
    relay_cycles: u64,
    total_streams: u64,
}

struct SoakEndpoints {
    single_peer: PeerId,
    single_addr: SocketAddr,
    mp_peer: PeerId,
    proxy_a: SocketAddr,
    proxy_b: SocketAddr,
    relay_addr: SocketAddr,
    relay_peer: PeerId,
    relay_srv_client: RelayClient,
}

fn parse_args() -> Result<CliArgs, DynErr> {
    let mut secs = DEFAULT_SECS;
    let mut mode = SoakMode::All;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--secs" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| String::from("--secs requires a positive integer"))?;
                secs = raw.parse::<u64>()?;
                if secs == 0 {
                    return Err(String::from("--secs must be > 0").into());
                }
                i += 1;
            }
            "--mode" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| String::from("--mode requires a mode name"))?;
                mode = match raw.as_str() {
                    "all" => SoakMode::All,
                    "single" => SoakMode::Single,
                    "multipath" => SoakMode::Multipath,
                    "relay" => SoakMode::Relay,
                    "reused" => SoakMode::Reused,
                    other => return Err(format!("unknown --mode '{other}'").into()),
                };
                i += 1;
            }
            other => return Err(format!("unknown argument '{other}'").into()),
        }
        i += 1;
    }
    Ok(CliArgs { secs, mode })
}

#[cfg(unix)]
fn sample_rss_kib() -> Option<u64> {
    let pid = std::process::id().to_string();
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &pid])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u64>()
        .ok()
}

#[cfg(not(unix))]
fn sample_rss_kib() -> Option<u64> {
    None
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn sample_open_fds() -> Option<usize> {
    let dir = if cfg!(target_os = "macos") {
        "/dev/fd"
    } else {
        "/proc/self/fd"
    };
    let entries = std::fs::read_dir(dir).ok()?;
    Some(entries.filter_map(Result::ok).count())
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn sample_open_fds() -> Option<usize> {
    None
}

const fn loopback() -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn spawn_single_echo(node: Node) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Ok(Some(session)) = node.accept().await {
            let s_stream = session.clone();
            tokio::spawn(async move {
                while let Ok(mut stream) = s_stream.accept_stream().await {
                    let Ok(data) = stream.read_to_end(STREAM_PAYLOAD_BYTES * 2).await else {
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

fn spawn_mp_echo(node: MultipathNode) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Ok(Some(session)) = node.accept().await {
            tokio::spawn(async move {
                while let Ok(mut stream) = session.accept_stream().await {
                    let Ok(data) = stream.read_to_end(STREAM_PAYLOAD_BYTES * 2).await else {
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

async fn run_single_on_client(
    client: &Node,
    server_peer: PeerId,
    server_addr: SocketAddr,
    payload: &[u8],
) -> Result<(), DynErr> {
    let session = client.connect(server_peer, server_addr).await?;
    let mut st = session.open_stream(StreamIntent::Interactive).await?;
    st.write_all(payload).await?;
    st.finish()?;
    if st.read_to_end(STREAM_PAYLOAD_BYTES * 2).await? != payload {
        return Err(String::from("single-path echo mismatch").into());
    }
    session.send_datagram(Bytes::from_static(b"soak-dgram"))?;
    if session.recv_datagram().await?.as_ref() != b"soak-dgram" {
        return Err(String::from("single-path datagram mismatch").into());
    }
    session.close("soak cycle");
    Ok(())
}

async fn run_single_cycle(
    server_peer: PeerId,
    server_addr: SocketAddr,
    payload: &[u8],
) -> Result<(), DynErr> {
    let client = Node::builder().identity(Keypair::generate()?).build()?;
    run_single_on_client(&client, server_peer, server_addr, payload).await?;
    client.close();
    Ok(())
}

async fn run_mp_on_client(
    client: &MultipathNode,
    server_peer: PeerId,
    addr_a: SocketAddr,
    addr_b: SocketAddr,
    payload: &[u8],
) -> Result<(), DynErr> {
    let session = client.connect(server_peer, addr_a).await?;
    let _p1 = session
        .add_path(
            addr_b,
            None,
            PathCost::Unmetered,
            MultipathPathStatus::Available,
        )
        .await?;

    let mut s1 = session.open_stream(StreamIntent::Interactive).await?;
    s1.write_all(payload).await?;
    s1.finish()?;
    if s1.read_to_end(STREAM_PAYLOAD_BYTES * 2).await? != payload {
        return Err(String::from("multipath interactive echo mismatch").into());
    }

    let mut s2 = session.open_stream(StreamIntent::Bulk).await?;
    s2.write_all(payload).await?;
    s2.finish()?;
    if s2.read_to_end(STREAM_PAYLOAD_BYTES * 2).await? != payload {
        return Err(String::from("multipath bulk echo mismatch").into());
    }

    session.close_path(PathId::new(0))?;
    let mut s3 = session.open_stream(StreamIntent::Interactive).await?;
    s3.write_all(b"survived").await?;
    s3.finish()?;
    if s3.read_to_end(64).await? != b"survived" {
        return Err(String::from("multipath post-close echo mismatch").into());
    }

    session.close("soak mp cycle");
    Ok(())
}

async fn run_multipath_cycle(
    server_peer: PeerId,
    addr_a: SocketAddr,
    addr_b: SocketAddr,
    payload: &[u8],
) -> Result<(), DynErr> {
    let client = MultipathNode::builder()
        .identity(Keypair::generate()?)
        .build()?;
    run_mp_on_client(&client, server_peer, addr_a, addr_b, payload).await?;
    client.close();
    Ok(())
}

async fn run_relay_cycle(
    relay_addr: SocketAddr,
    server_peer: PeerId,
    server_relay: &RelayClient,
    remove_on_close: bool,
) -> Result<(), DynErr> {
    let client_kp = Keypair::generate()?;
    let client_peer = client_kp.peer_id();
    let client = MultipathNode::builder()
        .identity(client_kp.clone())
        .bind_addr(loopback())
        .build()?;
    let client_relay = RelayClient::connect(
        client_kp,
        client.local_addr()?,
        relay_addr,
        RelayClientConfig::default(),
    )
    .await?;

    let probe_kp = Keypair::generate()?;
    let (reg_pkt, _) = encode_relay_register(&probe_kp, unix_now_secs())?;
    let probe_a = UdpSocket::bind(loopback()).await?;
    let probe_b = UdpSocket::bind(loopback()).await?;
    probe_a.send_to(&reg_pkt, relay_addr).await?;
    let mut ack_buf = [0_u8; 64];
    let _ = tokio::time::timeout(Duration::from_secs(1), probe_a.recv_from(&mut ack_buf)).await;
    probe_b.send_to(&reg_pkt, relay_addr).await?;
    drop(probe_a);
    drop(probe_b);

    let to_server = client_relay.tunnel_addr_for(server_peer).await?;
    let _to_client = server_relay.tunnel_addr_for(client_peer).await?;
    let session = client.connect(server_peer, to_server).await?;
    let mut st = session.open_stream(StreamIntent::Interactive).await?;
    st.write_all(b"relay-soak").await?;
    st.finish()?;
    if st.read_to_end(64).await? != b"relay-soak" {
        return Err(String::from("relay echo mismatch").into());
    }
    session.close("soak relay cycle");
    client.close();
    // Allow CONNECTION_CLOSE to traverse the loopback relay tunnel before tearing it down.
    tokio::time::sleep(Duration::from_millis(15)).await;
    client_relay.stop();
    if remove_on_close {
        let _ = server_relay.remove_tunnel(client_peer);
    }
    Ok(())
}

fn log_checkpoint(
    started: Instant,
    counters: &SoakCounters,
    peak_rss: &mut u64,
    peak_fds: &mut usize,
) {
    let rss = sample_rss_kib();
    let fds = sample_open_fds();
    *peak_rss = (*peak_rss).max(rss.unwrap_or(0));
    *peak_fds = (*peak_fds).max(fds.unwrap_or(0));
    println!(
        "  [t={:5.1}s] single={} mp={} relay={} streams={} rss_kib={rss:?} open_fds={fds:?}",
        started.elapsed().as_secs_f64(),
        counters.single_cycles,
        counters.multipath_cycles,
        counters.relay_cycles,
        counters.total_streams
    );
}

async fn run_soak_loop(
    ep: &SoakEndpoints,
    cli: &CliArgs,
    peak_rss: &mut u64,
    peak_fds: &mut usize,
) -> Result<SoakCounters, DynErr> {
    let payload = vec![0x42_u8; STREAM_PAYLOAD_BYTES];
    let started = Instant::now();
    let deadline = started + Duration::from_secs(cli.secs);
    let interval = if cli.secs >= 20 {
        Duration::from_secs(5)
    } else {
        Duration::from_secs(2)
    };
    let mut next_log = started + interval;
    let reused_single = Node::builder().identity(Keypair::generate()?).build()?;
    let reused_mp = MultipathNode::builder()
        .identity(Keypair::generate()?)
        .build()?;
    let mut counters = SoakCounters {
        single_cycles: 0,
        multipath_cycles: 0,
        relay_cycles: 0,
        total_streams: 0,
    };

    while Instant::now() < deadline {
        match cli.mode {
            SoakMode::Single => {
                run_single_cycle(ep.single_peer, ep.single_addr, &payload).await?;
                counters.single_cycles += 1;
                counters.total_streams += 1;
            }
            SoakMode::Multipath => {
                run_multipath_cycle(ep.mp_peer, ep.proxy_a, ep.proxy_b, &payload).await?;
                counters.multipath_cycles += 1;
                counters.total_streams += 3;
            }
            SoakMode::Relay => {
                run_relay_cycle(ep.relay_addr, ep.relay_peer, &ep.relay_srv_client, true).await?;
                counters.relay_cycles += 1;
                counters.total_streams += 1;
            }
            SoakMode::Reused => {
                run_single_on_client(&reused_single, ep.single_peer, ep.single_addr, &payload)
                    .await?;
                counters.single_cycles += 1;
                counters.total_streams += 1;
                run_mp_on_client(&reused_mp, ep.mp_peer, ep.proxy_a, ep.proxy_b, &payload).await?;
                counters.multipath_cycles += 1;
                counters.total_streams += 3;
            }
            SoakMode::All => {
                run_single_cycle(ep.single_peer, ep.single_addr, &payload).await?;
                counters.single_cycles += 1;
                counters.total_streams += 1;
                run_multipath_cycle(ep.mp_peer, ep.proxy_a, ep.proxy_b, &payload).await?;
                counters.multipath_cycles += 1;
                counters.total_streams += 3;
                if counters.single_cycles.is_multiple_of(5) {
                    run_relay_cycle(ep.relay_addr, ep.relay_peer, &ep.relay_srv_client, false)
                        .await?;
                    counters.relay_cycles += 1;
                    counters.total_streams += 1;
                }
            }
        }
        if Instant::now() >= next_log {
            log_checkpoint(started, &counters, peak_rss, peak_fds);
            next_log += interval;
        }
    }
    reused_single.close();
    reused_mp.close();
    Ok(counters)
}

#[tokio::main]
async fn main() -> Result<(), DynErr> {
    let cli = parse_args()?;
    let baseline_rss = sample_rss_kib();
    let baseline_fds = sample_open_fds();
    let mut peak_rss = baseline_rss.unwrap_or(0);
    let mut peak_fds = baseline_fds.unwrap_or(0);
    println!(
        "=== HODION Soak Test (mode={:?}, {}s, simulated loopback) ===\n  baseline: rss_kib={baseline_rss:?} open_fds={baseline_fds:?}",
        cli.mode, cli.secs
    );

    let single_srv = Node::builder().identity(Keypair::generate()?).build()?;
    let single_peer = single_srv.local_peer_id();
    let single_addr = single_srv.local_addr()?;
    let single_task = spawn_single_echo(single_srv.clone());

    let mp_srv_kp = Keypair::generate()?;
    let mp_peer = mp_srv_kp.peer_id();
    let mp_srv = MultipathNode::builder().identity(mp_srv_kp).build()?;
    let mp_addr = mp_srv.local_addr()?;
    let mp_task = spawn_mp_echo(mp_srv.clone());
    let proxy_a = ImpairmentProxy::start(mp_addr, LinkProfile::default(), 1).await?;
    let proxy_b = ImpairmentProxy::start(mp_addr, LinkProfile::default(), 2).await?;

    let relay_cfg = RelayServerConfig {
        peer_ttl: Duration::from_secs(2),
        ..RelayServerConfig::default()
    };
    let relay_srv = RelayServer::start(loopback(), relay_cfg).await?;
    let relay_addr = relay_srv.local_addr();
    let relay_srv_kp = Keypair::generate()?;
    let relay_peer = relay_srv_kp.peer_id();
    let relay_node = MultipathNode::builder()
        .identity(relay_srv_kp.clone())
        .bind_addr(loopback())
        .multipath_config(MultipathConfig {
            max_idle_timeout: Duration::from_secs(5),
            keep_alive_interval: Some(Duration::from_secs(2)),
            ..MultipathConfig::default()
        })
        .build()?;
    let relay_srv_client = RelayClient::connect(
        relay_srv_kp,
        relay_node.local_addr()?,
        relay_addr,
        RelayClientConfig {
            refresh_interval: Duration::from_millis(500),
            tunnel_idle_ttl: Duration::from_secs(2),
            ..RelayClientConfig::default()
        },
    )
    .await?;
    let relay_node_task = spawn_mp_echo(relay_node.clone());

    let endpoints = SoakEndpoints {
        single_peer,
        single_addr,
        mp_peer,
        proxy_a: proxy_a.proxy_addr(),
        proxy_b: proxy_b.proxy_addr(),
        relay_addr,
        relay_peer,
        relay_srv_client,
    };
    let counters = run_soak_loop(&endpoints, &cli, &mut peak_rss, &mut peak_fds).await?;
    let relay_stats = relay_srv.stats();
    endpoints.relay_srv_client.stop();
    relay_node_task.abort();
    relay_node.close();
    relay_srv.stop();
    drop(proxy_a);
    drop(proxy_b);
    single_srv.close();
    mp_srv.close();
    single_task.abort();
    mp_task.abort();
    tokio::time::sleep(TEARDOWN_SETTLE).await;

    let final_rss = sample_rss_kib();
    let final_fds = sample_open_fds();
    println!(
        "=== Soak Summary ({:?}) ===\n  single_cycles={} multipath_cycles={} relay_cycles={} total_streams={} errors=0\n  relay_stats: forwarded={} dropped={} replay_rejected={}\n  rss_kib: baseline={baseline_rss:?} peak={peak_rss} final={final_rss:?}\n  open_fds: baseline={baseline_fds:?} peak={peak_fds} final={final_fds:?}",
        cli.mode,
        counters.single_cycles,
        counters.multipath_cycles,
        counters.relay_cycles,
        counters.total_streams,
        relay_stats.forwarded_packets,
        relay_stats.dropped_packets,
        relay_stats.replay_rejected
    );

    if let (Some(base), Some(fin)) = (baseline_fds, final_fds)
        && fin > base + MAX_ALLOWED_FD_GROWTH
    {
        return Err(format!(
            "possible file-descriptor leak detected: baseline={base} final={fin} (delta={})",
            fin.saturating_sub(base)
        )
        .into());
    }
    Ok(())
}
