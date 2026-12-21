//! Real physical multi-NIC validation harness for macOS / Linux / Windows.
//!
//! Honest environment labeling:
//! - Local interface enumeration, `bind_udp_to_interface` (`IP_BOUND_IF` /
//!   `SO_BINDTODEVICE` / `IP_UNICAST_IF`), `--stun`, and `--watch-roaming`
//!   exercise real OS networking stacks and physical NICs.
//! - Same-host dual-NIC `Node` / `MultipathNode` tests (Tests A & B) bind to
//!   two real local NIC IPv4 addresses, but traffic between two local IPs on
//!   the same host may be shortcut by the OS kernel rather than traversing
//!   external links. Use `--stun` to verify independent physical WAN egress.
//! - `--roam-stun [secs]` validates a single-NIC live Wi-Fi handoff (e.g.,
//!   Home Wi-Fi -> phone hotspot) via `InterfaceWatcher` and `IP_BOUND_IF`
//!   STUN probes. This is distinct from simultaneous dual-NIC validation.
//! - `--listen-dual <port> [--key-file <path>]` and
//!   `--connect-dual <peer_hex> <addr_a> <addr_b> [--duration <secs>]`
//!   validate simultaneous dual-NIC multipath sessions across two real hosts.
//!
//! Usage:
//! ```text
//! cargo run -p hodion --example physical_dual_nic --offline
//! cargo run -p hodion --example physical_dual_nic --offline -- --stun
//! cargo run -p hodion --example physical_dual_nic --offline -- --stun stun.l.google.com:19302
//! cargo run -p hodion --example physical_dual_nic --offline -- --watch-roaming 15
//! cargo run -p hodion --example physical_dual_nic --offline -- --roam-stun 90
//! cargo run -p hodion --example physical_dual_nic --offline -- --listen-dual 4646
//! cargo run -p hodion --example physical_dual_nic --offline -- --connect-dual <peer_hex> <addr_a> <addr_b> --duration 15
//! ```

use std::collections::BTreeSet;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hodion::{
    EndpointFilterPolicy, InterfaceEvent, InterfaceKind, InterfaceOperationalState,
    InterfaceWatcher, Keypair, MultipathNode, MultipathPathStatus, NetworkInterface, Node, PathId,
    PathManagerConfig, PeerId, RecoveryPolicy, SessionEvent, StaticPeerLocator, StreamIntent,
    bind_udp_to_interface, discover_interfaces, discover_reflexive_addr,
    interface_cost_to_path_cost, load_or_generate_keypair,
};
use tokio::net::UdpSocket;

const DEFAULT_STUN_SERVER: &str = "stun.l.google.com:19302";
const DEFAULT_ROAM_STUN_SECS: u64 = 90;
const DEFAULT_DUAL_CONNECT_SECS: u64 = 15;
const STUN_TIMEOUT: Duration = Duration::from_secs(3);
const WATCH_POLL_INTERVAL: Duration = Duration::from_millis(250);
const ROAM_STUN_RETRIES: u32 = 10;
const ROAM_STUN_RETRY_DELAY: Duration = Duration::from_millis(500);
const ROAM_STUN_PER_TRY_TIMEOUT: Duration = Duration::from_secs(2);

struct ConnectDualOpts {
    peer_hex: String,
    addr_a: String,
    addr_b: String,
    duration_secs: u64,
}

struct CliOptions {
    stun_server: Option<String>,
    watch_secs: Option<u64>,
    roam_stun_secs: Option<u64>,
    listen_dual_port: Option<u16>,
    key_file: Option<PathBuf>,
    connect_dual: Option<ConnectDualOpts>,
}

struct NicCandidate {
    iface: NetworkInterface,
    ipv4: Ipv4Addr,
}

fn parse_next_arg<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str, String> {
    let raw = args
        .get(*idx + 1)
        .ok_or_else(|| format!("{flag} requires an argument"))?;
    *idx += 1;
    Ok(raw.as_str())
}

fn parse_args() -> Result<CliOptions, String> {
    let mut opts = CliOptions {
        stun_server: None,
        watch_secs: None,
        roam_stun_secs: None,
        listen_dual_port: None,
        key_file: None,
        connect_dual: None,
    };
    let mut duration_secs = DEFAULT_DUAL_CONNECT_SECS;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--stun" => {
                if let Some(next) = args.get(i + 1)
                    && !next.starts_with("--")
                {
                    opts.stun_server = Some(next.clone());
                    i += 1;
                } else {
                    opts.stun_server = Some(String::from(DEFAULT_STUN_SERVER));
                }
            }
            "--watch-roaming" => {
                let raw = parse_next_arg(&args, &mut i, "--watch-roaming")?;
                opts.watch_secs = Some(
                    raw.parse::<u64>()
                        .map_err(|err| format!("invalid --watch-roaming value '{raw}': {err}"))?,
                );
            }
            "--roam-stun" => {
                if let Some(next) = args.get(i + 1)
                    && !next.starts_with("--")
                {
                    let secs = next
                        .parse::<u64>()
                        .map_err(|err| format!("invalid --roam-stun value '{next}': {err}"))?;
                    if secs == 0 {
                        return Err(String::from("--roam-stun <secs> must be > 0"));
                    }
                    opts.roam_stun_secs = Some(secs);
                    i += 1;
                } else {
                    opts.roam_stun_secs = Some(DEFAULT_ROAM_STUN_SECS);
                }
            }
            "--listen-dual" => {
                let raw = parse_next_arg(&args, &mut i, "--listen-dual")?;
                opts.listen_dual_port = Some(
                    raw.parse::<u16>()
                        .map_err(|err| format!("invalid --listen-dual port '{raw}': {err}"))?,
                );
            }
            "--key-file" => {
                let raw = parse_next_arg(&args, &mut i, "--key-file")?;
                opts.key_file = Some(PathBuf::from(raw));
            }
            "--duration" => {
                let raw = parse_next_arg(&args, &mut i, "--duration")?;
                duration_secs = raw
                    .parse::<u64>()
                    .map_err(|err| format!("invalid --duration value '{raw}': {err}"))?;
            }
            "--connect-dual" => {
                let peer_hex = parse_next_arg(&args, &mut i, "--connect-dual")?.to_owned();
                let addr_a = parse_next_arg(&args, &mut i, "--connect-dual")?.to_owned();
                let addr_b = parse_next_arg(&args, &mut i, "--connect-dual")?.to_owned();
                opts.connect_dual = Some(ConnectDualOpts {
                    peer_hex,
                    addr_a,
                    addr_b,
                    duration_secs,
                });
            }
            "--help" | "-h" => {
                println!(
                    "Usage: physical_dual_nic [--stun [host:port]] [--watch-roaming <secs>] [--roam-stun [secs]] [--listen-dual <port> [--key-file <path>]] [--connect-dual <peer_hex> <addr_a> <addr_b> [--duration <secs>]]"
                );
                std::process::exit(0);
            }
            other => {
                return Err(format!("unknown argument: {other}"));
            }
        }
        i += 1;
    }
    if let Some(ref mut connect) = opts.connect_dual {
        connect.duration_secs = duration_secs;
    }
    Ok(opts)
}

fn select_physical_ipv4_candidates(interfaces: &[NetworkInterface]) -> Vec<NicCandidate> {
    let mut candidates = Vec::new();
    for iface in interfaces {
        if iface.state != InterfaceOperationalState::Up
            || iface.kind == InterfaceKind::Loopback
            || iface.index.is_none()
        {
            continue;
        }
        let ipv4 = iface.addrs.iter().find_map(|addr| match addr {
            IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_link_local() => Some(*ip),
            _ => None,
        });
        if let Some(ipv4) = ipv4 {
            candidates.push(NicCandidate {
                iface: iface.clone(),
                ipv4,
            });
        }
    }
    candidates
}

fn verify_if_bound_sockets(candidates: &[NicCandidate]) {
    println!("\n=== Per-NIC Socket Pinning Check (bind_udp_to_interface) ===");
    for cand in candidates {
        let local = SocketAddr::V4(SocketAddrV4::new(cand.ipv4, 0));
        match bind_udp_to_interface(&cand.iface, local) {
            Ok(sock) => {
                let bound = sock
                    .local_addr()
                    .map_or_else(|e| format!("<err: {e}>"), |a| a.to_string());
                println!(
                    "  [OK]   {:<10} idx={:?} kind={:?} cost={:?} bound={bound}",
                    cand.iface.name, cand.iface.index, cand.iface.kind, cand.iface.cost
                );
            }
            Err(err) => {
                println!(
                    "  [FAIL] {:<10} idx={:?} error={err}",
                    cand.iface.name, cand.iface.index
                );
            }
        }
    }
}

async fn run_stun_probes(
    candidates: &[NicCandidate],
    server: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    println!("\n=== Real WAN STUN Probes ({server}) ===");
    if candidates.is_empty() {
        println!("  no active physical IPv4 candidates available for STUN probing.");
        return Ok(());
    }

    let resolved: Option<SocketAddr> = tokio::net::lookup_host(server)
        .await?
        .find(SocketAddr::is_ipv4);
    let Some(stun_addr) = resolved else {
        println!("  [WARN] failed to resolve IPv4 address for STUN server '{server}'");
        return Ok(());
    };
    println!("  resolved STUN server {server} -> {stun_addr}");

    let mut observed_public_ips = BTreeSet::new();
    let mut successes = 0_usize;

    for cand in candidates {
        let local = SocketAddr::V4(SocketAddrV4::new(cand.ipv4, 0));
        let std_sock = match bind_udp_to_interface(&cand.iface, local) {
            Ok(s) => s,
            Err(err) => {
                println!("  [FAIL] {:<10} bind failed: {err}", cand.iface.name);
                continue;
            }
        };
        let tokio_sock = UdpSocket::from_std(std_sock)?;
        let local_bound = tokio_sock.local_addr()?;
        let started = Instant::now();
        match discover_reflexive_addr(&tokio_sock, stun_addr, STUN_TIMEOUT).await {
            Ok(reflexive) => {
                let rtt = started.elapsed();
                successes += 1;
                observed_public_ips.insert(reflexive.ip());
                println!(
                    "  [OK]   {:<10} local={local_bound} reflexive={reflexive} rtt={:.2}ms",
                    cand.iface.name,
                    rtt.as_secs_f64() * 1000.0
                );
            }
            Err(err) => {
                println!(
                    "  [FAIL] {:<10} local={local_bound} stun_err={err}",
                    cand.iface.name
                );
            }
        }
    }

    if successes >= 2 {
        if observed_public_ips.len() >= 2 {
            println!(
                "  => CONFIRMED {} distinct public egress IPs across {successes} NICs: {:?}",
                observed_public_ips.len(),
                observed_public_ips
            );
        } else {
            println!(
                "  => NOTE: all {successes} NICs exited through the same public IP: {observed_public_ips:?}"
            );
        }
    }

    Ok(())
}

async fn run_test_a_migration(
    nic_a: &NicCandidate,
    nic_b: &NicCandidate,
) -> Result<(), Box<dyn std::error::Error>> {
    println!(
        "\n=== Test A: Same-host Multi-IP RFC 9000 Migration ({} {} -> {} {}) ===",
        nic_a.iface.name, nic_a.ipv4, nic_b.iface.name, nic_b.ipv4
    );
    println!("  (Note: same-host traffic between local NIC IPs may be shortcut by the OS kernel.)");

    let server_kp = Keypair::generate()?;
    let server_peer = server_kp.peer_id();
    let client_kp = Keypair::generate()?;

    let server = Node::builder()
        .identity(server_kp)
        .bind_addr(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)))
        .build()?;
    let server_port = server.local_addr()?.port();

    let server_clone = server.clone();
    let server_task = tokio::spawn(async move {
        if let Ok(Some(session)) = server_clone.accept().await {
            for _ in 0..2 {
                if let Ok(mut stream) = session.accept_stream().await
                    && let Ok(data) = stream.read_to_end(1024).await
                {
                    let _ = stream.write_all(&data).await;
                    let _ = stream.finish();
                }
            }
            let _ = session.closed().await;
        }
    });

    let client = Node::builder()
        .identity(client_kp)
        .bind_addr(SocketAddr::V4(SocketAddrV4::new(nic_a.ipv4, 0)))
        .build()?;

    let session = client
        .connect(
            server_peer,
            SocketAddr::V4(SocketAddrV4::new(nic_a.ipv4, server_port)),
        )
        .await?;
    let initial_session_id = session.id();
    let mut events = session.subscribe_events();

    let mut s1 = session.open_stream(StreamIntent::Interactive).await?;
    s1.write_all(b"before-migration").await?;
    s1.finish()?;
    let r1 = s1.read_to_end(1024).await?;
    if r1 != b"before-migration" {
        return Err(format!("unexpected pre-migration echo: {r1:?}").into());
    }

    let migrated_sock =
        std::net::UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(nic_b.ipv4, 0)))?;
    migrated_sock.set_nonblocking(true)?;
    let started = Instant::now();
    let new_local = client.migrate_session_to_socket(&session, migrated_sock)?;

    let mut s2 = session.open_stream(StreamIntent::Interactive).await?;
    s2.write_all(b"after-migration").await?;
    s2.finish()?;
    let r2 = s2.read_to_end(1024).await?;
    let migrate_elapsed = started.elapsed();
    if r2 != b"after-migration" {
        return Err(format!("unexpected post-migration echo: {r2:?}").into());
    }
    if session.id() != initial_session_id {
        return Err(String::from("SessionId changed across migration").into());
    }

    let mut saw_migrated_event = false;
    while let Ok(ev) = events.try_recv() {
        if let SessionEvent::PathMigrated {
            from_local,
            to_local,
            remote_addr,
        } = ev
        {
            println!("  event PathMigrated: {from_local} -> {to_local} (remote={remote_addr})");
            saw_migrated_event = true;
        }
    }
    if !saw_migrated_event {
        return Err(String::from("did not observe SessionEvent::PathMigrated").into());
    }

    println!(
        "  [PASS] SessionId={} preserved, migrated to {new_local}, round-trip={:.2}ms",
        session.id(),
        migrate_elapsed.as_secs_f64() * 1000.0
    );

    session.close("test A complete");
    client.close();
    server.close();
    let _ = server_task.await;
    Ok(())
}

fn print_path_snapshots(session: &hodion::MultipathSession) {
    println!("  path snapshots before close_path(0):");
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

async fn run_test_b_multipath(
    nic_a: &NicCandidate,
    nic_b: &NicCandidate,
) -> Result<(), Box<dyn std::error::Error>> {
    println!(
        "\n=== Test B: Same-host Dual-IP Multipath QUIC ({} {} + {} {}) ===",
        nic_a.iface.name, nic_a.ipv4, nic_b.iface.name, nic_b.ipv4
    );
    println!("  (Note: same-host traffic between local NIC IPs may be shortcut by the OS kernel.)");

    let server_kp = Keypair::generate()?;
    let server_peer = server_kp.peer_id();
    let client_kp = Keypair::generate()?;

    let server = MultipathNode::builder()
        .identity(server_kp)
        .bind_addr(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)))
        .build()?;
    let server_port = server.local_addr()?.port();

    let server_clone = server.clone();
    let server_task = tokio::spawn(async move {
        // Session 1: 2 Interactive streams (before and after closing path 0)
        if let Ok(Some(session)) = server_clone.accept().await {
            for _ in 0..2 {
                if let Ok(mut stream) = session.accept_stream().await
                    && let Ok(data) = stream.read_to_end(1024).await
                {
                    let _ = stream.write_all(&data).await;
                    let _ = stream.finish();
                }
            }
            let _ = session.closed().await;
        }
        // Session 2: redundant frame receive verification
        if let Ok(Some(session)) = server_clone.accept().await {
            if let Ok(payload) = session.recv_redundant(1024).await {
                println!(
                    "  server recv_redundant: {} bytes ({})",
                    payload.len(),
                    String::from_utf8_lossy(&payload)
                );
            }
            let _ = session.closed().await;
        }
    });

    let client = MultipathNode::builder()
        .identity(client_kp)
        .bind_addr(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)))
        .build()?;

    let addr_a = SocketAddr::V4(SocketAddrV4::new(nic_a.ipv4, server_port));
    let addr_b = SocketAddr::V4(SocketAddrV4::new(nic_b.ipv4, server_port));
    let cost_a = interface_cost_to_path_cost(nic_a.iface.cost);
    let cost_b = interface_cost_to_path_cost(nic_b.iface.cost);

    // Subtest B1: Interactive echo across 2 paths + close path 0 + surviving echo
    let s1 = client.connect(server_peer, addr_a).await?;
    s1.set_path_cost(PathId::new(0), cost_a);
    let path_b = s1
        .add_path(
            addr_b,
            Some(IpAddr::V4(nic_b.ipv4)),
            cost_b,
            MultipathPathStatus::Available,
        )
        .await?;

    let mut st1 = s1.open_stream(StreamIntent::Interactive).await?;
    st1.write_all(b"mp-before-close-p0").await?;
    st1.finish()?;
    let r1 = st1.read_to_end(1024).await?;
    if r1 != b"mp-before-close-p0" {
        return Err(format!("unexpected multipath echo before close: {r1:?}").into());
    }

    print_path_snapshots(&s1);

    s1.close_path(PathId::new(0))?;
    let mut st2 = s1.open_stream(StreamIntent::Interactive).await?;
    st2.write_all(b"mp-after-close-p0").await?;
    st2.finish()?;
    let r2 = st2.read_to_end(1024).await?;
    if r2 != b"mp-after-close-p0" {
        return Err(format!("unexpected multipath echo after close: {r2:?}").into());
    }
    println!("  [PASS] Interactive stream survived close_path(0) on {path_b}");
    s1.close("test B1 complete");

    // Subtest B2: Redundant duplication across both paths
    let s2 = client.connect(server_peer, addr_a).await?;
    s2.set_path_cost(PathId::new(0), cost_a);
    let path_b2 = s2
        .add_path(
            addr_b,
            Some(IpAddr::V4(nic_b.ipv4)),
            cost_b,
            MultipathPathStatus::Available,
        )
        .await?;
    let sent_on = s2.send_redundant(b"mp-redundant-ping").await?;
    println!("  [PASS] send_redundant transmitted on paths: {sent_on:?} (second={path_b2})");
    tokio::time::sleep(Duration::from_millis(100)).await;
    s2.close("test B2 complete");

    client.close();
    server.close();
    let _ = server_task.await;
    Ok(())
}

async fn run_watch_roaming(secs: u64) -> Result<(), Box<dyn std::error::Error>> {
    println!("\n=== Watching Live OS Interface Changes for {secs}s ===");
    println!("  (Toggle Wi-Fi or connect/disconnect tethering now.)");
    let watcher = InterfaceWatcher::start(WATCH_POLL_INTERVAL)?;
    let mut rx = watcher.subscribe();
    let started = Instant::now();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);

    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, rx.recv()).await {
            Ok(Ok(event)) => {
                println!("  [{:6.2}s] {event:?}", started.elapsed().as_secs_f64());
            }
            Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped))) => {
                println!(
                    "  [{:6.2}s] (dropped {skipped} events)",
                    started.elapsed().as_secs_f64()
                );
            }
            Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) | Err(_) => break,
        }
    }

    println!("  watch complete.");
    Ok(())
}

fn event_touches_interface(event: &InterfaceEvent, target: &str) -> bool {
    match event {
        InterfaceEvent::Added(iface) => iface.name == target,
        InterfaceEvent::Removed { name }
        | InterfaceEvent::AddressesChanged { name, .. }
        | InterfaceEvent::StateChanged { name, .. } => name == target,
    }
}

async fn probe_roamed_uplink(
    roamed: &NicCandidate,
    stun_addr: SocketAddr,
) -> Result<(SocketAddr, Duration), Box<dyn std::error::Error>> {
    let bind_addr = SocketAddr::V4(SocketAddrV4::new(roamed.ipv4, 0));
    let node = Node::builder()
        .bind_interface(roamed.iface.clone(), bind_addr)
        .build()?;
    println!(
        "  [OK]   Node::bind_interface succeeded on {} ({})",
        roamed.iface.name, roamed.ipv4
    );
    node.close();
    let _ = std::io::stdout().flush();

    let mut last_err: Option<String> = None;
    for attempt in 1..=ROAM_STUN_RETRIES {
        match bind_udp_to_interface(&roamed.iface, bind_addr) {
            Ok(std_sock) => match UdpSocket::from_std(std_sock) {
                Ok(sock) => {
                    let started = Instant::now();
                    match discover_reflexive_addr(&sock, stun_addr, ROAM_STUN_PER_TRY_TIMEOUT).await
                    {
                        Ok(reflexive) => return Ok((reflexive, started.elapsed())),
                        Err(err) => last_err = Some(err.to_string()),
                    }
                }
                Err(err) => last_err = Some(err.to_string()),
            },
            Err(err) => last_err = Some(err.to_string()),
        }
        println!(
            "  [RETRY {attempt}/{ROAM_STUN_RETRIES}] STUN probe on {} failed: {}",
            roamed.iface.name,
            last_err.as_deref().unwrap_or("unknown error")
        );
        let _ = std::io::stdout().flush();
        if attempt < ROAM_STUN_RETRIES {
            tokio::time::sleep(ROAM_STUN_RETRY_DELAY).await;
        }
    }

    Err(format!(
        "STUN probe on roamed interface {} ({}) failed after {ROAM_STUN_RETRIES} retries: {}",
        roamed.iface.name,
        roamed.ipv4,
        last_err.unwrap_or_else(|| String::from("unknown error"))
    )
    .into())
}

fn report_roam_result(
    base_reflexive: SocketAddr,
    roamed: &NicCandidate,
    new_reflexive: SocketAddr,
    stun_rtt: Duration,
    ip_ready: Option<Duration>,
    total_roam: Option<Duration>,
) {
    println!(
        "  ROAMED:      {} kind={:?} cost={:?} state={:?} local={} reflexive={new_reflexive} rtt={:.2}ms",
        roamed.iface.name,
        roamed.iface.kind,
        roamed.iface.cost,
        roamed.iface.state,
        roamed.ipv4,
        stun_rtt.as_secs_f64() * 1000.0
    );
    if new_reflexive.ip() == base_reflexive.ip() {
        println!(
            "  => NOTE: reflexive public IP remained {} across handoff.",
            new_reflexive.ip()
        );
    } else {
        println!(
            "  => CONFIRMED distinct physical uplink across Wi-Fi roaming! ({} -> {})",
            base_reflexive.ip(),
            new_reflexive.ip()
        );
    }
    if let Some(d) = ip_ready {
        println!("  ip_convergence={:.2}s", d.as_secs_f64());
    }
    if let Some(d) = total_roam {
        println!("  roam_to_stun_ready={:.2}s", d.as_secs_f64());
    }
    let _ = std::io::stdout().flush();
}

async fn run_roam_stun(
    candidates: &[NicCandidate],
    stun_server: &str,
    secs: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    println!("\n=== Live Single-NIC Wi-Fi Roaming Validation (--roam-stun {secs}s) ===");
    println!("  (Single-NIC handoff test; distinct from simultaneous dual-NIC validation.)");
    let Some(base) = candidates.first() else {
        return Err(String::from("no active physical IPv4 interface found for --roam-stun").into());
    };

    let stun_addr = tokio::net::lookup_host(stun_server)
        .await?
        .find(SocketAddr::is_ipv4)
        .ok_or_else(|| format!("failed to resolve IPv4 address for STUN server '{stun_server}'"))?;

    let base_bind = SocketAddr::V4(SocketAddrV4::new(base.ipv4, 0));
    let base_sock = UdpSocket::from_std(bind_udp_to_interface(&base.iface, base_bind)?)?;
    let base_started = Instant::now();
    let base_reflexive = discover_reflexive_addr(&base_sock, stun_addr, STUN_TIMEOUT).await?;
    let base_rtt = base_started.elapsed();

    println!(
        "  STUN server: {stun_server} -> {stun_addr}\n  BASELINE:    {} kind={:?} cost={:?} state={:?} local={} reflexive={base_reflexive} rtt={:.2}ms",
        base.iface.name,
        base.iface.kind,
        base.iface.cost,
        base.iface.state,
        base.ipv4,
        base_rtt.as_secs_f64() * 1000.0
    );
    let _ = std::io::stdout().flush();

    let watcher = InterfaceWatcher::start(WATCH_POLL_INTERVAL)?;
    let mut rx = watcher.subscribe();
    let watch_started = Instant::now();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    let mut roam_started: Option<Instant> = None;

    println!("READY: switch Wi-Fi to another network (e.g. phone hotspot) within {secs}s...");
    let _ = std::io::stdout().flush();

    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            println!("  [TIMEOUT] no new physical IPv4 address observed within {secs}s.");
            let _ = std::io::stdout().flush();
            return Ok(());
        }
        match tokio::time::timeout(remaining, rx.recv()).await {
            Ok(Ok(event)) => {
                println!(
                    "  [t={:6.2}s] {event:?}",
                    watch_started.elapsed().as_secs_f64()
                );
                if roam_started.is_none() && event_touches_interface(&event, &base.iface.name) {
                    roam_started = Some(Instant::now());
                }
                let _ = std::io::stdout().flush();
            }
            Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped))) => {
                println!(
                    "  [t={:6.2}s] (dropped {skipped} events)",
                    watch_started.elapsed().as_secs_f64()
                );
                let _ = std::io::stdout().flush();
            }
            Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) | Err(_) => {
                println!("  [TIMEOUT] no new physical IPv4 address observed within {secs}s.");
                let _ = std::io::stdout().flush();
                return Ok(());
            }
        }

        let current_candidates = select_physical_ipv4_candidates(&watcher.snapshot());
        if let Some(roamed) = current_candidates.iter().find(|c| c.ipv4 != base.ipv4) {
            let ip_ready = roam_started.as_ref().map(Instant::elapsed);
            let (new_reflexive, stun_rtt) = probe_roamed_uplink(roamed, stun_addr).await?;
            let total_roam = roam_started.as_ref().map(Instant::elapsed);
            report_roam_result(
                base_reflexive,
                roamed,
                new_reflexive,
                stun_rtt,
                ip_ready,
                total_roam,
            );
            return Ok(());
        }
    }
}

async fn run_listen_dual(
    port: u16,
    key_file: Option<&std::path::Path>,
    candidates: &[NicCandidate],
) -> Result<(), Box<dyn std::error::Error>> {
    let kp = match key_file {
        Some(path) => load_or_generate_keypair(path)?,
        None => Keypair::generate()?,
    };
    let peer_id = kp.peer_id();
    let server = MultipathNode::builder()
        .identity(kp)
        .bind_addr(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::UNSPECIFIED,
            port,
        )))
        .build()?;
    let listen_port = server.local_addr()?.port();
    println!("\n=== Cross-Device Dual-NIC Multipath Echo Server ===");
    println!("  PEER_ID={}", peer_id.to_hex());
    for cand in candidates {
        println!(
            "  LISTEN={} ({})",
            SocketAddr::from((cand.ipv4, listen_port)),
            cand.iface.name
        );
    }
    if candidates.is_empty() {
        println!("  LISTEN=0.0.0.0:{listen_port}");
    }
    let _ = std::io::stdout().flush();

    while let Ok(Some(session)) = server.accept().await {
        println!(
            "  accepted session {} from peer {}",
            session.id(),
            session.remote_peer().short_hex()
        );
        tokio::spawn(async move {
            while let Ok(mut stream) = session.accept_stream().await {
                let Ok(data) = stream.read_to_end(64 * 1024).await else {
                    break;
                };
                if stream.write_all(&data).await.is_err() || stream.finish().is_err() {
                    break;
                }
            }
        });
    }
    Ok(())
}

async fn run_connect_dual(opts: &ConnectDualOpts) -> Result<(), Box<dyn std::error::Error>> {
    let peer: PeerId = opts.peer_hex.parse()?;
    let addr_a: SocketAddr = opts.addr_a.parse()?;
    let addr_b: SocketAddr = opts.addr_b.parse()?;
    println!(
        "\n=== Cross-Device Dual-NIC Multipath Client ({}s) ===",
        opts.duration_secs
    );

    let client = MultipathNode::builder()
        .identity(Keypair::generate()?)
        .bind_addr(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)))
        .build()?;
    let mut locator = StaticPeerLocator::new();
    locator.insert(peer, addr_a);
    locator.insert(peer, addr_b);
    let session = client
        .connect_managed(
            peer,
            Arc::new(locator),
            EndpointFilterPolicy::local_testing(),
            RecoveryPolicy::default(),
            PathManagerConfig::default(),
        )
        .await?;
    let mut events = session.subscribe_events();
    let deadline = Instant::now() + Duration::from_secs(opts.duration_secs);
    let mut seq = 0_u64;

    while Instant::now() < deadline {
        while let Ok(ev) = events.try_recv() {
            println!("  event: {ev:?}");
        }
        seq += 1;
        let payload = format!("dual-echo-{seq}");
        let mut st = session.open_stream(StreamIntent::Interactive).await?;
        st.write_all(payload.as_bytes()).await?;
        st.finish()?;
        let reply = st.read_to_end(1024).await?;
        println!(
            "  [{seq}] echo={} paths={} state={:?}",
            String::from_utf8_lossy(&reply),
            session.path_snapshots().len(),
            session.state()
        );
        let _ = std::io::stdout().flush();
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    print_path_snapshots(&session);
    session.close("cross-device dual test complete");
    client.close();
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let opts = parse_args().map_err(std::io::Error::other)?;
    let interfaces = discover_interfaces()?;

    println!("=== Discovered OS Interfaces ===");
    for iface in &interfaces {
        println!(
            "  {:<10} idx={:?} kind={:?} cost={:?} state={:?} addrs={:?}",
            iface.name, iface.index, iface.kind, iface.cost, iface.state, iface.addrs
        );
    }

    let candidates = select_physical_ipv4_candidates(&interfaces);
    if let Some(port) = opts.listen_dual_port {
        return run_listen_dual(port, opts.key_file.as_deref(), &candidates).await;
    }
    if let Some(ref connect) = opts.connect_dual {
        return run_connect_dual(connect).await;
    }
    if let Some(secs) = opts.roam_stun_secs {
        let server = opts.stun_server.as_deref().unwrap_or(DEFAULT_STUN_SERVER);
        return run_roam_stun(&candidates, server, secs).await;
    }

    verify_if_bound_sockets(&candidates);

    if let Some(stun_server) = opts.stun_server.as_deref() {
        run_stun_probes(&candidates, stun_server).await?;
    }

    if candidates.len() >= 2 {
        let nic_a = &candidates[0];
        let nic_b = &candidates[1];
        run_test_a_migration(nic_a, nic_b).await?;
        run_test_b_multipath(nic_a, nic_b).await?;
    } else {
        println!(
            "\n=== Dual-NIC Tests Skipped ===\n  Found {} active physical IPv4 interface(s); at least 2 are required.\n  Not simulating a second NIC so results remain strictly honest.",
            candidates.len()
        );
    }

    if let Some(secs) = opts.watch_secs {
        run_watch_roaming(secs).await?;
    }

    Ok(())
}
