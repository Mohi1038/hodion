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
//!
//! Usage:
//! ```text
//! cargo run -p hodion --example physical_dual_nic --offline
//! cargo run -p hodion --example physical_dual_nic --offline -- --stun
//! cargo run -p hodion --example physical_dual_nic --offline -- --stun stun.l.google.com:19302
//! cargo run -p hodion --example physical_dual_nic --offline -- --watch-roaming 15
//! ```

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

use hodion::{
    InterfaceKind, InterfaceOperationalState, InterfaceWatcher, Keypair, MultipathNode,
    MultipathPathStatus, NetworkInterface, Node, PathId, SessionEvent, StreamIntent,
    bind_udp_to_interface, discover_interfaces, discover_reflexive_addr,
    interface_cost_to_path_cost,
};
use tokio::net::UdpSocket;

const DEFAULT_STUN_SERVER: &str = "stun.l.google.com:19302";
const STUN_TIMEOUT: Duration = Duration::from_secs(3);
const WATCH_POLL_INTERVAL: Duration = Duration::from_millis(250);

struct CliOptions {
    stun_server: Option<String>,
    watch_secs: Option<u64>,
}

struct NicCandidate {
    iface: NetworkInterface,
    ipv4: Ipv4Addr,
}

fn parse_args() -> Result<CliOptions, String> {
    let mut stun_server = None;
    let mut watch_secs = None;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--stun" => {
                if let Some(next) = args.get(i + 1)
                    && !next.starts_with("--")
                {
                    stun_server = Some(next.clone());
                    i += 1;
                } else {
                    stun_server = Some(String::from(DEFAULT_STUN_SERVER));
                }
            }
            "--watch-roaming" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| String::from("--watch-roaming requires <secs>"))?;
                let secs = raw
                    .parse::<u64>()
                    .map_err(|err| format!("invalid --watch-roaming value '{raw}': {err}"))?;
                watch_secs = Some(secs);
                i += 1;
            }
            "--help" | "-h" => {
                println!(
                    "Usage: physical_dual_nic [--stun [host:port]] [--watch-roaming <secs>]"
                );
                std::process::exit(0);
            }
            other => {
                return Err(format!("unknown argument: {other}"));
            }
        }
        i += 1;
    }
    Ok(CliOptions {
        stun_server,
        watch_secs,
    })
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

    let migrated_sock = std::net::UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(nic_b.ipv4, 0)))?;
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
            println!(
                "  event PathMigrated: {from_local} -> {to_local} (remote={remote_addr})"
            );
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
