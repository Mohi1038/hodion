//! Demonstrates macOS native NIC/metered discovery, Ed25519-signed LAN
//! multicast peer discovery (`LanPeerLocator`), RFC 5389 STUN reflexive
//! address discovery, and signed UDP hole punching handed straight into
//! `MultipathNode`.
//!
//! > **Environment label:** Interface listing queries real OS metadata.
//! > Multicast, STUN, and hole-punch steps run over loopback (`lo0`).

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use hodion::{
    EndpointFilterPolicy, HolePunchConfig, Keypair, LanDiscoveryConfig, LanPeerLocator,
    MultipathNode, PeerLocator, StreamIntent, discover_interfaces, probe_nat_mapping,
    punch_udp_hole, spawn_local_stun_server,
};
use tokio::net::UdpSocket;

async fn demo_lan_discovery() -> Result<(), Box<dyn std::error::Error>> {
    let server_kp = Keypair::generate()?;
    let server_peer = server_kp.peer_id();
    let client_kp = Keypair::generate()?;

    let server = MultipathNode::builder()
        .identity(server_kp.clone())
        .build()?;
    let server_port = server.local_addr()?.port();
    let client = MultipathNode::builder()
        .identity(client_kp.clone())
        .build()?;
    let client_port = client.local_addr()?.port();

    let cfg = LanDiscoveryConfig {
        port: 47_956,
        interface: Ipv4Addr::LOCALHOST,
        multicast_loopback: true,
        announce_interval: Duration::from_millis(50),
        peer_ttl: Duration::from_secs(5),
        ..LanDiscoveryConfig::default()
    };
    let server_lan = LanPeerLocator::start(server_kp, server_port, cfg)?;
    let client_lan = LanPeerLocator::start(client_kp, client_port, cfg)?;

    while client_lan.resolve(&server_peer).await.is_empty() {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    println!(
        "LAN discovered {} peers (server {})",
        client_lan.discovered_peers().len(),
        server_peer.short_hex()
    );

    let server_clone = server.clone();
    let server_task = tokio::spawn(async move {
        if let Ok(Some(session)) = server_clone.accept().await
            && let Ok(mut stream) = session.accept_stream().await
            && let Ok(data) = stream.read_to_end(1024).await
        {
            let _ = stream.write_all(&data).await;
            let _ = stream.finish();
            let _ = session.closed().await;
        }
    });

    let session = client
        .connect_peer(
            server_peer,
            &client_lan,
            &EndpointFilterPolicy::local_testing(),
        )
        .await?;
    let mut stream = session.open_stream(StreamIntent::Interactive).await?;
    stream.write_all(b"hello-via-lan-beacon").await?;
    stream.finish()?;
    let reply = stream.read_to_end(1024).await?;
    println!("LAN stream echo: {}", String::from_utf8_lossy(&reply));

    session.close("lan demo complete");
    client_lan.stop();
    server_lan.stop();
    client.close();
    server.close();
    let _ = server_task.await;
    Ok(())
}

async fn demo_stun_and_hole_punch() -> Result<(), Box<dyn std::error::Error>> {
    let loopback = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    let (stun1, abort1) = spawn_local_stun_server(loopback).await?;
    let (stun2, abort2) = spawn_local_stun_server(loopback).await?;

    let kp_a = Keypair::generate()?;
    let kp_b = Keypair::generate()?;
    let sock_a = UdpSocket::bind(loopback).await?;
    let sock_b = UdpSocket::bind(loopback).await?;

    let probe = probe_nat_mapping(&sock_a, stun1, Some(stun2), Duration::from_secs(2)).await?;
    println!(
        "STUN probe: local={} reflexive={} mapping={:?}",
        probe.local_addr, probe.reflexive_addr, probe.mapping
    );

    let cands_b = [sock_b.local_addr()?];
    let cands_a = [sock_a.local_addr()?];
    let punch_cfg = HolePunchConfig::default();
    let (res_a, res_b) = tokio::join!(
        punch_udp_hole(&sock_a, &kp_a, kp_b.peer_id(), &cands_b, &punch_cfg),
        punch_udp_hole(&sock_b, &kp_b, kp_a.peer_id(), &cands_a, &punch_cfg),
    );
    let peer_b_addr = res_a?;
    let _ = res_b?;
    println!("UDP hole punched toward {peer_b_addr}");

    let node_a = MultipathNode::builder()
        .identity(kp_a)
        .udp_socket(sock_a.into_std()?)
        .build()?;
    let node_b = MultipathNode::builder()
        .identity(kp_b.clone())
        .udp_socket(sock_b.into_std()?)
        .build()?;

    let node_b_clone = node_b.clone();
    let server_task = tokio::spawn(async move {
        if let Ok(Some(session)) = node_b_clone.accept().await
            && let Ok(mut stream) = session.accept_stream().await
            && let Ok(data) = stream.read_to_end(1024).await
        {
            let _ = stream.write_all(&data).await;
            let _ = stream.finish();
            let _ = session.closed().await;
        }
    });

    let session = node_a.connect(kp_b.peer_id(), peer_b_addr).await?;
    let mut stream = session.open_stream(StreamIntent::Interactive).await?;
    stream.write_all(b"hello-via-punched-socket").await?;
    stream.finish()?;
    let reply = stream.read_to_end(1024).await?;
    println!(
        "hole-punched stream echo: {}",
        String::from_utf8_lossy(&reply)
    );

    session.close("nat demo complete");
    node_a.close();
    node_b.close();
    let _ = server_task.await;
    abort1.abort();
    abort2.abort();
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("=== Local OS Interfaces ===");
    for iface in discover_interfaces()? {
        println!(
            "  {:<10} kind={:?} cost={:?} state={:?} addrs={:?}",
            iface.name, iface.kind, iface.cost, iface.state, iface.addrs
        );
    }

    println!("\n=== Signed LAN Multicast Discovery ===");
    demo_lan_discovery().await?;

    println!("\n=== STUN Discovery & Signed UDP Hole Punching ===");
    demo_stun_and_hole_punch().await?;
    Ok(())
}
