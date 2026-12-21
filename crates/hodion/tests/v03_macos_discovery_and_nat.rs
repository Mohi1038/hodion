//! Integration tests for macOS native NIC/metered classification, signed LAN
//! multicast discovery, RFC 5389 STUN reflexive discovery, and signed UDP hole
//! punching with direct handover into `MultipathNode`.
//!
//! > **Environment label:** Multicast, STUN, and hole-punch tests run over
//! > loopback (`lo0`). Interface discovery queries real local OS metadata.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use bytes::Bytes;
use hodion::sim::{ImpairmentProxy, LinkProfile};
use hodion::{
    EndpointFilterPolicy, HolePunchConfig, InterfaceCost, InterfaceKind, Keypair, LAN_BEACON_LEN,
    LanDiscoveryConfig, LanPeerLocator, MultipathNode, NatMappingBehavior, PathCost, PathId,
    PeerLocator, StreamIntent, discover_interfaces, interface_cost_to_path_cost, probe_nat_mapping,
    punch_udp_hole, spawn_local_stun_server,
};
use tokio::net::UdpSocket;

fn ok_or_panic<T, E: std::fmt::Display>(res: Result<T, E>, ctx: &str) -> T {
    match res {
        Ok(v) => v,
        Err(err) => panic!("{ctx}: {err}"),
    }
}

#[tokio::test]
async fn macos_interface_discovery_and_path_cost_mapping() {
    let run = async {
        let interfaces = ok_or_panic(discover_interfaces(), "discover_interfaces");
        let lo = interfaces
            .iter()
            .find(|i| i.kind == InterfaceKind::Loopback)
            .unwrap_or_else(|| panic!("expected loopback interface: {interfaces:?}"));
        assert_eq!(lo.cost, InterfaceCost::Unmetered);
        assert_eq!(interface_cost_to_path_cost(lo.cost), PathCost::Unmetered);
        assert_eq!(
            interface_cost_to_path_cost(InterfaceCost::Metered),
            PathCost::Metered
        );
        assert_eq!(
            interface_cost_to_path_cost(InterfaceCost::Unknown),
            PathCost::Unknown
        );

        #[cfg(target_os = "macos")]
        if let Some(en0) = interfaces.iter().find(|i| i.name == "en0") {
            assert!(
                matches!(en0.kind, InterfaceKind::Wifi | InterfaceKind::Ethernet),
                "expected macOS en0 to be classified as Wifi or Ethernet via networksetup, got {:?}",
                en0.kind
            );
        }

        // Verify interface cost propagates to PathId(0) on MultipathSession.
        let mut metered_lo = lo.clone();
        metered_lo.cost = InterfaceCost::Metered;
        let server = ok_or_panic(MultipathNode::builder().build(), "server build");
        let server_addr = ok_or_panic(server.local_addr(), "server addr");
        let server_peer = server.local_peer_id();
        let loopback = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        #[cfg(target_os = "windows")]
        let client = {
            let prebound = ok_or_panic(std::net::UdpSocket::bind(loopback), "bind prebound udp");
            ok_or_panic(prebound.set_nonblocking(true), "set_nonblocking");
            ok_or_panic(
                MultipathNode::builder()
                    .udp_socket(prebound)
                    .bind_interface(metered_lo, loopback)
                    .build(),
                "client build",
            )
        };
        #[cfg(not(target_os = "windows"))]
        let client = ok_or_panic(
            MultipathNode::builder()
                .bind_interface(metered_lo, loopback)
                .build(),
            "client build",
        );

        let server_clone = server.clone();
        let server_task = tokio::spawn(async move {
            if let Ok(Some(s)) = server_clone.accept().await {
                let _ = s.closed().await;
            }
        });

        let session = ok_or_panic(client.connect(server_peer, server_addr).await, "connect");
        let snaps = session.path_snapshots();
        let p0 = snaps
            .iter()
            .find(|s| s.id == PathId::new(0))
            .unwrap_or_else(|| panic!("expected path 0 snapshot: {snaps:?}"));
        assert_eq!(p0.cost, PathCost::Metered);

        session.close("done");
        client.close();
        server.close();
        let _ = server_task.await;
    };

    assert!(
        tokio::time::timeout(Duration::from_secs(15), run)
            .await
            .is_ok(),
        "macOS interface discovery test timed out"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn lan_peer_locator_discovers_authenticated_peer_and_ignores_forged_beacons() {
    let run = async {
        let server_kp = ok_or_panic(Keypair::generate(), "server keygen");
        let server_peer = server_kp.peer_id();
        let client_kp = ok_or_panic(Keypair::generate(), "client keygen");

        let server = ok_or_panic(
            MultipathNode::builder().identity(server_kp.clone()).build(),
            "server build",
        );
        let server_port = ok_or_panic(server.local_addr(), "server addr").port();
        let client = ok_or_panic(
            MultipathNode::builder().identity(client_kp.clone()).build(),
            "client build",
        );
        let client_port = ok_or_panic(client.local_addr(), "client addr").port();

        let lan_cfg = LanDiscoveryConfig {
            port: 47_955,
            interface: Ipv4Addr::LOCALHOST,
            multicast_loopback: true,
            announce_interval: Duration::from_millis(50),
            peer_ttl: Duration::from_secs(5),
            ..LanDiscoveryConfig::default()
        };

        let server_lan = ok_or_panic(
            LanPeerLocator::start(server_kp, server_port, lan_cfg),
            "server lan start",
        );
        let client_lan = ok_or_panic(
            LanPeerLocator::start(client_kp, client_port, lan_cfg),
            "client lan start",
        );

        // Inject a forged fixed-length beacon into the multicast group; it must be ignored.
        let rogue_sock = ok_or_panic(
            UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).await,
            "rogue bind",
        );
        let mut forged = [0x42_u8; LAN_BEACON_LEN];
        forged[..4].copy_from_slice(b"HDN1");
        forged[4] = 1;
        let _ = rogue_sock
            .send_to(
                &forged,
                SocketAddr::V4(SocketAddrV4::new(lan_cfg.multicast_addr, lan_cfg.port)),
            )
            .await;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while client_lan.resolve(&server_peer).await.is_empty() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "client LAN locator did not discover server"
            );
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let peers = client_lan.discovered_peers();
        assert_eq!(
            peers.len(),
            1,
            "forged beacon must not populate peer cache: {peers:?}"
        );
        assert_eq!(peers[0].0, server_peer);
        assert_eq!(peers[0].1.port(), server_port);

        let server_clone = server.clone();
        let server_task = tokio::spawn(async move {
            if let Ok(Some(session)) = server_clone.accept().await
                && let Ok(mut stream) = session.accept_stream().await
            {
                let data = ok_or_panic(stream.read_to_end(1024).await, "server read");
                ok_or_panic(stream.write_all(&data).await, "server write");
                ok_or_panic(stream.finish(), "server finish");
                let _ = session.closed().await;
            }
        });

        let session = ok_or_panic(
            client
                .connect_peer(
                    server_peer,
                    &client_lan,
                    &EndpointFilterPolicy::local_testing(),
                )
                .await,
            "connect_peer via LanPeerLocator",
        );
        let mut stream = ok_or_panic(
            session.open_stream(StreamIntent::Interactive).await,
            "open stream",
        );
        ok_or_panic(stream.write_all(b"lan-hello").await, "client write");
        ok_or_panic(stream.finish(), "client finish");
        let reply = ok_or_panic(stream.read_to_end(1024).await, "client read");
        assert_eq!(reply, b"lan-hello");

        session.close("lan test done");
        client_lan.stop();
        server_lan.stop();
        client.close();
        server.close();
        let _ = server_task.await;
    };

    assert!(
        tokio::time::timeout(Duration::from_secs(15), run)
            .await
            .is_ok(),
        "LAN peer locator test timed out"
    );
}

#[tokio::test]
async fn stun_reflexive_discovery_and_nat_mapping_classification() {
    let run = async {
        let loopback = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        let (stun1, abort1) = ok_or_panic(spawn_local_stun_server(loopback).await, "stun1");
        let (stun2, abort2) = ok_or_panic(spawn_local_stun_server(loopback).await, "stun2");

        // Direct loopback socket sees its own address from both STUN servers.
        let direct_sock = ok_or_panic(UdpSocket::bind(loopback).await, "direct bind");
        let direct_local = ok_or_panic(direct_sock.local_addr(), "direct local");
        let direct_probe = ok_or_panic(
            probe_nat_mapping(&direct_sock, stun1, Some(stun2), Duration::from_secs(2)).await,
            "direct probe",
        );
        assert_eq!(direct_probe.reflexive_addr, direct_local);
        assert_eq!(direct_probe.secondary_reflexive_addr, Some(direct_local));
        assert_eq!(direct_probe.mapping, NatMappingBehavior::Direct);

        // Two separate forwarding proxies simulate address/port-dependent NAT mapping.
        let proxy1 = ok_or_panic(
            ImpairmentProxy::start(stun1, LinkProfile::default(), 1).await,
            "proxy1",
        );
        let proxy2 = ok_or_panic(
            ImpairmentProxy::start(stun2, LinkProfile::default(), 2).await,
            "proxy2",
        );
        let nat_sock = ok_or_panic(UdpSocket::bind(loopback).await, "nat bind");
        let nat_probe = ok_or_panic(
            probe_nat_mapping(
                &nat_sock,
                proxy1.proxy_addr(),
                Some(proxy2.proxy_addr()),
                Duration::from_secs(2),
            )
            .await,
            "nat probe",
        );
        assert_ne!(nat_probe.reflexive_addr, nat_probe.local_addr);
        assert_eq!(
            nat_probe.mapping,
            NatMappingBehavior::AddressOrPortDependent
        );

        abort1.abort();
        abort2.abort();
    };

    assert!(
        tokio::time::timeout(Duration::from_secs(15), run)
            .await
            .is_ok(),
        "STUN discovery test timed out"
    );
}

#[tokio::test]
async fn udp_hole_punch_and_handover_to_multipath_node() {
    let run = async {
        let loopback = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        let kp_a = ok_or_panic(Keypair::generate(), "kp_a");
        let kp_b = ok_or_panic(Keypair::generate(), "kp_b");
        let peer_a = kp_a.peer_id();
        let peer_b = kp_b.peer_id();

        let sock_a = ok_or_panic(UdpSocket::bind(loopback).await, "sock_a bind");
        let sock_b = ok_or_panic(UdpSocket::bind(loopback).await, "sock_b bind");
        let addr_a = ok_or_panic(sock_a.local_addr(), "addr_a");
        let addr_b = ok_or_panic(sock_b.local_addr(), "addr_b");

        // Inject a bogus packet toward peer B; hole punching must ignore it.
        let noise_sock = ok_or_panic(UdpSocket::bind(loopback).await, "noise bind");
        let _ = noise_sock.send_to(b"not-a-valid-punch-probe", addr_b).await;

        let punch_cfg = HolePunchConfig {
            interval: Duration::from_millis(30),
            max_rounds: 20,
            timeout: Duration::from_secs(3),
        };
        let cands_b = [addr_b];
        let cands_a = [addr_a];
        let (res_a, res_b) = tokio::join!(
            punch_udp_hole(&sock_a, &kp_a, peer_b, &cands_b, &punch_cfg),
            punch_udp_hole(&sock_b, &kp_b, peer_a, &cands_a, &punch_cfg),
        );
        assert_eq!(ok_or_panic(res_a, "punch a"), addr_b);
        assert_eq!(ok_or_panic(res_b, "punch b"), addr_a);

        // Hand both punched sockets straight into MultipathNode instances.
        let std_a = ok_or_panic(sock_a.into_std(), "into_std a");
        let std_b = ok_or_panic(sock_b.into_std(), "into_std b");
        let node_a = ok_or_panic(
            MultipathNode::builder()
                .identity(kp_a)
                .udp_socket(std_a)
                .build(),
            "node_a build",
        );
        let node_b = ok_or_panic(
            MultipathNode::builder()
                .identity(kp_b)
                .udp_socket(std_b)
                .build(),
            "node_b build",
        );

        let node_b_clone = node_b.clone();
        let server_task = tokio::spawn(async move {
            let Some(session) = ok_or_panic(node_b_clone.accept().await, "node_b accept") else {
                panic!("expected incoming punched session");
            };
            let mut stream = ok_or_panic(session.accept_stream().await, "accept stream");
            let data = ok_or_panic(stream.read_to_end(1024).await, "server read");
            ok_or_panic(stream.write_all(&data).await, "server write");
            ok_or_panic(stream.finish(), "server finish");
            let dgram = ok_or_panic(session.recv_datagram().await, "server recv dgram");
            ok_or_panic(session.send_datagram(dgram), "server echo dgram");
            let _ = session.closed().await;
        });

        let session = ok_or_panic(node_a.connect(peer_b, addr_b).await, "connect punched");
        let mut stream = ok_or_panic(
            session.open_stream(StreamIntent::Interactive).await,
            "open punched stream",
        );
        ok_or_panic(stream.write_all(b"punched-ok").await, "write punched");
        ok_or_panic(stream.finish(), "finish punched");
        assert_eq!(
            ok_or_panic(stream.read_to_end(1024).await, "read punched"),
            b"punched-ok"
        );

        ok_or_panic(
            session.send_datagram(Bytes::from_static(b"punched-dgram")),
            "send punched dgram",
        );
        assert_eq!(
            ok_or_panic(session.recv_datagram().await, "recv punched dgram").as_ref(),
            b"punched-dgram"
        );

        session.close("punch test done");
        node_a.close();
        node_b.close();
        let _ = server_task.await;
    };

    assert!(
        tokio::time::timeout(Duration::from_secs(15), run)
            .await
            .is_ok(),
        "UDP hole punch handover test timed out"
    );
}
