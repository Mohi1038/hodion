//! Integration tests for the production-hardening pass: replay protection on
//! signed relay registrations and LAN beacons.
//!
//! > **Environment label:** All tests run over loopback sockets.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hodion::{
    Keypair, LanBeacon, LanDiscoveryConfig, LanPeerLocator, PeerLocator, RelayClient,
    RelayClientConfig, RelayFrame, RelayServer, RelayServerConfig, decode_relay_frame,
    encode_relay_forward, encode_relay_register,
};
use tokio::net::UdpSocket;

fn ok_or_panic<T, E: std::fmt::Display>(res: Result<T, E>, ctx: &str) -> T {
    match res {
        Ok(v) => v,
        Err(err) => panic!("{ctx}: {err}"),
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn loopback() -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
}

#[tokio::test]
async fn relay_rejects_replayed_registration_and_does_not_rebind_slot() {
    let run = async {
        let server = ok_or_panic(
            RelayServer::start(loopback(), RelayServerConfig::default()).await,
            "relay start",
        );
        let relay_addr = server.local_addr();

        let victim = ok_or_panic(Keypair::generate(), "victim keygen");
        let (packet, nonce) = ok_or_panic(
            encode_relay_register(&victim, unix_now()),
            "encode register",
        );

        // Legitimate registration from socket A is accepted and acked.
        let sock_a = ok_or_panic(UdpSocket::bind(loopback()).await, "bind a");
        ok_or_panic(sock_a.send_to(&packet, relay_addr).await, "send a");
        let mut buf = [0_u8; 128];
        let recv = ok_or_panic(
            tokio::time::timeout(Duration::from_secs(2), sock_a.recv_from(&mut buf))
                .await
                .map_err(|_| "ack timeout"),
            "recv ack",
        );
        let (len, _) = ok_or_panic(recv, "recv ack io");
        let ack = ok_or_panic(
            decode_relay_frame(&buf[..len], unix_now(), 120, 30),
            "decode ack",
        );
        assert!(matches!(ack, RelayFrame::RegisteredAck { nonce: n } if n == nonce));

        // Attacker replays the captured bytes from a different address.
        let sock_b = ok_or_panic(UdpSocket::bind(loopback()).await, "bind b");
        ok_or_panic(sock_b.send_to(&packet, relay_addr).await, "send b");
        let replay_ack =
            tokio::time::timeout(Duration::from_millis(400), sock_b.recv_from(&mut buf)).await;
        assert!(
            replay_ack.is_err(),
            "replayed registration must not be acked"
        );

        // The attacker also cannot hijack the slot: a forward claiming to be
        // the victim from socket B is dropped because the slot is still A.
        let fwd = ok_or_panic(
            encode_relay_forward(victim.peer_id(), victim.peer_id(), b"hijack"),
            "encode forward",
        );
        ok_or_panic(sock_b.send_to(&fwd, relay_addr).await, "send fwd");
        tokio::time::sleep(Duration::from_millis(150)).await;

        let stats = server.stats();
        assert_eq!(stats.replay_rejected, 1, "stats: {stats:?}");
        assert_eq!(stats.forwarded_packets, 0, "stats: {stats:?}");
        assert!(stats.dropped_packets >= 2, "stats: {stats:?}");
        server.stop();
    };
    assert!(
        tokio::time::timeout(Duration::from_secs(15), run)
            .await
            .is_ok(),
        "relay replay test timed out"
    );
}

#[tokio::test]
async fn relay_replay_cache_fails_closed_when_full() {
    let run = async {
        let cfg = RelayServerConfig {
            replay_cache_entries: 2,
            ..RelayServerConfig::default()
        };
        let server = ok_or_panic(RelayServer::start(loopback(), cfg).await, "relay start");
        let relay_addr = server.local_addr();
        let sock = ok_or_panic(UdpSocket::bind(loopback()).await, "bind");

        let mut acked = 0_u32;
        for _ in 0..4 {
            let kp = ok_or_panic(Keypair::generate(), "keygen");
            let (packet, _) = ok_or_panic(encode_relay_register(&kp, unix_now()), "register");
            ok_or_panic(sock.send_to(&packet, relay_addr).await, "send");
            let mut buf = [0_u8; 128];
            if tokio::time::timeout(Duration::from_millis(300), sock.recv_from(&mut buf))
                .await
                .is_ok()
            {
                acked += 1;
            }
        }
        assert_eq!(
            acked, 2,
            "only cache capacity worth of registrations accepted"
        );
        assert_eq!(server.stats().replay_rejected, 2);
        server.stop();
    };
    assert!(
        tokio::time::timeout(Duration::from_secs(15), run)
            .await
            .is_ok(),
        "relay fail-closed test timed out"
    );
}

#[tokio::test]
async fn lan_locator_ignores_replayed_beacon_from_attacker_address() {
    let run = async {
        let victim = ok_or_panic(Keypair::generate(), "victim keygen");
        let observer_kp = ok_or_panic(Keypair::generate(), "observer keygen");
        let cfg = LanDiscoveryConfig {
            port: 47_957,
            interface: Ipv4Addr::LOCALHOST,
            multicast_loopback: true,
            announce_interval: Duration::from_secs(3600),
            peer_ttl: Duration::from_millis(600),
            ..LanDiscoveryConfig::default()
        };
        let observer = ok_or_panic(LanPeerLocator::start(observer_kp, 40_001, cfg), "observer");

        let beacon = ok_or_panic(
            LanBeacon::encode_signed(&victim, 41_000, unix_now()),
            "encode beacon",
        );
        let dest = SocketAddr::V4(SocketAddrV4::new(cfg.multicast_addr, cfg.port));
        let tx = ok_or_panic(
            hodion::bind_lan_multicast_socket(
                cfg.multicast_addr,
                cfg.port,
                Ipv4Addr::LOCALHOST,
                true,
            ),
            "bind tx",
        );
        tx.set_nonblocking(false).ok();

        // First delivery is accepted.
        ok_or_panic(tx.send_to(&beacon, dest), "send 1");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while observer.resolve(&victim.peer_id()).await.is_empty() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "first beacon never accepted"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        // Let the cache entry's discovery record expire, then replay the
        // byte-identical beacon: it must NOT re-populate the locator.
        tokio::time::sleep(Duration::from_millis(900)).await;
        assert_eq!(observer.resolve(&victim.peer_id()).await.len(), 0);
        ok_or_panic(tx.send_to(&beacon, dest), "send replay");
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(
            observer.resolve(&victim.peer_id()).await.is_empty(),
            "replayed beacon must be ignored"
        );

        // A fresh beacon (new nonce) from the same peer is still accepted.
        let fresh = ok_or_panic(
            LanBeacon::encode_signed(&victim, 41_000, unix_now()),
            "encode fresh",
        );
        ok_or_panic(tx.send_to(&fresh, dest), "send fresh");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while observer.resolve(&victim.peer_id()).await.is_empty() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "fresh beacon never accepted"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        observer.stop();
    };
    assert!(
        tokio::time::timeout(Duration::from_secs(20), run)
            .await
            .is_ok(),
        "LAN replay test timed out"
    );
}

#[tokio::test]
async fn relay_client_evicts_idle_tunnels_and_supports_remove_tunnel() {
    let run = async {
        let server = ok_or_panic(
            RelayServer::start(loopback(), RelayServerConfig::default()).await,
            "relay start",
        );
        let relay_addr = server.local_addr();
        let kp = ok_or_panic(Keypair::generate(), "client keygen");
        let cfg = RelayClientConfig {
            refresh_interval: Duration::from_millis(120),
            register_timeout: Duration::from_secs(2),
            max_tunnels: 2,
            tunnel_idle_ttl: Duration::from_millis(250),
        };
        let client = ok_or_panic(
            RelayClient::connect(
                kp,
                SocketAddr::from(([127, 0, 0, 1], 49_001)),
                relay_addr,
                cfg,
            )
            .await,
            "relay client connect",
        );

        let p1 = ok_or_panic(Keypair::generate(), "p1").peer_id();
        let p2 = ok_or_panic(Keypair::generate(), "p2").peer_id();
        let p3 = ok_or_panic(Keypair::generate(), "p3").peer_id();
        let p4 = ok_or_panic(Keypair::generate(), "p4").peer_id();

        let _ = ok_or_panic(client.tunnel_addr_for(p1).await, "p1 tunnel");
        let _ = ok_or_panic(client.tunnel_addr_for(p2).await, "p2 tunnel");
        assert_eq!(client.active_tunnels(), 2);
        // At capacity with two live tunnels, a 3rd peer is rejected.
        assert!(client.tunnel_addr_for(p3).await.is_err());

        // Explicit removal frees a slot immediately.
        assert!(client.remove_tunnel(p1));
        assert!(!client.remove_tunnel(p1));
        assert_eq!(client.active_tunnels(), 1);
        let _ = ok_or_panic(client.tunnel_addr_for(p3).await, "p3 tunnel");
        assert_eq!(client.active_tunnels(), 2);

        // Idle TTL expiry reaps both tunnels on refresh ticks.
        tokio::time::sleep(Duration::from_millis(550)).await;
        assert_eq!(client.active_tunnels(), 0);
        let _ = ok_or_panic(client.tunnel_addr_for(p4).await, "p4 tunnel");
        assert_eq!(client.active_tunnels(), 1);

        client.stop();
        server.stop();
    };
    assert!(
        tokio::time::timeout(Duration::from_secs(10), run)
            .await
            .is_ok(),
        "relay client idle eviction test timed out"
    );
}
