//! Phase 3 example: demonstrates live RFC 9000 QUIC connection migration over
//! a fresh OS-interface-pinned UDP socket while keeping an open bidirectional
//! stream alive.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use hodion::{HodionError, InterfaceKind, Node, StreamIntent, discover_interfaces};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let interfaces = discover_interfaces()?;
    let loopback = interfaces
        .into_iter()
        .find(|i| i.kind == InterfaceKind::Loopback && i.index.is_some())
        .ok_or("no loopback interface with OS index found")?;
    let bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));

    let server = Node::builder()
        .bind_interface(loopback.clone(), bind_addr)
        .build()?;
    let client = Node::builder()
        .bind_interface(loopback.clone(), bind_addr)
        .build()?;
    let server_peer = server.local_peer_id();
    let server_addr = server.local_addr()?;

    let server_handle = tokio::spawn(async move {
        let Some(session) = server.accept().await? else {
            return Ok::<Option<SocketAddr>, HodionError>(None);
        };
        let initial_remote = session.remote_addr();
        let mut stream = session.accept_stream().await?;
        let mut buf = [0_u8; 64];
        for _ in 0..2 {
            let Some(n) = stream.read(&mut buf).await? else {
                break;
            };
            stream.write_all(&buf[..n]).await?;
        }
        stream.finish()?;
        let final_remote = session.remote_addr();
        tracing::info!(%initial_remote, %final_remote, "server observed client migration");
        let _ = session.closed().await;
        server.close();
        Ok(Some(final_remote))
    });

    let session = client.connect(server_peer, server_addr).await?;
    let mut events = session.subscribe_events();
    let mut stream = session.open_stream(StreamIntent::Interactive).await?;

    let mut buf = [0_u8; 64];
    stream.write_all(b"before-migration").await?;
    let n1 = stream.read(&mut buf).await?.unwrap_or(0);
    println!(
        "before migration echo: {}",
        String::from_utf8_lossy(&buf[..n1])
    );

    let new_local = client.migrate_session_to_interface(&session, &loopback, bind_addr)?;
    println!("migrated local socket to: {new_local}");

    while let Ok(ev) = events.try_recv() {
        println!("client event: {ev:?}");
    }

    stream.write_all(b"after-migration").await?;
    let n2 = stream.read(&mut buf).await?.unwrap_or(0);
    println!(
        "after migration echo: {}",
        String::from_utf8_lossy(&buf[..n2])
    );
    stream.finish()?;

    session.close("migration example complete");
    client.close();
    let server_seen = server_handle.await??;
    println!("server observed migrated remote_addr: {server_seen:?}");
    Ok(())
}
