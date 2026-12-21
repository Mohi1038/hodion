//! Minimal Phase 1 example: two nodes establish a mutually authenticated
//! single-path QUIC session by `PeerId`, exchange a bidirectional stream
//! message and an unreliable datagram, observe lifecycle events, and shut down
//! cleanly.

use bytes::Bytes;
use hodion::{HodionError, Node, StreamIntent};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let server = Node::builder().build()?;
    let client = Node::builder().build()?;
    let server_addr = server.local_addr()?;
    let server_peer = server.local_peer_id();
    let client_peer = client.local_peer_id();

    let server_handle = tokio::spawn(async move {
        let Some(session) = server.accept().await? else {
            return Ok::<(), HodionError>(());
        };
        assert_eq!(session.remote_peer(), client_peer);
        let mut events = session.subscribe_events();

        let mut stream = session.accept_stream().await?;
        let payload = stream.read_to_end(1024).await?;
        tracing::info!(msg = %String::from_utf8_lossy(&payload), "server received stream");
        stream.write_all(b"pong").await?;
        stream.finish()?;

        let dgram = session.recv_datagram().await?;
        tracing::info!(msg = %String::from_utf8_lossy(&dgram), "server received datagram");
        session.send_datagram(Bytes::from_static(b"dgram-pong"))?;

        let reason = session.closed().await;
        tracing::info!(?reason, "server observed session close");
        while let Ok(ev) = events.try_recv() {
            tracing::info!(?ev, "server session event");
        }
        server.close();
        Ok(())
    });

    let session = client.connect(server_peer, server_addr).await?;
    let mut client_events = session.subscribe_events();

    let mut stream = session.open_stream(StreamIntent::Interactive).await?;
    stream.write_all(b"ping").await?;
    stream.finish()?;
    let reply = stream.read_to_end(1024).await?;
    println!("stream reply: {}", String::from_utf8_lossy(&reply));

    session.send_datagram(Bytes::from_static(b"dgram-ping"))?;
    let dgram_reply = session.recv_datagram().await?;
    println!("datagram reply: {}", String::from_utf8_lossy(&dgram_reply));

    session.close("example complete");
    while let Ok(ev) = client_events.try_recv() {
        println!("client event: {ev:?}");
    }
    client.close();

    server_handle.await??;
    Ok(())
}
