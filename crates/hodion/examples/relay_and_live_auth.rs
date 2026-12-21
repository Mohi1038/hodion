//! Demonstrates live allow-list rotation (`DynamicAuthPolicy`) without
//! restarting a node, plus an end-to-end-encrypted `MultipathSession`
//! carried over HODION's opaque UDP `RelayServer` / `RelayClient`.
//!
//! > **Environment label:** Runs over loopback sockets (`lo0`).

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use hodion::{
    Keypair, MultipathConfig, MultipathNode, PeerAuthPolicy, RelayClient, RelayClientConfig,
    RelayServer, RelayServerConfig, StreamIntent,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let loopback = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    let relay = RelayServer::start(loopback, RelayServerConfig::default()).await?;

    let server_kp = Keypair::generate()?;
    let server_peer = server_kp.peer_id();
    let client_kp = Keypair::generate()?;
    let client_peer = client_kp.peer_id();

    let server_cfg = MultipathConfig {
        auth_policy: PeerAuthPolicy::allow_list([]),
        ..MultipathConfig::default()
    };
    let server = MultipathNode::builder()
        .identity(server_kp.clone())
        .multipath_config(server_cfg)
        .build()?;
    let client = MultipathNode::builder()
        .identity(client_kp.clone())
        .build()?;

    let server_relay = RelayClient::connect(
        server_kp,
        server.local_addr()?,
        relay.local_addr(),
        RelayClientConfig::default(),
    )
    .await?;
    let client_relay = RelayClient::connect(
        client_kp,
        client.local_addr()?,
        relay.local_addr(),
        RelayClientConfig::default(),
    )
    .await?;
    let relay_tunnel = client_relay.tunnel_addr_for(server_peer).await?;

    println!(
        "server allow-list initially contains client: {}",
        server.auth_policy().is_allowed(&client_peer)
    );
    let _ = server.auth_policy().allow_peer(client_peer);
    println!(
        "after live grant (no restart), allowed: {}",
        server.auth_policy().is_allowed(&client_peer)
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

    let session = client.connect(server_peer, relay_tunnel).await?;
    let mut stream = session.open_stream(StreamIntent::Interactive).await?;
    stream.write_all(b"encrypted-over-opaque-relay").await?;
    stream.finish()?;
    let reply = stream.read_to_end(1024).await?;
    println!("relay stream echo: {}", String::from_utf8_lossy(&reply));
    println!("relay stats: {:?}", relay.stats());

    let _ = server.auth_policy().revoke_peer(&client_peer);
    println!(
        "after live revoke (no restart), allowed: {}",
        server.auth_policy().is_allowed(&client_peer)
    );

    session.close("relay example done");
    client_relay.stop();
    server_relay.stop();
    relay.stop();
    client.close();
    server.close();
    let _ = server_task.await;
    Ok(())
}
