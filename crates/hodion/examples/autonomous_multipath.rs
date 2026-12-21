//! Demonstrates `MultipathNode::connect_managed` autonomously opening a
//! backup path, detecting a simulated path blackhole via probe failures,
//! abandoning the failed path (`PATH_ABANDON`), and continuing traffic over
//! the surviving path without manual intervention.
//!
//! > **Environment label:** Runs over loopback UDP and the **simulated**
//! > [`hodion::sim::ImpairmentProxy`].

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use hodion::sim::{ImpairmentProxy, LinkProfile};
use hodion::{
    EndpointFilterPolicy, Keypair, MultipathNode, PathHealthConfig, PathId, PathManagerConfig,
    ProbePolicy, RecoveryPolicy, SessionEvent, SessionState, StaticPeerLocator, StreamIntent,
};

fn demo_path_manager_config() -> PathManagerConfig {
    PathManagerConfig {
        health_poll_interval: Duration::from_millis(50),
        interface_poll_interval: Duration::from_secs(1),
        max_managed_paths: 4,
        candidate_retry_cooldown: Duration::from_secs(5),
        auto_open_candidates: true,
        auto_demote_degraded: true,
        auto_close_failed: true,
        health: PathHealthConfig {
            suspect_silence: Duration::from_millis(300),
            suspect_probe_failures: 2,
            failed_probe_failures: 3,
            ..PathHealthConfig::default()
        },
        probe: ProbePolicy {
            base_interval: Duration::from_millis(80),
            validation_interval: Duration::from_millis(120),
            max_interval: Duration::from_millis(250),
            ..ProbePolicy::default()
        },
        ..PathManagerConfig::default()
    }
}

fn spawn_echo_server(server: MultipathNode) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if let Ok(Some(session)) = server.accept().await {
            let s_stream = session.clone();
            let stream_task = tokio::spawn(async move {
                while let Ok(mut stream) = s_stream.accept_stream().await {
                    if let Ok(data) = stream.read_to_end(4096).await {
                        let _ = stream.write_all(&data).await;
                        let _ = stream.finish();
                    }
                }
            });
            let s_dgram = session.clone();
            let dgram_task = tokio::spawn(async move {
                while let Ok(dgram) = s_dgram.recv_datagram().await {
                    if s_dgram.send_datagram(dgram).is_err() {
                        break;
                    }
                }
            });
            let _ = session.closed().await;
            stream_task.abort();
            dgram_task.abort();
        }
    })
}

async fn echo_stream(
    session: &hodion::MultipathSession,
    payload: &[u8],
) -> Result<Vec<u8>, hodion::HodionError> {
    let mut stream = session.open_stream(StreamIntent::Interactive).await?;
    stream.write_all(payload).await?;
    stream.finish()?;
    stream.read_to_end(1024).await
}

async fn wait_for_active_recovery(
    session: &hodion::MultipathSession,
    events: &mut tokio::sync::broadcast::Receiver<SessionEvent>,
) {
    if session.state() == SessionState::Active {
        return;
    }
    println!(
        "waiting for surviving path recovery (current state: {})",
        session.state()
    );
    while let Ok(ev) = events.recv().await {
        match ev {
            SessionEvent::PathStateChanged { path_id, from, to } => {
                println!("event: PathStateChanged({path_id}: {from} -> {to})");
            }
            SessionEvent::StateChanged {
                to: SessionState::Active,
                ..
            } => break,
            _ => {}
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let server_kp = Keypair::generate()?;
    let server_peer = server_kp.peer_id();
    let client_kp = Keypair::generate()?;

    let server = MultipathNode::builder().identity(server_kp).build()?;
    let server_addr = server.local_addr()?;
    let client = MultipathNode::builder().identity(client_kp).build()?;

    let proxy_a = ImpairmentProxy::start(
        server_addr,
        LinkProfile {
            base_latency: Duration::from_millis(10),
            ..LinkProfile::default()
        },
        101,
    )
    .await?;
    let proxy_b = ImpairmentProxy::start(
        server_addr,
        LinkProfile {
            base_latency: Duration::from_millis(25),
            ..LinkProfile::default()
        },
        202,
    )
    .await?;

    let mut locator = StaticPeerLocator::new();
    locator.insert(server_peer, proxy_a.proxy_addr());
    locator.insert(server_peer, proxy_b.proxy_addr());
    let server_task = spawn_echo_server(server.clone());

    let session = client
        .connect_managed(
            server_peer,
            Arc::new(locator),
            EndpointFilterPolicy::local_testing(),
            RecoveryPolicy::default(),
            demo_path_manager_config(),
        )
        .await?;
    let mut events = session.subscribe_events();

    while let Ok(ev) = events.recv().await {
        if let SessionEvent::PathOpened {
            path_id,
            remote_addr,
        } = ev
        {
            println!("event: PathOpened({path_id}, {remote_addr})");
            if remote_addr == proxy_b.proxy_addr() {
                break;
            }
        }
    }

    let reply1 = echo_stream(&session, b"before-blackhole").await?;
    println!(
        "stream before blackhole: {}",
        String::from_utf8_lossy(&reply1)
    );

    session.send_datagram(Bytes::from_static(b"hello-dgram"))?;
    let dgram = session.recv_datagram().await?;
    println!("datagram echo: {}", String::from_utf8_lossy(&dgram));

    println!("blackholing primary proxy {}", proxy_a.proxy_addr());
    proxy_a.set_blackhole(true);

    while let Ok(ev) = events.recv().await {
        match ev {
            SessionEvent::PathStateChanged { path_id, from, to } => {
                println!("event: PathStateChanged({path_id}: {from} -> {to})");
            }
            SessionEvent::PathClosed { path_id } => {
                println!("event: PathClosed({path_id})");
                if path_id == PathId::new(0) {
                    break;
                }
            }
            _ => {}
        }
    }

    wait_for_active_recovery(&session, &mut events).await;

    assert_eq!(session.state(), SessionState::Active);
    let reply2 = echo_stream(&session, b"after-failover").await?;
    assert_eq!(reply2, b"after-failover");
    println!(
        "stream after failover: {}",
        String::from_utf8_lossy(&reply2)
    );

    session.close("autonomous multipath demo complete");
    client.close();
    server.close();
    let _ = server_task.await;
    Ok(())
}
