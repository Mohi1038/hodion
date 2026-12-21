//! Phase 5 adversarial fuzz-style invariant tests and concurrency stress tests.
//!
//! All randomized generators use a fixed seed so failures are deterministic
//! and reproducible across machines and CI runs.

use std::net::SocketAddr;
use std::time::Duration;

use hodion::{
    EstimatedPathMetrics, HodionError, IntentSchedulerConfig, Keypair, MultipathNode,
    MultipathScheduler, Node, ObservedPathMetrics, PathCost, PathDirective, PathEndpoint,
    PathHealthConfig, PathId, PathRegistry, PathSnapshot, PathState, PeerAuthPolicy, PeerId,
    RedundantDeduplicator, SchedulerPolicy, StreamIntent,
};
use tokio::time::timeout;

const TEST_TIMEOUT: Duration = Duration::from_secs(15);

struct Rng(u64);

impl Rng {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    const fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, upper_exclusive: usize) -> usize {
        if upper_exclusive == 0 {
            return 0;
        }
        usize::try_from(self.next_u64() % upper_exclusive as u64).unwrap_or(0)
    }
}

fn random_loss(rng: &mut Rng) -> f64 {
    match rng.next_usize(10) {
        0 => f64::NAN,
        1 => f64::INFINITY,
        2 => f64::NEG_INFINITY,
        3 => -0.5,
        4 => 1.5,
        _ => f64::from(u8::try_from(rng.next_usize(101)).unwrap_or(0)) / 100.0,
    }
}

fn random_rtt(rng: &mut Rng) -> Option<Duration> {
    match rng.next_usize(8) {
        0 => None,
        1 => Some(Duration::ZERO),
        2 => Some(Duration::MAX),
        _ => Some(Duration::from_millis(rng.next_u64() % 500 + 1)),
    }
}

fn random_state(rng: &mut Rng) -> PathState {
    const ALL: [PathState; 7] = [
        PathState::Candidate,
        PathState::Validating,
        PathState::Active,
        PathState::Degraded,
        PathState::Suspect,
        PathState::Failed,
        PathState::Closed,
    ];
    ALL[rng.next_usize(ALL.len())]
}

fn random_cost(rng: &mut Rng) -> PathCost {
    const ALL: [PathCost; 3] = [PathCost::Unmetered, PathCost::Metered, PathCost::Unknown];
    ALL[rng.next_usize(ALL.len())]
}

fn random_intent(rng: &mut Rng) -> StreamIntent {
    const ALL: [StreamIntent; 4] = [
        StreamIntent::Interactive,
        StreamIntent::Bulk,
        StreamIntent::Redundant,
        StreamIntent::Background,
    ];
    ALL[rng.next_usize(ALL.len())]
}

#[test]
fn fuzz_path_registry_and_fsm_invariants_10k_steps() {
    let mut rng = Rng::new(0x5eed_cafe_1234_5678);
    let max_paths = 8;
    let mut reg = PathRegistry::new(max_paths);
    let cfg = PathHealthConfig::default();
    let mut ids: Vec<PathId> = Vec::new();

    for step in 0..10_000_u64 {
        let now = Duration::from_millis(step.saturating_mul(200));
        match rng.next_usize(6) {
            0 => {
                let port = u16::try_from(1000 + (rng.next_u64() % 20)).unwrap_or(1000);
                let ep = PathEndpoint {
                    local_interface: Some(format!("eth{}", rng.next_u64() % 3)),
                    local_addr: SocketAddr::from(([10, 0, 0, 2], port)),
                    remote_addr: SocketAddr::from(([10, 0, 0, 1], 5000)),
                };
                if let Ok(id) = reg.register_candidate(ep)
                    && !ids.contains(&id)
                {
                    ids.push(id);
                }
            }
            1 if !ids.is_empty() => {
                let id = ids[rng.next_usize(ids.len())];
                let target = random_state(&mut rng);
                let before = reg.get(id).map(|r| r.state);
                let res = reg.transition(id, target);
                if let Some(prev) = before {
                    assert_eq!(res.is_ok(), prev.can_transition_to(target));
                }
            }
            2 if !ids.is_empty() => {
                let id = ids[rng.next_usize(ids.len())];
                let obs = ObservedPathMetrics {
                    srtt: random_rtt(&mut rng),
                    rtt_var: random_rtt(&mut rng),
                    loss_rate: random_loss(&mut rng),
                    bytes_in_flight: rng.next_u64(),
                    cwnd: rng.next_u64(),
                    packets_sent: rng.next_u64(),
                    packets_lost: rng.next_u64(),
                    last_activity_at: Some(now),
                };
                let _ = reg.update_observed(id, obs, now, &cfg);
            }
            3 if !ids.is_empty() => {
                let id = ids[rng.next_usize(ids.len())];
                if rng.next_usize(2) == 0 {
                    let _ = reg.record_probe_success(id, Duration::from_millis(10), now, &cfg);
                } else {
                    let _ = reg.record_probe_failure(id, now, &cfg);
                }
            }
            4 => {
                let iface = format!("eth{}", rng.next_u64() % 3);
                let _ = reg.mark_interface_down(&iface);
            }
            _ if !ids.is_empty() => {
                let idx = rng.next_usize(ids.len());
                let id = ids.swap_remove(idx);
                let _ = reg.remove(id);
            }
            _ => {}
        }

        assert!(reg.len() <= max_paths);
    }
}

#[test]
fn fuzz_peer_id_hex_parser_10k_adversarial_inputs() {
    let mut rng = Rng::new(0xdead_beef_0001_0002);
    for _ in 0..10_000 {
        let len = rng.next_usize(130);
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            let pick = rng.next_usize(10);
            let ch = match pick {
                0..=4 => char::from(b'0' + u8::try_from(rng.next_usize(10)).unwrap_or(0)),
                5..=6 => char::from(b'a' + u8::try_from(rng.next_usize(6)).unwrap_or(0)),
                7 => char::from(b'A' + u8::try_from(rng.next_usize(6)).unwrap_or(0)),
                8 => 'z',
                _ => 'é',
            };
            s.push(ch);
        }
        if let Ok(peer) = PeerId::from_hex(&s) {
            assert_eq!(peer.to_hex(), s.to_ascii_lowercase());
        }
    }
}

#[test]
fn fuzz_multipath_scheduler_invariants_5k_scenarios() {
    let mut rng = Rng::new(0x1337_5555_aaaa_9999);
    let policies = [
        SchedulerPolicy::PrimaryBackup,
        SchedulerPolicy::MinRtt,
        SchedulerPolicy::Redundant { max_replicas: 2 },
        SchedulerPolicy::IntentAware(IntentSchedulerConfig::default()),
        SchedulerPolicy::IntentAware(IntentSchedulerConfig {
            strict_metered_guard: true,
            ..IntentSchedulerConfig::default()
        }),
    ];

    for _ in 0..5_000 {
        let count = rng.next_usize(17);
        let paths: Vec<PathSnapshot> = (0..count)
            .map(|i| {
                let obs = ObservedPathMetrics {
                    srtt: random_rtt(&mut rng),
                    rtt_var: random_rtt(&mut rng),
                    loss_rate: random_loss(&mut rng),
                    bytes_in_flight: rng.next_u64() % 10_000,
                    cwnd: rng.next_u64() % 10_000,
                    packets_sent: 100,
                    packets_lost: rng.next_u64() % 100,
                    last_activity_at: Some(Duration::from_secs(1)),
                };
                let est = EstimatedPathMetrics::derive(&obs, 0, 0);
                PathSnapshot {
                    id: PathId::new(i as u64),
                    state: random_state(&mut rng),
                    cost: random_cost(&mut rng),
                    observed: obs,
                    estimated: est,
                }
            })
            .collect();

        let intent = random_intent(&mut rng);
        for (p_idx, policy) in policies.iter().enumerate() {
            let directive = policy.schedule(&paths, intent);
            let chosen_ids: Vec<PathId> = match directive {
                PathDirective::Pin(id) => vec![id],
                PathDirective::Aggregate(ids) | PathDirective::Duplicate(ids) => ids,
                PathDirective::Defer => Vec::new(),
            };

            for id in chosen_ids {
                let Some(p) = paths.iter().find(|p| p.id == id) else {
                    panic!("scheduler returned unknown path {id}");
                };
                assert!(
                    matches!(p.state, PathState::Active | PathState::Degraded),
                    "scheduler selected unusable path state {:?}",
                    p.state
                );
                if p_idx == 4 && intent == StreamIntent::Background {
                    assert_ne!(
                        p.cost,
                        PathCost::Metered,
                        "strict_metered_guard must never pick Metered for Background"
                    );
                }
            }
        }
    }
}

#[test]
fn stress_redundant_deduplicator_100k_sequences_bounded() {
    let mut dedup = RedundantDeduplicator::new(1024);
    for seq in 0..100_000_u64 {
        assert!(dedup.check_and_insert(seq));
        assert!(!dedup.check_and_insert(seq));
        assert!(dedup.len() <= 1024);
    }
}

#[tokio::test]
async fn stress_unauthorized_handshake_flood_does_not_starve_authorized_peer() {
    let run = async {
        let auth_kp = Keypair::generate().unwrap_or_else(|e| panic!("keygen: {e}"));
        let auth_peer = auth_kp.peer_id();
        let server = Node::builder()
            .auth_policy(PeerAuthPolicy::allow_list([auth_peer]))
            .build()
            .unwrap_or_else(|e| panic!("server bind: {e}"));
        let server_peer = server.local_peer_id();
        let server_addr = server
            .local_addr()
            .unwrap_or_else(|e| panic!("server addr: {e}"));

        let server_node = server.clone();
        let accept_task = tokio::spawn(async move {
            let session = server_node
                .accept()
                .await
                .unwrap_or_else(|e| panic!("accept failed: {e}"))
                .unwrap_or_else(|| panic!("expected authorized session"));
            assert_eq!(session.remote_peer(), auth_peer);
            let mut stream = session
                .accept_stream()
                .await
                .unwrap_or_else(|e| panic!("accept stream: {e}"));
            let data = stream
                .read_to_end(1024)
                .await
                .unwrap_or_else(|e| panic!("server read: {e}"));
            stream
                .write_all(&data)
                .await
                .unwrap_or_else(|e| panic!("server write: {e}"));
            stream
                .finish()
                .unwrap_or_else(|e| panic!("server finish: {e}"));
            let _ = session.closed().await;
            server_node.close();
        });

        let mut rogue_handles = Vec::new();
        for _ in 0..16 {
            rogue_handles.push(tokio::spawn(async move {
                if let Ok(rogue) = Node::builder().build() {
                    let _ = tokio::time::timeout(Duration::from_secs(2), async {
                        if let Ok(sess) = rogue.connect(server_peer, server_addr).await {
                            let _ = sess.closed().await;
                        }
                    })
                    .await;
                    rogue.close();
                }
            }));
        }

        let good = Node::builder()
            .identity(auth_kp)
            .build()
            .unwrap_or_else(|e| panic!("good bind: {e}"));
        let session = good
            .connect(server_peer, server_addr)
            .await
            .unwrap_or_else(|e| panic!("authorized connect failed: {e}"));
        let mut stream = session
            .open_stream(StreamIntent::Interactive)
            .await
            .unwrap_or_else(|e| panic!("open stream: {e}"));
        stream
            .write_all(b"still-served")
            .await
            .unwrap_or_else(|e| panic!("write: {e}"));
        stream.finish().unwrap_or_else(|e| panic!("finish: {e}"));
        assert_eq!(
            stream
                .read_to_end(1024)
                .await
                .unwrap_or_else(|e| panic!("read: {e}")),
            b"still-served"
        );

        session.close("done");
        good.close();
        for h in rogue_handles {
            let _ = h.await;
        }
        let _ = accept_task.await;
    };

    timeout(TEST_TIMEOUT, run)
        .await
        .unwrap_or_else(|_| panic!("flood test timed out"));
}

#[tokio::test]
async fn malformed_truncated_redundant_frame_returns_clean_error() {
    let run = async {
        let server = MultipathNode::builder()
            .build()
            .unwrap_or_else(|e| panic!("server build: {e}"));
        let client = MultipathNode::builder()
            .build()
            .unwrap_or_else(|e| panic!("client build: {e}"));
        let server_peer = server.local_peer_id();
        let server_addr = server
            .local_addr()
            .unwrap_or_else(|e| panic!("server addr: {e}"));

        let server_node = server.clone();
        let server_task = tokio::spawn(async move {
            let session = server_node
                .accept()
                .await
                .unwrap_or_else(|e| panic!("accept: {e}"))
                .unwrap_or_else(|| panic!("expected session"));
            let res = session.recv_redundant(1024).await;
            assert!(
                matches!(res, Err(HodionError::InvalidRedundantFrame)),
                "expected InvalidRedundantFrame, got {res:?}"
            );
            server_node.close();
        });

        let session = client
            .connect(server_peer, server_addr)
            .await
            .unwrap_or_else(|e| panic!("connect: {e}"));
        let mut raw = session
            .open_stream(StreamIntent::Redundant)
            .await
            .unwrap_or_else(|e| panic!("open stream: {e}"));
        // Send only 3 bytes (< 8-byte sequence header).
        raw.write_all(b"bad")
            .await
            .unwrap_or_else(|e| panic!("write: {e}"));
        raw.finish().unwrap_or_else(|e| panic!("finish: {e}"));

        let _ = server_task.await;
        session.close("done");
        client.close();
    };

    timeout(TEST_TIMEOUT, run)
        .await
        .unwrap_or_else(|_| panic!("malformed frame test timed out"));
}

#[tokio::test]
async fn stress_ten_concurrent_authenticated_sessions() {
    let run = async {
        let server = Node::builder()
            .build()
            .unwrap_or_else(|e| panic!("server bind: {e}"));
        let server_peer = server.local_peer_id();
        let server_addr = server
            .local_addr()
            .unwrap_or_else(|e| panic!("server addr: {e}"));

        let server_node = server.clone();
        let server_task = tokio::spawn(async move {
            let mut handlers = Vec::new();
            for _ in 0..10 {
                let Some(session) = server_node
                    .accept()
                    .await
                    .unwrap_or_else(|e| panic!("accept: {e}"))
                else {
                    break;
                };
                handlers.push(tokio::spawn(async move {
                    let mut stream = session
                        .accept_stream()
                        .await
                        .unwrap_or_else(|e| panic!("accept stream: {e}"));
                    let data = stream
                        .read_to_end(1024)
                        .await
                        .unwrap_or_else(|e| panic!("read: {e}"));
                    stream
                        .write_all(&data)
                        .await
                        .unwrap_or_else(|e| panic!("write: {e}"));
                    stream.finish().unwrap_or_else(|e| panic!("finish: {e}"));
                    let _ = session.closed().await;
                }));
            }
            for h in handlers {
                let _ = h.await;
            }
        });

        let mut clients = Vec::new();
        for idx in 0..10_u32 {
            clients.push(tokio::spawn(async move {
                let client = Node::builder()
                    .build()
                    .unwrap_or_else(|e| panic!("client {idx} bind: {e}"));
                let session = client
                    .connect(server_peer, server_addr)
                    .await
                    .unwrap_or_else(|e| panic!("client {idx} connect: {e}"));
                let payload = format!("session-{idx}-payload");
                let mut stream = session
                    .open_stream(StreamIntent::Interactive)
                    .await
                    .unwrap_or_else(|e| panic!("client {idx} open: {e}"));
                stream
                    .write_all(payload.as_bytes())
                    .await
                    .unwrap_or_else(|e| panic!("client {idx} write: {e}"));
                stream.finish().unwrap_or_else(|e| panic!("finish: {e}"));
                let reply = stream
                    .read_to_end(1024)
                    .await
                    .unwrap_or_else(|e| panic!("client {idx} read: {e}"));
                assert_eq!(reply, payload.as_bytes());
                session.close("done");
                client.close();
            }));
        }

        for h in clients {
            h.await.unwrap_or_else(|e| panic!("client join: {e}"));
        }
        server.close();
        let _ = server_task.await;
    };

    timeout(TEST_TIMEOUT, run)
        .await
        .unwrap_or_else(|_| panic!("concurrent sessions test timed out"));
}
