//! Zero-dependency release-mode microbenchmarks for `hodion-core`'s pure
//! sans-I/O control plane: schedulers, health evaluation, registry updates,
//! bounded redundant deduplication, and Ed25519 identity operations.
//!
//! Run with:
//! `cargo bench -p hodion-core --bench core_control_plane`

use core::hint::black_box;
use core::net::SocketAddr;
use core::str::FromStr;
use core::time::Duration;
use std::time::Instant;

use hodion_core::{
    AdaptiveHedgedConfig, AdaptiveHedgedScheduler, EstimatedPathMetrics, IntentSchedulerConfig,
    Keypair, MultipathScheduler, ObservedPathMetrics, PathCost, PathEndpoint, PathHealthConfig,
    PathId, PathRegistry, PathSnapshot, PathState, PeerId, RedundantDeduplicator, SchedulerPolicy,
    StreamIntent, evaluate_path_health,
};

const SAMPLES: usize = 31;

#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn run_bench<R>(name: &str, warmup_iters: usize, batch_iters: usize, mut f: impl FnMut() -> R) {
    for _ in 0..warmup_iters {
        black_box(f());
    }
    let mut ns_per_op = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let start = Instant::now();
        for _ in 0..batch_iters {
            black_box(f());
        }
        let elapsed_ns = start.elapsed().as_secs_f64() * 1_000_000_000.0;
        ns_per_op.push(elapsed_ns / batch_iters as f64);
    }
    ns_per_op.sort_by(f64::total_cmp);
    let median = ns_per_op[SAMPLES / 2];
    let p95_idx = (((SAMPLES - 1) as f64) * 0.95).round() as usize;
    let p95 = ns_per_op[p95_idx.min(SAMPLES - 1)];
    let ops_per_sec = if median > 0.0 {
        1_000_000_000.0 / median
    } else {
        0.0
    };
    println!("| `{name}` | {median:.1} ns | {p95:.1} ns | {ops_per_sec:.0} |");
}

fn make_snap(id: u64, state: PathState, cost: PathCost, rtt_ms: u64, loss: f64) -> PathSnapshot {
    let observed = ObservedPathMetrics {
        srtt: Some(Duration::from_millis(rtt_ms)),
        rtt_var: Some(Duration::from_millis(2)),
        loss_rate: loss,
        bytes_in_flight: 1_200,
        cwnd: 16_000,
        packets_sent: 100,
        packets_lost: 0,
        last_activity_at: Some(Duration::from_secs(10)),
    };
    let estimated = EstimatedPathMetrics::derive(&observed, 0, 2);
    PathSnapshot {
        id: PathId::new(id),
        state,
        cost,
        observed,
        estimated,
    }
}

#[allow(clippy::too_many_lines)]
fn main() {
    let policy = SchedulerPolicy::IntentAware(IntentSchedulerConfig::default());
    let symmetric_pair = vec![
        make_snap(0, PathState::Active, PathCost::Unmetered, 10, 0.0),
        make_snap(1, PathState::Active, PathCost::Unmetered, 15, 0.0),
    ];
    let asymmetric_pair = vec![
        make_snap(0, PathState::Active, PathCost::Metered, 5, 0.0),
        make_snap(1, PathState::Active, PathCost::Unmetered, 60, 0.0),
    ];
    let sixteen: Vec<PathSnapshot> = (0..16_u64)
        .map(|i| {
            let cost = if i % 3 == 0 {
                PathCost::Metered
            } else {
                PathCost::Unmetered
            };
            let state = if i % 5 == 0 {
                PathState::Degraded
            } else {
                PathState::Active
            };
            make_snap(i, state, cost, 10 + i * 7, 0.01)
        })
        .collect();

    println!("| Operation | Median | p95 | Approx. ops/s |");
    println!("| :--- | ---: | ---: | ---: |");

    run_bench("scheduler/intent_aware_2_interactive", 500, 10_000, || {
        policy.schedule(
            black_box(&symmetric_pair),
            black_box(StreamIntent::Interactive),
        )
    });
    run_bench(
        "scheduler/intent_aware_2_bulk_symmetric",
        500,
        10_000,
        || policy.schedule(black_box(&symmetric_pair), black_box(StreamIntent::Bulk)),
    );
    run_bench(
        "scheduler/intent_aware_2_bulk_asymmetric",
        500,
        10_000,
        || policy.schedule(black_box(&asymmetric_pair), black_box(StreamIntent::Bulk)),
    );
    run_bench("scheduler/intent_aware_2_background", 500, 10_000, || {
        policy.schedule(
            black_box(&asymmetric_pair),
            black_box(StreamIntent::Background),
        )
    });
    run_bench("scheduler/intent_aware_2_redundant", 500, 10_000, || {
        policy.schedule(
            black_box(&symmetric_pair),
            black_box(StreamIntent::Redundant),
        )
    });
    run_bench("scheduler/intent_aware_16_bulk", 500, 5_000, || {
        policy.schedule(black_box(&sixteen), black_box(StreamIntent::Bulk))
    });
    run_bench("scheduler/intent_aware_16_background", 500, 5_000, || {
        policy.schedule(black_box(&sixteen), black_box(StreamIntent::Background))
    });
    run_bench("scheduler/min_rtt_16", 500, 10_000, || {
        SchedulerPolicy::MinRtt.schedule(black_box(&sixteen), black_box(StreamIntent::Bulk))
    });

    let jahr = AdaptiveHedgedScheduler::new(AdaptiveHedgedConfig::default());
    let impaired_pair = vec![
        make_snap(0, PathState::Active, PathCost::Unmetered, 18, 0.06),
        make_snap(1, PathState::Active, PathCost::Metered, 38, 0.0),
    ];
    run_bench("scheduler/jahr_2_interactive_calm", 500, 10_000, || {
        jahr.schedule(
            black_box(&symmetric_pair),
            black_box(StreamIntent::Interactive),
        )
    });
    run_bench("scheduler/jahr_2_interactive_impaired", 500, 10_000, || {
        jahr.schedule(
            black_box(&impaired_pair),
            black_box(StreamIntent::Interactive),
        )
    });
    run_bench("scheduler/jahr_16_interactive", 500, 5_000, || {
        jahr.schedule(black_box(&sixteen), black_box(StreamIntent::Interactive))
    });

    let cfg = PathHealthConfig::default();
    let now = Duration::from_secs(10);
    let obs = ObservedPathMetrics {
        srtt: Some(Duration::from_millis(22)),
        rtt_var: Some(Duration::from_millis(4)),
        loss_rate: 0.01,
        bytes_in_flight: 2_400,
        cwnd: 24_000,
        packets_sent: 500,
        packets_lost: 5,
        last_activity_at: Some(now),
    };
    let est = EstimatedPathMetrics::derive(&obs, 0, 2);
    run_bench("health/evaluate_path_health", 1_000, 50_000, || {
        evaluate_path_health(
            black_box(PathState::Active),
            black_box(&obs),
            black_box(&est),
            black_box(now),
            black_box(&cfg),
        )
    });

    let mut reg = PathRegistry::default();
    let local = SocketAddr::from_str("127.0.0.1:4000").unwrap_or_else(|_| ([0, 0, 0, 0], 0).into());
    let remote =
        SocketAddr::from_str("127.0.0.1:5000").unwrap_or_else(|_| ([0, 0, 0, 0], 0).into());
    let path_id = reg
        .register_candidate(PathEndpoint {
            local_interface: Some(String::from("lo0")),
            local_addr: local,
            remote_addr: remote,
        })
        .unwrap_or(PathId::new(1));
    let _ = reg.transition(path_id, PathState::Validating);
    let _ = reg.transition(path_id, PathState::Active);
    run_bench("registry/update_observed", 500, 20_000, || {
        reg.update_observed(path_id, black_box(obs.clone()), black_box(now), &cfg)
    });

    let mut dedup = RedundantDeduplicator::default();
    let mut seq = 0_u64;
    run_bench("dedup/check_and_insert_window_1024", 1_000, 20_000, || {
        seq = seq.wrapping_add(1);
        dedup.check_and_insert(black_box(seq))
    });

    bench_identity();
}

fn bench_identity() {
    let kp = Keypair::from_secret_bytes([0x42_u8; 32]);
    let peer_id = kp.peer_id();
    let hex = peer_id.to_hex();
    let msg = b"hodion tls 1.3 rpk handshake transcript digest";
    let sig = kp.sign(msg);
    run_bench("identity/peer_id_from_hex", 500, 20_000, || {
        PeerId::from_hex(black_box(&hex))
    });
    run_bench("identity/ed25519_sign", 100, 500, || {
        kp.sign(black_box(msg))
    });
    run_bench("identity/ed25519_verify_strict", 100, 500, || {
        peer_id.verify(black_box(msg), black_box(&sig))
    });
}
