//! Reproducible head-to-head evaluation of **JAHR** (`AdaptiveHedgedScheduler`)
//! against `MinRtt`, `StaticIntentAware`, and `AlwaysRedundant`.
//!
//! > **Provenance labels:**
//! > - **Tier 1 (Trace Suite):** Deterministic, **calibrated synthetic** wireless/
//! >   cellular handoff traces (`5,000` interactive messages per trace × 5 traces
//! >   = `25,000` messages/scheduler) plus `T5_macos_roam_profile` incorporating
//! >   the `0.55 s` IP-convergence outage measured on host macOS `en0`.
//! > - **Tier 2 (Live Wire):** Real `noq 1.7` Multipath QUIC (`aws-lc-rs` +
//! >   `X25519MLKEM768`) over loopback UDP and **simulated** `ImpairmentProxy`.
//!
//! Run with:
//! ```text
//! cargo run --release -p hodion --example scheduler_eval --offline
//! ```

use std::sync::Arc;
use std::time::{Duration, Instant};

use hodion::sim::{ImpairmentProxy, LinkProfile};
use hodion::{
    AdaptiveHedgedConfig, AdaptiveHedgedScheduler, EstimatedPathMetrics, Keypair, MultipathNode,
    MultipathPathStatus, MultipathScheduler, ObservedPathMetrics, PathCost, PathDirective, PathId,
    PathSnapshot, PathState, SchedulerPolicy, StreamIntent,
};

const TRACE_MSGS: usize = 5_000;
const MSG_INTERVAL_MS: u64 = 10;
const PROBE_EVERY: usize = 10;
const LIVE_MSGS: usize = 120;
const LIVE_SPACING: Duration = Duration::from_millis(25);
const METERED_BUDGETS: [f64; 6] = [0.05, 0.10, 0.15, 0.25, 0.50, 1.00];

type DynErr = Box<dyn std::error::Error>;

#[derive(Debug, Clone, Copy)]
struct Rng(u64);

impl Rng {
    const fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        })
    }

    const fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    #[allow(clippy::cast_precision_loss)]
    fn unit(&mut self) -> f64 {
        (self.next_u64() as f64) / (u64::MAX as f64)
    }

    fn jittered_ms(&mut self, base: f64, jitter: f64) -> f64 {
        (base + (self.unit() * 2.0 - 1.0) * jitter).max(1.0)
    }
}

#[derive(Debug, Clone, Copy)]
struct Sample {
    wifi_rtt_ms: f64,
    wifi_lost: bool,
    cell_rtt_ms: f64,
    cell_lost: bool,
}

#[derive(Debug, Clone, Copy)]
enum TraceKind {
    WifiWalkout,
    BurstInterference,
    HighwayDualHandover,
    CalmControl,
    MacosRoamProfile,
}

impl TraceKind {
    const ALL: [Self; 5] = [
        Self::WifiWalkout,
        Self::BurstInterference,
        Self::HighwayDualHandover,
        Self::CalmControl,
        Self::MacosRoamProfile,
    ];

    const fn name(self) -> &'static str {
        match self {
            Self::WifiWalkout => "T1_wifi_walkout",
            Self::BurstInterference => "T2_burst_interference",
            Self::HighwayDualHandover => "T3_highway_dual_handover",
            Self::CalmControl => "T4_calm_control",
            Self::MacosRoamProfile => "T5_macos_roam_profile",
        }
    }

    const fn seed(self) -> u64 {
        match self {
            Self::WifiWalkout => 0x101,
            Self::BurstInterference => 0x202,
            Self::HighwayDualHandover => 0x303,
            Self::CalmControl => 0x404,
            Self::MacosRoamProfile => 0x505,
        }
    }
}

struct TraceParams {
    wifi_base: f64,
    wifi_jit: f64,
    wifi_loss: f64,
    cell_base: f64,
    cell_jit: f64,
    cell_loss: f64,
    wifi_bad_mul: f64,
    cell_bad_mul: f64,
}

#[allow(clippy::too_many_lines)]
fn trace_params_at(kind: TraceKind, t_ms: u64) -> TraceParams {
    match kind {
        TraceKind::WifiWalkout => {
            let cyc = t_ms % 10_000;
            if (2_500..3_500).contains(&cyc) {
                // Fading edge ramp before walkout
                TraceParams {
                    wifi_base: 26.0,
                    wifi_jit: 20.0,
                    wifi_loss: 0.14,
                    cell_base: 38.0,
                    cell_jit: 6.0,
                    cell_loss: 0.005,
                    wifi_bad_mul: 2.5,
                    cell_bad_mul: 1.5,
                }
            } else if (3_500..4_000).contains(&cyc) {
                // 500 ms walkout outage
                TraceParams {
                    wifi_base: 200.0,
                    wifi_jit: 40.0,
                    wifi_loss: 0.92,
                    cell_base: 38.0,
                    cell_jit: 6.0,
                    cell_loss: 0.005,
                    wifi_bad_mul: 1.0,
                    cell_bad_mul: 1.5,
                }
            } else {
                TraceParams {
                    wifi_base: 16.0,
                    wifi_jit: 3.0,
                    wifi_loss: 0.003,
                    cell_base: 38.0,
                    cell_jit: 6.0,
                    cell_loss: 0.005,
                    wifi_bad_mul: 2.0,
                    cell_bad_mul: 1.5,
                }
            }
        }
        TraceKind::BurstInterference => {
            let burst = (t_ms % 4_000) >= 2_400 && (t_ms % 4_000) < 3_200;
            TraceParams {
                wifi_base: if burst { 22.0 } else { 18.0 },
                wifi_jit: if burst { 35.0 } else { 3.0 },
                wifi_loss: if burst { 0.15 } else { 0.002 },
                cell_base: 40.0,
                cell_jit: 5.0,
                cell_loss: 0.004,
                wifi_bad_mul: 2.2,
                cell_bad_mul: 1.5,
            }
        }
        TraceKind::HighwayDualHandover => {
            let wifi_fade = (t_ms % 5_000) >= 1_800 && (t_ms % 5_000) < 3_000;
            let cell_handover = (t_ms % 6_000) >= 2_200 && (t_ms % 6_000) < 2_450;
            let cell_bloat = (t_ms % 6_000) >= 2_450 && (t_ms % 6_000) < 3_200;
            TraceParams {
                wifi_base: if wifi_fade { 28.0 } else { 19.0 },
                wifi_jit: if wifi_fade { 28.0 } else { 5.0 },
                wifi_loss: if wifi_fade { 0.18 } else { 0.01 },
                cell_base: if cell_bloat {
                    120.0
                } else if cell_handover {
                    95.0
                } else {
                    42.0
                },
                cell_jit: if cell_handover { 40.0 } else { 8.0 },
                cell_loss: if cell_handover { 0.35 } else { 0.01 },
                wifi_bad_mul: 2.0,
                cell_bad_mul: 2.2,
            }
        }
        TraceKind::CalmControl => TraceParams {
            wifi_base: 15.0,
            wifi_jit: 2.0,
            wifi_loss: 0.0,
            cell_base: 40.0,
            cell_jit: 4.0,
            cell_loss: 0.0,
            wifi_bad_mul: 1.0,
            cell_bad_mul: 1.0,
        },
        TraceKind::MacosRoamProfile => {
            // Replays the exact 0.55 s IP-convergence outage measured on host macOS en0.
            let cyc = t_ms % 10_000;
            if (4_000..4_550).contains(&cyc) {
                TraceParams {
                    wifi_base: 220.0,
                    wifi_jit: 45.0,
                    wifi_loss: 0.95,
                    cell_base: 42.0,
                    cell_jit: 7.0,
                    cell_loss: 0.005,
                    wifi_bad_mul: 1.0,
                    cell_bad_mul: 1.5,
                }
            } else if (3_400..4_000).contains(&cyc) {
                TraceParams {
                    wifi_base: 24.0,
                    wifi_jit: 22.0,
                    wifi_loss: 0.12,
                    cell_base: 42.0,
                    cell_jit: 7.0,
                    cell_loss: 0.005,
                    wifi_bad_mul: 2.0,
                    cell_bad_mul: 1.5,
                }
            } else {
                TraceParams {
                    wifi_base: 17.0,
                    wifi_jit: 3.0,
                    wifi_loss: 0.002,
                    cell_base: 42.0,
                    cell_jit: 7.0,
                    cell_loss: 0.005,
                    wifi_bad_mul: 2.0,
                    cell_bad_mul: 1.5,
                }
            }
        }
    }
}

fn generate_trace(kind: TraceKind) -> Vec<Sample> {
    let mut rng = Rng::new(kind.seed());
    let mut wifi_bad = false;
    let mut cell_bad = false;
    let mut out = Vec::with_capacity(TRACE_MSGS);
    for i in 0..TRACE_MSGS {
        let p = trace_params_at(kind, (i as u64) * MSG_INTERVAL_MS);
        // Gilbert-Elliott correlated burst transitions
        if wifi_bad {
            if rng.unit() < 0.25 {
                wifi_bad = false;
            }
        } else if rng.unit() < (p.wifi_loss * 0.20).min(0.45) {
            wifi_bad = true;
        }
        if cell_bad {
            if rng.unit() < 0.30 {
                cell_bad = false;
            }
        } else if rng.unit() < (p.cell_loss * 0.20).min(0.40) {
            cell_bad = true;
        }

        let w_loss_prob = if wifi_bad {
            (p.wifi_loss * p.wifi_bad_mul).min(0.98)
        } else {
            p.wifi_loss * 0.5
        };
        let c_loss_prob = if cell_bad {
            (p.cell_loss * p.cell_bad_mul).min(0.95)
        } else {
            p.cell_loss * 0.5
        };

        out.push(Sample {
            wifi_rtt_ms: rng.jittered_ms(p.wifi_base, p.wifi_jit),
            wifi_lost: rng.unit() < w_loss_prob,
            cell_rtt_ms: rng.jittered_ms(p.cell_base, p.cell_jit),
            cell_lost: rng.unit() < c_loss_prob,
        });
    }
    out
}

#[derive(Default)]
struct QuicPathEst {
    srtt_ms: f64,
    rtt_var_ms: f64,
    sent: u64,
    lost: u64,
    win_loss: f64,
    init: bool,
}

impl QuicPathEst {
    fn new(seed_srtt_ms: f64) -> Self {
        Self {
            srtt_ms: seed_srtt_ms,
            rtt_var_ms: seed_srtt_ms * 0.15,
            sent: 1,
            lost: 0,
            win_loss: 0.0,
            init: true,
        }
    }

    fn pto_ms(&self) -> f64 {
        (self.srtt_ms + 4.0 * self.rtt_var_ms).max(120.0)
    }

    fn observe(&mut self, rtt_ms: f64, lost: bool) {
        self.sent += 1;
        if lost {
            self.lost += 1;
            self.win_loss = 0.70 * self.win_loss + 0.30;
        } else {
            self.win_loss *= 0.85;
            if self.init {
                let diff = (self.srtt_ms - rtt_ms).abs();
                // RFC 9002 EWMA (1/4 RTTVAR, 1/8 SRTT)
                self.rtt_var_ms = 0.75 * self.rtt_var_ms + 0.25 * diff;
                self.srtt_ms = 0.875 * self.srtt_ms + 0.125 * rtt_ms;
            } else {
                self.srtt_ms = rtt_ms;
                self.rtt_var_ms = rtt_ms / 2.0;
                self.init = true;
            }
        }
    }

    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    fn snapshot(&self, id: u64, cost: PathCost) -> PathSnapshot {
        let obs = ObservedPathMetrics {
            srtt: Some(Duration::from_micros(
                (self.srtt_ms * 1000.0).max(1.0) as u64
            )),
            rtt_var: Some(Duration::from_micros(
                (self.rtt_var_ms * 1000.0).max(0.0) as u64
            )),
            loss_rate: self.win_loss.clamp(0.0, 1.0),
            packets_sent: self.sent,
            packets_lost: self.lost,
            cwnd: 65_536,
            ..ObservedPathMetrics::default()
        };
        let state = if self.win_loss >= 0.45 {
            PathState::Degraded
        } else {
            PathState::Active
        };
        let est = EstimatedPathMetrics::derive(&obs, 0, 0);
        PathSnapshot {
            id: PathId::new(id),
            state,
            cost,
            observed: obs,
            estimated: est,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct EvalMetrics {
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    p999_ms: f64,
    hedged_pct: f64,
    metered_pct: f64,
}

#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn percentile(sorted: &[f64], q: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = (((sorted.len() - 1) as f64) * q).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

#[allow(clippy::cast_precision_loss)]
fn eval_trace(trace: &[Sample], scheduler: &dyn MultipathScheduler) -> EvalMetrics {
    let mut wifi_est = QuicPathEst::new(16.0);
    let mut cell_est = QuicPathEst::new(40.0);
    let mut latencies = Vec::with_capacity(trace.len());
    let mut metered_tx = 0_u64;
    let mut hedged_tx = 0_u64;

    for (idx, s) in trace.iter().enumerate() {
        let snaps = [
            wifi_est.snapshot(0, PathCost::Unmetered),
            cell_est.snapshot(1, PathCost::Metered),
        ];
        let directive = scheduler.schedule(&snaps, StreamIntent::Interactive);
        let (use_wifi, use_cell) = match directive {
            PathDirective::Pin(id) => (id == PathId::new(0), id == PathId::new(1)),
            PathDirective::Duplicate(ids) | PathDirective::Aggregate(ids) => {
                (ids.contains(&PathId::new(0)), ids.contains(&PathId::new(1)))
            }
            PathDirective::Defer => (true, false),
        };

        let wifi_lat = if s.wifi_lost {
            s.wifi_rtt_ms + wifi_est.pto_ms()
        } else {
            s.wifi_rtt_ms
        };
        let cell_lat = if s.cell_lost {
            s.cell_rtt_ms + cell_est.pto_ms()
        } else {
            s.cell_rtt_ms
        };

        let probe_tick = idx % PROBE_EVERY == 0;
        let delivered = match (use_wifi, use_cell) {
            (true, true) => {
                hedged_tx += 1;
                metered_tx += 1;
                wifi_est.observe(s.wifi_rtt_ms, s.wifi_lost);
                cell_est.observe(s.cell_rtt_ms, s.cell_lost);
                wifi_lat.min(cell_lat)
            }
            (true, false) => {
                wifi_est.observe(s.wifi_rtt_ms, s.wifi_lost);
                if probe_tick {
                    cell_est.observe(s.cell_rtt_ms, s.cell_lost);
                }
                wifi_lat
            }
            (false, true) => {
                metered_tx += 1;
                cell_est.observe(s.cell_rtt_ms, s.cell_lost);
                if probe_tick {
                    wifi_est.observe(s.wifi_rtt_ms, s.wifi_lost);
                }
                cell_lat
            }
            (false, false) => wifi_lat,
        };
        latencies.push(delivered);
    }

    latencies.sort_by(f64::total_cmp);
    EvalMetrics {
        p50_ms: percentile(&latencies, 0.50),
        p95_ms: percentile(&latencies, 0.95),
        p99_ms: percentile(&latencies, 0.99),
        p999_ms: percentile(&latencies, 0.999),
        hedged_pct: (hedged_tx as f64) * 100.0 / (trace.len() as f64),
        metered_pct: (metered_tx as f64) * 100.0 / (trace.len() as f64),
    }
}

fn run_tier1_traces() {
    println!(
        "=== Tier 1: Calibrated Wireless/Cellular Handoff Traces (5,000 msgs × 5 = 25,000/scheduler) ==="
    );
    println!(
        "(Deterministic paired realizations; periodic PATH_CHALLENGE probe every 10 msgs / 100 ms; T5 replays host macOS en0 0.55 s roam outage)"
    );
    println!();
    println!(
        "| Trace | Scheduler | p50 (ms) | p95 (ms) | p99 (ms) | p99.9 (ms) | Δ p99 vs MinRtt | Hedged % | Metered TX % |"
    );
    println!("| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |");

    for kind in TraceKind::ALL {
        let trace = generate_trace(kind);
        let min_rtt = eval_trace(&trace, &SchedulerPolicy::MinRtt);
        let static_ia = eval_trace(&trace, &SchedulerPolicy::default());
        let redundant = eval_trace(&trace, &SchedulerPolicy::Redundant { max_replicas: 2 });
        let jahr = eval_trace(
            &trace,
            &AdaptiveHedgedScheduler::new(AdaptiveHedgedConfig::default()),
        );

        for (label, m) in [
            ("MinRtt", min_rtt),
            ("StaticIntentAware", static_ia),
            ("AlwaysRedundant", redundant),
            ("JAHR (15% budget)", jahr),
        ] {
            let delta = ((m.p99_ms - min_rtt.p99_ms) / min_rtt.p99_ms) * 100.0;
            println!(
                "| `{}` | {} | {:.1} | {:.1} | {:.1} | {:.1} | {:+.1}% | {:.1}% | {:.1}% |",
                kind.name(),
                label,
                m.p50_ms,
                m.p95_ms,
                m.p99_ms,
                m.p999_ms,
                delta,
                m.hedged_pct,
                m.metered_pct
            );
        }
    }

    println!();
    println!("=== Tier 1 Pareto Budget Sweep (T1_wifi_walkout & T2_burst_interference) ===");
    println!(
        "| Trace | JAHR Budget | p50 (ms) | p99 (ms) | Δ p99 vs MinRtt | Hedged % | Metered TX % |"
    );
    println!("| :--- | ---: | ---: | ---: | ---: | ---: | ---: |");
    for kind in [TraceKind::WifiWalkout, TraceKind::BurstInterference] {
        let trace = generate_trace(kind);
        let base = eval_trace(&trace, &SchedulerPolicy::MinRtt);
        for budget in METERED_BUDGETS {
            let cfg = AdaptiveHedgedConfig {
                max_metered_hedge_ratio: budget,
                ..AdaptiveHedgedConfig::default()
            };
            let m = eval_trace(&trace, &AdaptiveHedgedScheduler::new(cfg));
            let delta = ((m.p99_ms - base.p99_ms) / base.p99_ms) * 100.0;
            println!(
                "| `{}` | {:.0}% | {:.1} | {:.1} | {:+.1}% | {:.1}% | {:.1}% |",
                kind.name(),
                budget * 100.0,
                m.p50_ms,
                m.p99_ms,
                delta,
                m.hedged_pct,
                m.metered_pct
            );
        }
    }
}

#[allow(clippy::cast_precision_loss, clippy::too_many_lines)]
async fn run_live_case(
    label: &str,
    scheduler: Arc<dyn MultipathScheduler>,
) -> Result<EvalMetrics, DynErr> {
    let server_kp = Keypair::generate()?;
    let server_peer = server_kp.peer_id();
    let server = MultipathNode::builder().identity(server_kp).build()?;
    let server_addr = server.local_addr()?;

    let proxy_wifi = ImpairmentProxy::start(
        server_addr,
        LinkProfile {
            base_latency: Duration::from_millis(8),
            jitter: Duration::ZERO,
            loss_rate: 0.0,
            blackhole: false,
        },
        701,
    )
    .await?;
    let proxy_5g = ImpairmentProxy::start(
        server_addr,
        LinkProfile {
            base_latency: Duration::from_millis(20),
            jitter: Duration::ZERO,
            loss_rate: 0.0,
            blackhole: false,
        },
        702,
    )
    .await?;

    let client = MultipathNode::builder()
        .identity(Keypair::generate()?)
        .custom_scheduler(scheduler)
        .build()?;

    let origin = Instant::now();
    let recv_origin = origin;
    let recv_task = tokio::spawn(async move {
        let Some(srv_session) = server.accept().await.ok().flatten() else {
            return Vec::new();
        };
        let mut lats_ms = Vec::with_capacity(LIVE_MSGS);
        for _ in 0..LIVE_MSGS {
            let Ok(data) =
                tokio::time::timeout(Duration::from_secs(3), srv_session.recv_redundant(64)).await
            else {
                break;
            };
            let Ok(bytes) = data else {
                break;
            };
            if bytes.len() == 8 {
                let mut arr = [0_u8; 8];
                arr.copy_from_slice(&bytes);
                let sent_us = u64::from_be_bytes(arr);
                let recv_us = u64::try_from(recv_origin.elapsed().as_micros()).unwrap_or(u64::MAX);
                let elapsed_ms = recv_us.saturating_sub(sent_us) as f64 / 1000.0;
                lats_ms.push(elapsed_ms);
            }
        }
        lats_ms
    });

    let session = client.connect(server_peer, proxy_wifi.proxy_addr()).await?;
    let p0 = PathId::new(0);
    let p1 = session
        .add_path(
            proxy_5g.proxy_addr(),
            None,
            PathCost::Metered,
            MultipathPathStatus::Available,
        )
        .await?;
    // Warm both paths so all schedulers start fairly from Active/Active with clean RTTs.
    for _ in 0..8 {
        let _ = session.ping_path(p0);
        let _ = session.ping_path(p1);
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let init_snaps = session.path_snapshots();
    let init_p0 = init_snaps
        .iter()
        .find(|s| s.id == p0)
        .map(|s| (s.state, s.observed.srtt, s.observed.packets_lost));
    let init_p1 = init_snaps
        .iter()
        .find(|s| s.id == p1)
        .map(|s| (s.state, s.observed.srtt, s.observed.packets_lost));
    eprintln!("[live {label}] init p0(wifi)={init_p0:?} p1(5g)={init_p1:?}");

    let mut metered_sends = 0_u64;
    let mut hedged_sends = 0_u64;

    for i in 0..LIVE_MSGS {
        if i == 30 {
            proxy_wifi.set_profile(LinkProfile {
                base_latency: Duration::from_millis(12),
                jitter: Duration::from_millis(25),
                loss_rate: 0.25,
                blackhole: false,
            });
        } else if i == 85 {
            proxy_wifi.set_profile(LinkProfile {
                base_latency: Duration::from_millis(8),
                jitter: Duration::ZERO,
                loss_rate: 0.0,
                blackhole: false,
            });
        }
        let sent_us = u64::try_from(origin.elapsed().as_micros()).unwrap_or(u64::MAX);
        let used = session
            .send_hedged(StreamIntent::Interactive, &sent_us.to_be_bytes())
            .await?;
        if used.len() >= 2 {
            hedged_sends += 1;
        }
        if used.contains(&p1) {
            metered_sends += 1;
        }
        if i % 5 == 0 {
            if !used.contains(&p0) {
                let _ = session.ping_path(p0);
            }
            if !used.contains(&p1) {
                let _ = session.ping_path(p1);
            }
        }
        tokio::time::sleep(LIVE_SPACING).await;
    }

    let mut lats = recv_task.await?;
    lats.sort_by(f64::total_cmp);
    let p50 = percentile(&lats, 0.50);
    let p95 = percentile(&lats, 0.95);
    let p99 = percentile(&lats, 0.99);
    let hedged_pct = (hedged_sends as f64) * 100.0 / (LIVE_MSGS as f64);
    let metered_pct = (metered_sends as f64) * 100.0 / (LIVE_MSGS as f64);
    println!(
        "| {} | {}/{} | {:.1} | {:.1} | {:.1} | wifi_drop={} | {:.1}% | {:.1}% |",
        label,
        lats.len(),
        LIVE_MSGS,
        p50,
        p95,
        p99,
        proxy_wifi.stats().dropped_packets,
        hedged_pct,
        metered_pct
    );

    session.close("eval done");
    client.close();
    Ok(EvalMetrics {
        p50_ms: p50,
        p95_ms: p95,
        p99_ms: p99,
        p999_ms: percentile(&lats, 0.999),
        hedged_pct,
        metered_pct,
    })
}

#[tokio::main]
async fn main() -> Result<(), DynErr> {
    run_tier1_traces();

    println!();
    println!("=== Tier 2: Live noq 1.7 Multipath QUIC Wire Run (aws-lc-rs + X25519MLKEM768) ===");
    println!(
        "(Loopback UDP + simulated ImpairmentProxy: calm 0..29, 25% loss+25ms jitter 30..84, calm 85..119; periodic ping every 5 msgs)"
    );
    println!(
        "| Scheduler | Delivered | p50 (ms) | p95 (ms) | p99 (ms) | Wi-Fi Drops | Hedged % | Metered TX % |"
    );
    println!("| :--- | :--- | ---: | ---: | ---: | :--- | ---: | ---: |");

    let _ = run_live_case("MinRtt", Arc::new(SchedulerPolicy::MinRtt)).await?;
    let _ = run_live_case(
        "AlwaysRedundant",
        Arc::new(SchedulerPolicy::Redundant { max_replicas: 2 }),
    )
    .await?;
    let _ = run_live_case(
        "JAHR (15% budget)",
        Arc::new(AdaptiveHedgedScheduler::new(AdaptiveHedgedConfig::default())),
    )
    .await?;
    Ok(())
}
