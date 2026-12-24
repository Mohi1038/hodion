# JAHR Adaptive Hedged Scheduler Evaluation (`docs/SCHEDULER_EVAL.md`)

Reproducible head-to-head evaluation of **JAHR** (`AdaptiveHedgedScheduler`, see [ADR-0006](adr/0006-adaptive-hedged-scheduler.md)) against `MinRtt`, `StaticIntentAware`, and `AlwaysRedundant`.

> **Environment & Provenance Labels:**
> - **Host:** macOS `aarch64` (Apple M4), `rustc 1.100.1`, release profile (`--offline`).
> - **Tier 1 (Trace Suite):** Deterministic, **calibrated synthetic** Gilbert-Elliott burst-loss wireless/cellular handoff traces (`5,000` interactive messages × `5` traces = `25,000` messages/scheduler) with paired identical realizations and periodic `PATH_CHALLENGE`-style probing every `10` msgs (`100 ms`). `T5_macos_roam_profile` replays the exact **`0.55 s`** IP-convergence outage measured on host macOS `en0`. *Not outdoor drive-test traces.*
> - **Tier 2 (Live Wire):** Real `noq 1.7` Multipath QUIC (`aws-lc-rs v1.20.0` + `X25519MLKEM768`) over loopback UDP and **simulated** `hodion::sim::ImpairmentProxy`.
> - **Tier 3 (Microbenchmark):** Zero-dependency release control-plane timing (`crates/hodion-core/benches/core_control_plane.rs`).

## Reproduction

```bash
cargo run --release -p hodion --example scheduler_eval --offline
cargo bench -p hodion-core --bench core_control_plane --offline
```

---

## Tier 1 — Paired Trace Evaluation (25,000 msgs/scheduler)

| Trace | Scheduler | p50 (ms) | p95 (ms) | p99 (ms) | p99.9 (ms) | Δ p99 vs `MinRtt` | Hedged % | Metered TX % |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `T1_wifi_walkout` | `MinRtt` | 16.6 | 41.0 | 129.1 | 165.2 | +0.0% | 0.0% | 12.1% |
| `T1_wifi_walkout` | `StaticIntentAware` | 16.6 | 41.0 | 129.1 | 165.2 | +0.0% | 0.0% | 12.1% |
| `T1_wifi_walkout` | `AlwaysRedundant` | 16.5 | 38.7 | 43.0 | 43.9 | **-66.7%** | 90.5% | 100.0% |
| `T1_wifi_walkout` | **`JAHR (15% budget)`** | **16.9** | **41.3** | **43.5** | 161.7 | **-66.3%** | **5.0%** | **25.1%** |
| `T2_burst_interference` | `MinRtt` | 18.3 | 43.0 | 133.4 | 173.1 | +0.0% | 0.0% | 6.8% |
| `T2_burst_interference` | `StaticIntentAware` | 18.3 | 43.0 | 133.4 | 173.1 | +0.0% | 0.0% | 6.8% |
| `T2_burst_interference` | `AlwaysRedundant` | 18.3 | 40.2 | 43.9 | 44.9 | **-67.1%** | 93.2% | 100.0% |
| `T2_burst_interference` | **`JAHR (15% budget)`** | **19.0** | **43.0** | **44.8** | 160.8 | **-66.5%** | **7.0%** | **29.4%** |
| `T3_highway_dual_handover` | `MinRtt` | 20.1 | 49.5 | 147.0 | 174.2 | +0.0% | 0.0% | 7.7% |
| `T3_highway_dual_handover` | `StaticIntentAware` | 20.1 | 49.5 | 147.0 | 174.2 | +0.0% | 0.0% | 7.7% |
| `T3_highway_dual_handover` | `AlwaysRedundant` | 20.1 | 45.3 | 115.4 | 155.5 | -21.5% | 88.5% | 96.0% |
| `T3_highway_dual_handover` | **`JAHR (15% budget)`** | **21.0** | **48.9** | **124.8** | 168.6 | **-15.1%** | **11.1%** | **32.6%** |
| `T4_calm_control` | `MinRtt` | 15.0 | 16.8 | 17.0 | 17.0 | +0.0% | 0.0% | 0.0% |
| `T4_calm_control` | `StaticIntentAware` | 15.0 | 16.8 | 17.0 | 17.0 | +0.0% | 0.0% | 0.0% |
| `T4_calm_control` | `AlwaysRedundant` | 15.0 | 16.8 | 17.0 | 17.0 | +0.0% | 100.0% | 100.0% |
| `T4_calm_control` | **`JAHR (15% budget)`** | **15.0** | **16.8** | **17.0** | **17.0** | **+0.0%** | **0.0%** | **0.0%** |
| `T5_macos_roam_profile` | `MinRtt` | 17.5 | 44.5 | 48.4 | 168.9 | +0.0% | 0.0% | 13.0% |
| `T5_macos_roam_profile` | `StaticIntentAware` | 17.5 | 44.5 | 48.4 | 168.9 | +0.0% | 0.0% | 13.0% |
| `T5_macos_roam_profile` | `AlwaysRedundant` | 17.3 | 42.1 | 47.2 | 48.7 | -2.5% | 91.0% | 100.0% |
| `T5_macos_roam_profile` | **`JAHR (15% budget)`** | **17.6** | **45.0** | **48.4** | **136.5** | -0.2% (`p99.9 -19.2%`) | **4.2%** | **22.1%** |

*(Note: `StaticIntentAware` intentionally matches `MinRtt` on `StreamIntent::Interactive` because it delegates interactive streams to `schedule_min_rtt`.)*

### Headline Takeaway
- **`T1_wifi_walkout`:** JAHR captures **99.4%** of `AlwaysRedundant`'s `p99` reduction (**`-66.3%`** vs. `-66.7%`) with **`18.1×` fewer hedges** (`5.0%` vs. `90.5%`) and **`4.0×` less metered cellular TX** (`25.1%` vs. `100.0%`).
- **`T2_burst_interference`:** JAHR captures **99.1%** of `AlwaysRedundant`'s `p99` reduction (**`-66.5%`** vs. `-67.1%`) with **`13.3×` fewer hedges** (`7.0%` vs. `93.2%`) and **`3.4×` less metered cellular TX** (`29.4%` vs. `100.0%`).
- **`T4_calm_control`:** JAHR incurs **`0.0%` metered waste** (`AlwaysRedundant` wastes `100.0%`).
- **`T5_macos_roam_profile`:** JAHR cuts `p99.9` from `168.9 ms` to **`136.5 ms` (`-19.2%`)** with only `4.2%` hedging.

---

## Tier 1 Pareto Budget Sweep

<p align="center">
  <img src="assets/jahr-pareto-eval.png" alt="JAHR Pareto frontier showing p99 latency vs metered cellular TX across MinRtt, AlwaysRedundant, and JAHR budgets" width="100%" />
</p>

| Trace | JAHR Budget | p50 (ms) | p99 (ms) | Δ p99 vs `MinRtt` | Hedged % | Metered TX % |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `T1_wifi_walkout` | 5% | 17.0 | 43.7 | -66.2% | 3.1% | 26.8% |
| `T1_wifi_walkout` | 10% | 16.9 | 43.6 | -66.2% | 4.2% | 25.0% |
| `T1_wifi_walkout` | 15% | 16.9 | 43.5 | -66.3% | 5.0% | 25.1% |
| `T1_wifi_walkout` | 25% | 16.8 | 43.5 | -66.3% | 6.0% | 24.1% |
| `T1_wifi_walkout` | 50% | 16.7 | 43.4 | -66.4% | 8.3% | 23.6% |
| `T1_wifi_walkout` | 100% | 16.7 | 43.3 | -66.4% | 10.9% | 23.8% |
| `T2_burst_interference` | 5% | 19.3 | 44.8 | -66.5% | 3.8% | 32.8% |
| `T2_burst_interference` | 10% | 19.0 | 44.7 | -66.5% | 5.3% | 28.9% |
| `T2_burst_interference` | 15% | 19.0 | 44.8 | -66.5% | 7.0% | 29.4% |
| `T2_burst_interference` | 25% | 18.7 | 44.7 | -66.5% | 8.6% | 24.6% |
| `T2_burst_interference` | 50% | 18.4 | 44.5 | -66.7% | 13.3% | 23.5% |
| `T2_burst_interference` | 100% | 18.3 | 44.0 | -67.0% | 17.7% | 24.2% |

*(Total `Metered TX %` stays slightly higher at very tight budgets like `5%` because when a hedge is suppressed during a severe outage/loss burst, JAHR fails over `Pin(metered)` instead of hedging — protecting latency at the cost of a brief failover window.)*

---

## Tier 2 — Live `noq 1.7` Wire Evaluation (Before & After Transport Fixes)

Running `120` live `noq 1.7` (`aws-lc-rs` + `X25519MLKEM768`) messages (`0..29` calm, `30..84` Wi-Fi `25%` loss + `25 ms` jitter, `85..119` calm, periodic ping every `5` msgs) initially uncovered two real transport/runtime defects:

1. **Cumulative lifetime `loss_rate`:** `MultipathConnection::path_stats()` and `QuicConnection::observed_metrics()` divided lifetime `lost_packets / sent_packets`, causing `2–3` initial loopback handshake PTO losses to latch `PathId(0)` as `Degraded` from message `0` onward (and masking fresh loss bursts on long sessions).
2. **Stalled recovery streaks:** `MultipathSession::path_snapshots()` never incremented `path_recovery_streaks` when a `Degraded`/`Suspect` path received healthy inbound datagrams, so sessions without `enable_path_manager` stayed latched in `Degraded` permanently.

Both are now fixed: `hodion-transport` tracks per-path windowed counter-delta EWMA `loss_rate` (`α_up = 0.45`, `α_down = 0.30`) and RFC 6298 derived `rtt_var` via `PathMetricsTracker` (seeded from baseline counters on connection/path open), and `MultipathSession::path_snapshots()` advances `path_recovery_streaks` on fresh healthy RX datagrams.

### Measured Live `noq 1.7` Results (Post-Fix)

| Scheduler | Delivered | p50 (ms) | p95 (ms) | p99 (ms) | Wi-Fi Drops | Hedged % | Metered TX % |
| :--- | :--- | ---: | ---: | ---: | :--- | ---: | ---: |
| `MinRtt` | 120/120 | 20.6 | 21.8 | 32.9 | 73 | 0.0% | 50.0% |
| `AlwaysRedundant` | 120/120 | 20.7 | 21.9 | 22.1 | 75 | 45.0% | 96.7% |
| **`JAHR (15% budget)`** | **120/120** | **20.7** | **22.0** | **32.9** | 71 | **15.8%** | **66.7%** |

*Before the fix, all three schedulers were latched onto metered `PathId(1)` (`95.8–96.7%` metered TX, `0.0%` hedged). After the fix, `MinRtt` starts `Active` on Wi-Fi (`50.0%` metered TX), `AlwaysRedundant` still consumes `96.7%` metered TX (`45.0%` hedged, `p99 = 22.1 ms`), and `JAHR (15% budget)` hedges right at its budget (`15.8%` hedged) while cutting metered TX by **30.0 percentage points** vs. `AlwaysRedundant` (`66.7%` vs. `96.7%`). Note that on localhost, `noq` can still emit post-handshake `NEW_CONNECTION_ID`/control PTO losses (`lost = 4`) right after `from_noq` returns on some runs (`AlwaysRedundant` and `JAHR` started `Degraded` on this run and recovered dynamically via the new windowed EWMA + recovery streaks).*

---

## Tier 3 — Control-Plane Microbenchmarks (`core_control_plane`)

| Operation | Median | p95 | Approx. ops/s |
| :--- | ---: | ---: | ---: |
| `scheduler/intent_aware_2_interactive` | 26.6 ns | 44.9 ns | 37,664,783 |
| `scheduler/jahr_2_interactive_calm` | **51.9 ns** | **68.3 ns** | **19,263,183** |
| `scheduler/jahr_2_interactive_impaired` | **48.2 ns** | **65.2 ns** | **20,750,504** |
| `scheduler/jahr_16_interactive` | **308.2 ns** | **419.7 ns** | **3,244,295** |
| `health/evaluate_path_health` | 2.8 ns | 6.0 ns | 359,818,364 |
| `registry/update_observed` | 8.1 ns | 8.3 ns | 124,094,883 |
| `dedup/check_and_insert_window_1024` | 25.0 ns | 36.4 ns | 39,996,640 |
