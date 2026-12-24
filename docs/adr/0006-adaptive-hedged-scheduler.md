# ADR-0006: JAHR — Jitter-Aware Hedged & HoL-Guarded Multipath Scheduler

- **Status:** Accepted & Implemented (`v0.1.0` post-preview / `Unreleased`)
- **Date:** 2026-12-22
- **Crates:** `hodion-core` (`adaptive_scheduler.rs`), `hodion` (`multipath.rs`)

## Context

HODION's initial `SchedulerPolicy::IntentAware` (Phase 4) handled static routing well: `Interactive` pinned the lowest-`SRTT` path (`MinRtt`), `Bulk` applied an `SRTT`-ratio head-of-line (HoL) gate, and `Redundant` unconditionally duplicated across top-$k$ paths.

On wireless and cellular links, that design exposes a fundamental tail-latency vs. cost trade-off:
1. **`MinRtt` lags behind burst loss and jitter:** `SRTT` is a smoothed mean. During correlated interference bursts or Wi-Fi walkout edges, `SRTT` remains lower than cellular `5G` while packet loss triggers QUIC `PTO`/`RTO` stalls — inflating `p99` latency by 3×+.
2. **Unconditional replication burns metered data:** `Redundant` eliminates those tail stalls, but replicates `90–100%` of traffic onto billed cellular paths even when Wi-Fi is completely healthy.
3. **Transport stats gap (`noq 1.7`):** `noq` reports `srtt` and cumulative `(sent_packets, lost_packets)` without `rtt_var`. Cumulative lifetime loss reacts sluggishly to fresh bursts while over-penalizing transient handshake PTO losses.

## Decision

Introduce **JAHR** (`AdaptiveHedgedScheduler`), a deterministic, sans-I/O implementation of `MultipathScheduler` wired into `MultipathNodeBuilder::custom_scheduler`, `MultipathSession::set_custom_scheduler`, and `MultipathSession::send_hedged`:

### 1. Online Estimators (Sans-I/O, Bounded to 64 Paths)
- **Derived `RTTVAR`:** When `observed.rtt_var` is `None`, JAHR updates an RFC 6298-style EWMA ($\beta = 0.25$) on $|\text{srtt}_t - \text{srtt}_{t-1}|$.
- **Slow-relaxing baseline `SRTT`:** Drops immediately on improvements (`srtt < baseline`) and relaxes slowly upward ($\alpha = 0.02$) so genuine RTT surges register clearly.
- **Counter-delta EWMA loss:** Computes instantaneous window loss from `(Δlost / Δsent)` with fast attack ($\alpha_{\text{up}} = 0.50$) and moderate decay ($\alpha_{\text{down}} = 0.15$).

### 2. Tail-Aware Completion Estimator ($\hat{T}_p$) & Risk Score ($R(p)$)
For each usable path $p$ with effective jitter $J_p = \max(\text{obs\_var}, \text{derived\_var})$, effective loss $\ell_p = \max(\text{obs\_loss}, \text{ewma\_loss})$, and $\text{RTO}_p = \max(\text{SRTT}_p + 4 J_p, 0.200\,\text{s})$:

$$\hat{T}_p = \text{SRTT}_p + k_\sigma J_p + \alpha_{\text{loss}} \ell_p \text{RTO}_p + \beta_{\text{probe}} f_p \text{SRTT}_p$$

where $f_p$ is the consecutive probe failure count (defaults: $k_\sigma = 2.0$, $\alpha_{\text{loss}} = 1.5$, $\beta_{\text{probe}} = 1.0$).

A normalized risk score $R(p) \in [0, 1]$ combines jitter ratio, effective loss, upward `SRTT` surge, probe failures, and `Degraded`/`Suspect` FSM state:

$$R(p) = \max\!\bigl(r_{\text{loss}},\, r_{\text{probe}},\, s_{\text{state}},\, 0.55 r_{\text{jit}} + 0.45 r_{\text{surge}}\bigr)$$

### 3. Selective Hedging & Debt-Preserving Metered Budget
- **Calm unmetered primary ($R(p^*) < \tau_{\text{hedge}}$):** Emits `Pin(p^*)` (`0%` replication overhead) and refills metered credits at rate $r = \text{max\_metered\_hedge\_ratio}$ up to burst cap $B$.
- **Transiently risky unmetered primary:** Even if a metered backup temporarily outranks an `Active` unmetered path with lower `SRTT` and `probe_failures == 0`, JAHR treats the unmetered path as the fast primary and emits `Duplicate([u, m])` (when credited) rather than silently shifting `100%` of traffic onto billed cellular data.
- **Exact asymptotic bound proof:** Every metered hedge subtracts $(1 - r)$ **without clamping to zero** (debt is preserved). Emergency hedges ($R \ge 0.85$) may dip credits once down to $-0.75$ (requiring `credits >= 0.25`). Therefore, after $N$ interactive decisions with $M$ metered hedges:

$$B + (N - M)r - M(1 - r) \ge -0.75 \implies \frac{M}{N} \le r + \frac{B + 0.75}{N}$$

  Unconditionally, even under a `100%` sustained outage storm.
- **Tail-aware `Bulk` HoL gate:** Excludes secondary paths whose $\hat{T}_p > \hat{T}_{p^*} \cdot \gamma_{\text{bulk}}$, effective loss exceeds threshold, risk $\ge 0.65$, or `send_headroom == 0`.

## Consequences

- **Positive:** Cuts `p99` tail latency by **66.3% (`T1_wifi_walkout`)** and **66.5% (`T2_burst_interference`)** vs. `MinRtt` in calibrated 25,000-sample paired trace evaluations — capturing **>99%** of `AlwaysRedundant`'s tail win with **13–18× fewer redundant hedges** and **~3.4–4× less metered cellular TX** — at only **`48–52 ns`** per 2-path decision (`308 ns` for 16 paths).
- **Positive:** Keeps `hodion-core` 100% sans-I/O, `#![forbid(unsafe_code)]`, and backwards-compatible with `MultipathScheduler` and `SchedulerPolicy`.
- **Honest limitations:**
  - Trace evaluations use calibrated synthetic Gilbert-Elliott models (plus the host macOS `en0` `0.55 s` roaming outage profile), not outdoor multi-carrier cellular drive tests.
  - `hodion-transport` now uses windowed counter-delta EWMA `loss_rate` and derived RFC 6298 `rtt_var` (`PathMetricsTracker`) alongside recovery-streak advancement in `MultipathSession::path_snapshots()`, cutting live `noq 1.7` metered TX for `MinRtt`/`JAHR` from `96.7%` down to `50.0%`/`66.7%` (see [docs/SCHEDULER_EVAL.md](../SCHEDULER_EVAL.md) Tier 2). On localhost, `noq` can still emit brief post-handshake PTO losses right after `from_noq` returns, which now decay cleanly instead of latching permanently.
