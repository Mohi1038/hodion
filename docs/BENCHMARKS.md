# Benchmarks & Performance Methodology

> **No benchmark theatre:** Every number below was measured directly on the
> workstation listed below from commands committed to this repository.
> Simulated loopback proxy measurements are explicitly distinguished from
> Linux `netns`/`tc netem` ([scripts/netns_lab.sh](../scripts/netns_lab.sh))
> and physical multi-NIC hardware tests.

---

## 1. Test Environment

- **CPU:** Apple M4 (`aarch64`)
- **OS:** macOS 27.3
- **Toolchain:** `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1`
- **Build Profile:** `--release` (and `bench` optimized profile)
- **Network Harness:**
  - Control-plane microbenchmarks: in-process, zero I/O (`hodion-core`)
  - Transport workload benchmarks: **simulated loopback UDP proxy** (`hodion::sim::ImpairmentProxy`) on `lo0`, **not** kernel `netns`/`tc netem` or real physical NICs.

To reproduce locally:

```bash
cargo bench -p hodion-core --bench core_control_plane
cargo run --release -p hodion --example bench_suite
```

---

## 2. Control-Plane Microbenchmarks (`hodion-core`)

Zero-dependency release harness (`31` samples per operation with warmup and `std::hint::black_box`).

| Operation | Median | p95 | Approx. ops/s |
| :--- | ---: | ---: | ---: |
| `scheduler/intent_aware_2_interactive` | 25.8 ns | 31.5 ns | 38,784,644 |
| `scheduler/intent_aware_2_bulk_symmetric` | 51.3 ns | 89.4 ns | 19,505,839 |
| `scheduler/intent_aware_2_bulk_asymmetric` | 36.9 ns | 41.8 ns | 27,091,094 |
| `scheduler/intent_aware_2_background` | 73.5 ns | 76.1 ns | 13,612,387 |
| `scheduler/intent_aware_2_redundant` | 28.0 ns | 29.4 ns | 35,746,202 |
| `scheduler/intent_aware_16_bulk` | 192.5 ns | 225.0 ns | 5,194,584 |
| `scheduler/intent_aware_16_background` | 374.4 ns | 391.6 ns | 2,670,940 |
| `scheduler/min_rtt_16` | 143.5 ns | 150.9 ns | 6,967,830 |
| `health/evaluate_path_health` | 5.3 ns | 5.5 ns | 189,753,321 |
| `registry/update_observed` | 15.4 ns | 16.2 ns | 64,891,032 |
| `dedup/check_and_insert_window_1024` | 48.7 ns | 56.1 ns | 20,527,748 |
| `identity/peer_id_from_hex` | 45.6 ns | 50.0 ns | 21,914,806 |
| `identity/ed25519_sign` | 17,188.9 ns | 18,408.6 ns | 58,177 |
| `identity/ed25519_verify_strict` | 45,503.3 ns | 52,319.2 ns | 21,976 |

*Note on Criterion:* `criterion 0.8` was initially evaluated, then replaced with a zero-dependency `harness = false` Cargo bench because `crates.io` index access timed out in the current environment. Criterion can be layered back later without changing the benchmarked code.

---

## 3. Single-Path (`quinn`) vs. Multipath (`noq`) Workload Suite

Exact output from `cargo run --release -p hodion --example bench_suite`:

### 3.1 Connection Establishment (Handshake Latency)

| Workload | p50 | p95 | p99 |
| :--- | ---: | ---: | ---: |
| Handshake (single-path `quinn`, 20 runs) | 2.06 ms | 3.51 ms | 5.17 ms |
| Handshake (multipath `noq`, 20 runs) | 2.02 ms | 2.18 ms | 3.02 ms |

### 3.2 Bulk Throughput (4 MiB payload, median of 3 trials, direct loopback)

| Backend | Median Throughput |
| :--- | ---: |
| Single-path `quinn` (`Node`) | 189.6 MiB/s |
| Multipath `noq` (`MultipathNode`, 1 path) | 178.7 MiB/s |
| Asymmetric 256 KiB (`10ms` + `80ms`, `IntentAware Bulk` → `Some(Pin(PathId(0)))`) | 149.08 ms (1.7 MiB/s) |

### 3.3 Lossy Tail Latency (20 messages, simulated UDP proxy)

| Workload | p50 | p95 | p99 |
| :--- | ---: | ---: | ---: |
| Single-path `quinn` **echo** (25ms one-way, 15% loss) | 53.98 ms | 212.75 ms | 387.48 ms |
| Multipath `Redundant` **one-way** (25ms/15% + 20ms/0%) | 21.78 ms | 22.10 ms | 22.53 ms |

> **Comparability caveat:** Row 1 measures round-trip echo (`2×` propagation delay) while row 2 measures one-way delivery arrival (`1×` propagation delay). Absolute latencies are therefore **not** 1:1 comparable; the meaningful comparison is **tail amplification (`p99 / p50`)**:
> - Single-path under 15% loss: `387.48 / 53.98` ≈ **7.18×** tail amplification.
> - Multipath `Redundant` with a clean backup path: `22.53 / 21.78` ≈ **1.03×** (flat tail).

### 3.4 Migration & Outage Recovery

| Operation | p50 | max |
| :--- | ---: | ---: |
| Live RFC 9000 `lo0` rebind + open-stream echo (5 runs) | 0.27 ms | 0.43 ms |
| Simulated blackhole recovery (`300ms` idle timeout, 3 runs) | 304.43 ms | 306.92 ms |

---

## 4. Real macOS Physical Wi-Fi Roaming Validation (Single-NIC Handoff)

> **Environment label:** Real physical hardware measurement on Apple M4 /
> macOS 27.3 via `cargo run -p hodion --example physical_dual_nic --offline -- --roam-stun 90`
> using `en0` (Wi-Fi), `IP_BOUND_IF` (`bind_udp_to_interface`), `InterfaceWatcher`
> (250 ms poll), and real WAN STUN (`stun.l.google.com:19302` ->
> `74.125.250.129:19302`). This validates **single-NIC physical roaming**, not
> simultaneous dual-NIC aggregation.

### 4.1 Measured Uplinks & Live Handoff (`Samsung A14 Hotspot` -> `Home Wi-Fi`)

| Phase | Local IP (`en0`) | OS Kind / Cost / State | Public Reflexive IP (STUN) | STUN RTT |
| :--- | :--- | :--- | :--- | ---: |
| Static Home Wi-Fi probe | `192.168.31.97` | `Wifi` / `Metered` / `Up` | `157.48.109.122:55434` | 41.69 ms |
| Static Home Wi-Fi probe (2nd) | `192.168.31.97` | `Wifi` / `Metered` / `Up` | `157.48.109.122:60960` | 28.19 ms |
| Roam baseline (Samsung A14 Hotspot) | `10.252.92.195` | `Wifi` / `Unmetered` / `Up` | `157.48.238.45:54795` | 772.76 ms |
| Roam post-handoff (Home Wi-Fi) | `192.168.31.97` | `Wifi` / `Metered` / `Up` | `157.48.109.122:52915` | 100.47 ms |

*(An earlier standalone hotspot STUN probe measured `157.48.238.45:64237` at `448.80 ms` RTT.)*

Observed `InterfaceWatcher` transition sequence during the live handoff:

1. `t = 63.58s`: `StateChanged { name: "en0", from: Up, to: Down }`
2. `t = 63.79s`: `Removed { name: "en0" }`
3. `t = 64.13s`: `Added(en0, index: 11, IPv4 192.168.31.97 + IPv6, Wifi, Metered, Up)`
4. `Node::bind_interface` pinned cleanly to `en0` (`192.168.31.97`)
5. STUN probe over pinned `IP_BOUND_IF` socket succeeded on the first attempt (`157.48.109.122:52915`, RTT `100.47 ms`)

- **IP convergence time:** `0.55 s` (`t = 63.58s` -> `t = 64.13s`)
- **Total roam-to-STUN-ready time:** `0.80 s`
- **Public uplink change confirmed:** `157.48.238.45` -> `157.48.109.122`

### 4.2 Real-World macOS Findings

- **OS cost flags reflect Low Data Mode, not hotspot type:** macOS `ifconfig` reported `constrained` (`Metered`) on the Home Wi-Fi and no `expensive`/`constrained` flag (`Unmetered`) on the Samsung Android Wi-Fi hotspot. Applications that must avoid cellular hotspot quotas cannot rely solely on OS `ifconfig` flags when connecting over a third-party Wi-Fi hotspot.
- **Simultaneous dual-NIC limitation on this host:** Samsung Android USB tethering (`0x04e8:0x6864`, RNDIS) appeared on the macOS USB bus, but Apple Silicon macOS has no built-in RNDIS driver, and macOS 27.3 no longer lists **Bluetooth PAN** under *Network → Add Service…*. Simultaneous dual-NIC physical validation therefore requires a macOS-supported second adapter (e.g., iPhone USB CDC-NCM, USB-C Ethernet, or a second Wi-Fi adapter) — or a Linux host/`netns` lab.

---

## 5. Real Linux Kernel `netns` + `tc netem` Dual-`veth` Validation

> **Environment label:** Real Linux kernel networking stack via Docker Desktop
> `28.5.1` (`Linux 6.10.14-linuxkit aarch64`, `rustc 1.100.1`), running
> `./scripts/run_netns_validation.sh` across isolated namespaces `hodion-a`
> (`veth-a0: 10.200.0.2/24`, `veth-a1: 10.200.1.2/24`) and `hodion-b`
> (`veth-b0: 10.200.0.1/24`, `veth-b1: 10.200.1.1/24`). All workspace unit,
> integration, hardening, and doc tests passed natively on Linux with zero
> warnings, and `SO_BINDTODEVICE` succeeded on both `veth-a0` and `veth-a1`.

### 5.1 `tc netem` Profiles (`symmetric`, `asymmetric`, `lossy`)

| Profile | Kernel `tc netem` Rules | Observed SRTT / Loss | Scheduler Directive | Measured Result |
| :--- | :--- | :--- | :--- | :--- |
| `symmetric` | `veth-a0/b0`: 10ms±2ms 50mbit; `veth-a1/b1`: 12ms±2ms 50mbit | `p0`: 24.89 ms (0%); `p1`: 37.61 ms (0%) | `Interactive` → `Pin(0)`; `Bulk` → `Aggregate([0, 1])` | `2.00 MiB` echo in `572.83 ms` (`3.49 MiB/s`) |
| `asymmetric` | `veth-a0/b0`: 8ms±1ms 100mbit; `veth-a1/b1`: 80ms±10ms 15mbit | `p0`: 20.17 ms (0%); `p1`: 108.86 ms (0%) | `Interactive` → `Pin(0)`; `Bulk` → `Pin(0)` | `0.50 MiB` echo in `347.01 ms` (`1.44 MiB/s`) |
| `lossy` (single-path, 1-way) | `veth-a0/b0`: 20ms±5ms 10% loss | `20` msgs, 25ms spacing | Single-path `Node` | `p50=23.93 ms`, `p95=30.23 ms`, `p99=30.23 ms` (`1.26×`) |
| `lossy` (redundant, 1-way) | `p0`: 20ms±5ms 10% loss; `p1`: 25ms±5ms 0% loss | `p0`: `Degraded` (`3/23`, `13.0%`); `p1`: `Active` (`0%`) | `Redundant` across `[0, 1]` | `p50=27.04 ms`, `p95=30.05 ms`, `p99=30.05 ms` (`1.11×`) |

*(Note: With 20 messages at 10% loss and 25 ms spacing, both one-way runs stayed tight — `1.26×` vs `1.11×` — and `p0` was accurately flagged `Degraded` while `p1` remained `Active`. Larger sample counts or higher burst loss are needed to stress worst-case RTO amplification under kernel `netem`.)*

### 5.2 Real `ip link set veth-a0 down` Failover Comparison

| Mode | Trigger | Observed Sequence | Recovery Time | Session Continuity |
| :--- | :--- | :--- | ---: | :--- |
| Autonomous Multipath (`MultipathNode::connect_managed`) | `ip link set veth-a0 down` | `p0`: `Active → Suspect → Failed → PathClosed(0)`; `p1`: stayed `Active` (`44.17 ms`, `0%` loss) | **789.93 ms** | Same `SessionId`, stream survived |
| Single-Path Outage Recovery (`Node::connect_peer_with_recovery`) | `ip link set veth-a0 down` | `Active → Recovering → Recovered` onto `10.200.1.1:4545` | **3,645.79 ms** | Same `SessionId`, new stream echoed |

*(Multipath autonomous failover completed **4.6× faster** than single-path outage recovery on the same kernel link-down event because the surviving `veth-a1` path was already open and validated.)*

### 5.3 Post-Migration Re-Verification (`aws-lc-rs v1.20.0`, `X25519MLKEM768` PQ Hybrid KX)

After migrating `rustls`, `quinn`, and `noq` off deprecated `ring` to `aws-lc-rs v1.20.0` with `prefer-post-quantum` (`X25519MLKEM768`), the full Linux `netns` validation suite (`./scripts/run_netns_validation.sh`) was re-run cleanly on `Linux 6.10.14-linuxkit aarch64` with zero warnings:

- `symmetric`: `2.00 MiB` echo in `560.93 ms` (**`3.57 MiB/s`**), `Bulk → Aggregate([0, 1])`
- `asymmetric`: `0.50 MiB` echo in `351.45 ms` (**`1.42 MiB/s`**), `Bulk → Pin(0)`
- `lossy`: single-path `p50=25.07 ms` / `p99=29.15 ms` (`1.16×`); redundant `p50=25.52 ms` / `p99=31.13 ms` (`1.22×`), `p0` auto-classified `Degraded` (`2/23`, `8.7%`)
- `ip link set veth-a0 down`: autonomous multipath failover in **`779.59 ms`**; single-path outage recovery in **`3,654.09 ms`** (both preserved `SessionId`)

---

## 6. Continuous Fuzzing Verification (`cargo-fuzz` / `libFuzzer`)

> **Environment label:** Native macOS `aarch64` (Apple M4), `cargo-fuzz v0.13.2`,
> `rustc 1.103.0-nightly (47a8f579a 2026-12-20)`, `-max_total_time=10` per target
> (nightly workflow configured in `.github/workflows/fuzz.yml`).

| Fuzz Target | Executions | Wall Time | Coverage (`cov` / `ft`) | Crashes / Panics |
| :--- | ---: | ---: | :--- | ---: |
| `peer_id_hex` | 7,173,723 | 11 s | `57` / `112` | 0 |
| `lan_beacon` | 1,424,201 | 11 s | `533` / `854` | 0 |
| `stun_codec` | 6,910,826 | 11 s | *(truncated)* | 0 |
| `punch_probe` | 7,213,883 | 11 s | `36` / `36` | 0 |
| `relay_frame` | 2,580,121 | 11 s | *(truncated)* | 0 |
| `redundant_frame` | 6,880,150 | 11 s | `65` / `65` | 0 |
| **Total** | **32,182,904** | **66 s** | — | **0** |

*(The `cov`/`ft` summary lines for `stun_codec` and `relay_frame` scrolled past `tail -n 10` due to libFuzzer dictionary output; both targets completed cleanly with exit code 0 and zero crashes.)*

---

## 7. Soak & Resource-Leak Verification (`soak_test`)

> **Environment label:** Release build on macOS `aarch64` (Apple M4), loopback sockets (`lo0`) and **simulated** `hodion::sim::ImpairmentProxy`, using `crates/hodion/examples/soak_test.rs` (`--offline`).

### 7.1 Combined 30 s Churn Soak (`--mode all --secs 30`)

Runs continuous `Node`, `MultipathNode`, and `RelayServer`/`RelayClient` churn cycles (with a replayed `Register` probe each relay cycle to confirm live rejection) and samples process RSS (`ps -o rss=`) and open FDs (`/dev/fd`):

| Checkpoint | `single` | `mp` | `relay` | `streams` | `rss_kib` | `open_fds` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline | 0 | 0 | 0 | 0 | `2,672` | `8` |
| `t = 5.0 s` | 142 | 142 | 28 | 596 | `11,056` | `32` |
| `t = 10.0 s` | 284 | 284 | 56 | 1,192 | `11,152` | `33` |
| `t = 15.0 s` | 427 | 427 | 85 | 1,793 | `11,168` | `33` |
| `t = 20.0 s` | 572 | 572 | 114 | 2,402 | `11,280` | `33` |
| `t = 25.1 s` | 715 | 715 | 143 | 3,003 | `11,216` | `33` |
| `t = 30.0 s` | 855 | 855 | 171 | 3,591 | `11,248` | `33` |
| **Post-teardown (1.5 s)** | **855** | **855** | **171** | **3,591** | **`11,248`** | **`12`** |

Summary: `errors=0`, `relay_stats: forwarded=3794 dropped=171 replay_rejected=171`, `peak rss_kib=11,280`, `peak open_fds=33`, `final open_fds=12` (`+4` vs. baseline `8`, within the `<= baseline + 6` check).

### 7.2 Isolated 10 s Component Profiles

| Mode | Workload (10 s) | `rss_kib` (baseline → `t=2 s` → `t=10 s` → final) | `open_fds` (baseline → peak → final) |
| :--- | :--- | :--- | :--- |
| `reused` | `316` single + `316` mp (`1,264` streams, reused endpoints) | `2,608` → `9,936` → `10,096` → `10,112` (flat) | `8` → `17` → `12` |
| `single` | `18,096` new `Node` / `quinn::Endpoint`s & streams | `2,592` → `29,744` → `29,808` → `29,824` (flat) | `8` → `161` → `12` |
| `multipath` | `330` new `MultipathNode` / `noq::Endpoint`s (`990` streams) | `2,624` → `9,280` → `9,408` → `9,424` (flat) | `8` → `20` → `12` |

### 7.3 Real Defect Caught by `soak_test`

Before commit `9f0c8b7`, running `soak_test` exhausted `RelayClient`'s `max_tunnels: 64` cap (`NoReachableEndpoints`) because loopback relay tunnel sockets/tasks were never evicted when peers went idle. Adding `tunnel_idle_ttl` (default `120 s`), per-tunnel `last_active_ms` tracking, idle pruning on refresh ticks and cap hits, and `remove_tunnel` / `active_tunnels` fixed the leak. In addition, an initial `mode=all` run climbed linearly (`14,928 → 36,256 KiB`) because the harness aborted the loopback tunnel before `CONNECTION_CLOSE` reached `relay_node`; adding a `15 ms` close flush and `max_idle_timeout: 5 s` on the test server flattened steady-state RSS to `11,056 → 11,248 KiB`.

---

## 8. JAHR Adaptive Hedged Scheduler Evaluation

Full results, Pareto budget sweep, live `noq 1.7` findings, and reproduction commands live in [docs/SCHEDULER_EVAL.md](SCHEDULER_EVAL.md) (design in [ADR-0006](adr/0006-adaptive-hedged-scheduler.md)).

- **Control-plane cost (`core_control_plane` release):** `jahr_2_interactive_calm` **`51.9 ns`** median (`p95: 68.3 ns`), `jahr_2_interactive_impaired` **`48.2 ns`**, `jahr_16_interactive` **`308.2 ns`**.
- **25,000-sample calibrated trace suite (`scheduler_eval`):**
  - `T1_wifi_walkout`: `p99` **`129.1 ms → 43.5 ms` (`-66.3%`)** vs. `MinRtt` with `5.0%` hedged / `25.1%` metered TX (vs. `90.5%` / `100.0%` for `AlwaysRedundant`).
  - `T2_burst_interference`: `p99` **`133.4 ms → 44.8 ms` (`-66.5%`)** vs. `MinRtt` with `7.0%` hedged / `29.4%` metered TX (vs. `93.2%` / `100.0%` for `AlwaysRedundant`).
  - `T4_calm_control`: **`0.0%` metered waste** (`100.0%` for `AlwaysRedundant`).
  - `T5_macos_roam_profile` (`0.55 s` host `en0` outage): `p99.9` **`168.9 ms → 136.5 ms` (`-19.2%`)** with `4.2%` hedged.

---

## 9. Honest Engineering Takeaways & Known Limitations

1. **Control-plane overhead is negligible:** Path health evaluation (`5.3 ns`), registry updates (`15.4 ns`), deduplication (`48.7 ns`), and 2–16 path scheduling (`25.8–374.4 ns`) are orders of magnitude below network RTTs.
2. **Single-path raw loopback throughput favors `quinn`:** Over a single clean loopback path, `noq` multipath framing delivered **178.7 MiB/s vs. 189.6 MiB/s** (~5.7% lower). Multipath should **not** be enabled unconditionally for single-interface loopback/LAN workloads that don't need it.
3. **Asymmetric throughput is dominated by initial congestion window and RTT:** Pinning `256 KiB` onto the `10ms` path avoided the `80ms` path, preventing cross-path reorder stalls. True multi-NIC bandwidth aggregation benchmarks require Linux `netns` + `tc netem` (`scripts/netns_lab.sh`) or two physical links.
4. **Live migration is sub-millisecond on loopback; outage recovery tracks idle timeout:** RFC 9000 socket rebind completed in `0.27 ms` median. Total blackhole recovery completed in `304.43 ms` median — only `~4.4 ms` above the configured `300 ms` idle timeout.
5. **Not yet measured:** Simultaneous physical dual-NIC roaming (Wi-Fi ↔ Ethernet / iPhone USB / 5G), bare-metal Linux x86_64/multi-NIC runs outside Docker `netns`, CPU/RSS memory profiling under sustained multi-session load, and comparisons against external stacks (e.g., MPTCP, Iroh).
