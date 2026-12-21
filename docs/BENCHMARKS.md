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

## 4. Honest Engineering Takeaways & Known Limitations

1. **Control-plane overhead is negligible:** Path health evaluation (`5.3 ns`), registry updates (`15.4 ns`), deduplication (`48.7 ns`), and 2–16 path scheduling (`25.8–374.4 ns`) are orders of magnitude below network RTTs.
2. **Single-path raw loopback throughput favors `quinn`:** Over a single clean loopback path, `noq` multipath framing delivered **178.7 MiB/s vs. 189.6 MiB/s** (~5.7% lower). Multipath should **not** be enabled unconditionally for single-interface loopback/LAN workloads that don't need it.
3. **Asymmetric throughput is dominated by initial congestion window and RTT:** Pinning `256 KiB` onto the `10ms` path avoided the `80ms` path, preventing cross-path reorder stalls. True multi-NIC bandwidth aggregation benchmarks require Linux `netns` + `tc netem` (`scripts/netns_lab.sh`) or two physical links.
4. **Live migration is sub-millisecond on loopback; outage recovery tracks idle timeout:** RFC 9000 socket rebind completed in `0.27 ms` median. Total blackhole recovery completed in `304.43 ms` median — only `~4.4 ms` above the configured `300 ms` idle timeout.
5. **Not yet measured:** Real physical Wi-Fi ↔ Ethernet / 5G transitions, CPU/RSS memory profiling under sustained multi-session load, and comparisons against external stacks (e.g., MPTCP, Iroh).
