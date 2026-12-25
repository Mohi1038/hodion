# Roadmap

HODION is developed incrementally. Every phase must deliver real, testable, inspectable engineering output before advancing. Features track explicit maturity stages:

`Planned` → `Designed` → `Implemented` → `Tested` → `Benchmarked` → `Production-ready`.

---

## Phase 0 — Research, Architecture & Workspace Foundation *(Completed)*

**Deliverables:**
- `README.md`, `ARCHITECTURE.md`, `RESEARCH.md`, `ROADMAP.md`, `THREAT_MODEL.md`.
- Architecture Decision Records in `docs/adr/` (`0001`–`0004`).
- Dual `MIT OR Apache-2.0` licensing, `.gitignore`, `rustfmt.toml`.
- Lean 4-crate Cargo workspace (`hodion-core`, `hodion-net`, `hodion-transport`, `hodion`) with strict lints and zero fake I/O stubs.
- Implemented & unit-tested Phase 0 foundations: `PeerId`, `SessionId`, `SessionState` FSM, `PathId`, `PathState` FSM, `StreamIntent`, `TransportCapabilities`, `TransportKind`, and passive interface descriptor enums.

**Exit Criteria:**
- All Phase 0 decisions approved.
- Docs and code maturity labels match exactly.
- `cargo fmt --all -- --check`, `cargo check --workspace --all-targets`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` all pass with zero warnings.
- **Gate:** Pause for maintainer review before starting Phase 1.

---

## Phase 1 — Real Authenticated Logical Session (Single Path) *(Completed)*

**Deliverables:**
- Ed25519 keypair generation, persistence helpers, and mutual peer authentication inside QUIC TLS 1.3 (RFC 7250 Raw Public Key / pinned self-signed Ed25519 cert; [ADR-0002](docs/adr/0002-peer-identity-and-auth.md)).
- Mainline `quinn` transport adapter inside `hodion-transport` ([ADR-0001](docs/adr/0001-transport-strategy.md)).
- Async Tokio session orchestration inside `hodion` wiring `SessionState` transitions to real transport lifecycle events.
- Bidirectional ordered streams + unreliable datagrams.
- Structured `tracing` observability keyed by `session_id` and `peer_id.short_hex()`.
- Integration tests covering two-peer session setup, concurrent streams, datagrams, wrong-`PeerId` rejection, and clean shutdown.

**Exit Criteria:**
- Two peers establish a mutually authenticated session solely by `PeerId` over loopback/LAN.
- Spoofed/untrusted keys are rejected during handshake.
- No leaked background tasks or hung futures on abrupt/graceful close.

---

## Phase 2 — Multi-Interface Network Awareness & Telemetry *(Completed)*

**Deliverables:**
- OS interface enumeration and live link-change watchers in `hodion-net` (macOS + Linux initially; Windows abstraction boundary documented).
- Per-interface UDP socket binding (`IP_BOUND_IF` on macOS, `SO_BINDTODEVICE` + source-routing notes on Linux).
- Pluggable `PeerLocator` trait (direct IP / LAN implementation; [ADR-0004](docs/adr/0004-initial-topology-scope.md)).
- Path registry + observed transport metric ingestion (RTT, RTT variance, loss, cwnd, bytes in flight) separated from estimated metrics.
- Rate-limited, anti-amplification-compliant active probing for candidate/standby paths.
- Deterministic in-process packet-impairment test harness (delay, jitter, loss, reordering, blackhole) for fast cross-platform testing on macOS and CI.
- **Time-boxed Multipath QUIC evaluation spike:** completed in [ADR-0005](docs/adr/0005-multipath-quic-backend.md) selecting `noq` over `tquic` for Phase 4 (with scheduler-hook verification as the Phase 4 entry gate).

**Exit Criteria:**
- Dynamic OS interface add/remove/IP changes are observed live without restart.
- Path health FSM transitions accurately under both deterministic simulated impairment and real interface events.
- Written `noq` vs. `tquic` ADR completed.

---

## Phase 3 — Path Failure Detection, Migration & Session Continuity *(Completed for Loopback/Simulated; Real Multi-NIC Pending)*

**Deliverables:**
- Fast path failure detection with hysteresis to prevent flapping.
- Active-to-standby path switching and QUIC connection migration over real interface transitions.
- Authenticated session recovery/resumption after brief total outage.
- Clear differentiation in events and docs between seamless migration (`Quic`/`MultipathQuic`) and reconnect-only recovery (`TcpTls`, if/when added).

**Exit Criteria:**
- *Verified (automated):* Active logical session migrates cleanly across fresh OS-interface-pinned loopback sockets (`lo0`) preserving open streams, recovers with mutual Ed25519 re-authentication after simulated blackhole outages (`phase3_migration.rs`), and passes automated Linux `netns` `ip link down` failover in CI (`ubuntu-latest`, `779.6 ms` multipath vs. `3,654.1 ms` single-path on Linux 6.10 `netns`).
- *Still pending on real dual-NIC hardware:* Simultaneous physical Wi-Fi ↔ Ethernet / USB-tether transitions (`examples/physical_dual_nic.rs` ready for 2nd host/NIC).

---

## Phase 4 — Concurrent Multipath & Intent-Driven Scheduling *(Completed)*

**Deliverables:**
- Selected Multipath QUIC backend (`noq` or `tquic` per Phase 2/3 ADR) integrated behind `hodion-transport`.
- Concurrent multi-path transmission with per-path congestion awareness.
- Public `StreamIntent` API wired to pure sans-I/O scheduler policies in `hodion-core`:
  - `PrimaryBackup`
  - `MinRtt`
  - `Redundant` (for `StreamIntent::Redundant`)
  - Asymmetric HoL-avoiding scheduler (BLEST/ECF-inspired)
- Interface cost enforcement (`Background` avoids `Metered` when unmetered paths exist).

**Exit Criteria:**
- Verified simultaneous packet transmission across ≥ 2 distinct interfaces/veth pairs.
- Under single-path loss spikes, `Redundant` demonstrably lowers tail latency vs. single-path.
- Under metered-cost policy, `Background` traffic stays off metered links while unmetered paths remain healthy.

---

## Phase 5 — Performance, Reliability Benchmarks & Hardening *(Completed — Real Multi-NIC Pending)*

**Deliverables:**
- Reproducible Criterion + Linux `netns` / `tc netem` benchmark suite measuring:
  - Single-path throughput vs. multipath throughput
  - End-to-end latency & tail latency (p50 / p95 / p99)
  - Packet loss & asymmetric RTT/bandwidth performance
  - Path failover & outage recovery time
  - CPU & memory consumption
  - Connection establishment latency
- Honest comparison against mainline single-path QUIC (`quinn`) and baseline `MinRtt` — explicitly documenting workloads where multipath is **slower** than single-path.
- Adversarial testing & `cargo-fuzz` targets covering control framing, FSM transitions, handshake floods, and path-churn floods.

**Exit Criteria:**
- Published reproducible methodology, hardware/OS environment specs, and raw results (zero benchmark theatre).
- All high-severity fuzz/stress issues resolved.

---

## Phase 6 — Developer-Ready Release *(Completed — `v0.1.0` Developer Preview)*

**Deliverables:**
- Stabilized `v0.1.0` public Rust API surface and SemVer policy (`docs/COMPATIBILITY.md`).
- Validated `NodeConfig`, `HODION_*` env overrides, `from_config` builders, and Unix `0o600` keypair persistence.
- Runnable rustdoc examples across all 4 crates and integration guide (`docs/DEVELOPER_GUIDE.md`).
- `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, and `.github/workflows/ci.yml` (Linux/macOS + MSRV `1.89`).
- Complete crate metadata (`readme`, `keywords`, `categories`) and `0.1.0` version bump.

**Exit Criteria:**
- *Verified:* Independent developer can integrate HODION from documentation, doc-tests, and examples; all offline checks pass on macOS `aarch64`.
- *Pre-`1.0` gates remaining (not claimed `Production-ready`):* Physical simultaneous dual-NIC roaming hardware validation and an independent third-party cryptographic audit.

---

## `v1.0.0-rc.1` — Production Release Candidate *(Completed)*

**Deliverables:**
- Autonomous `PathManager` & `MultipathNode` parity, signed LAN multicast discovery, RFC 5389 STUN + UDP hole punching, opaque encrypted relay (`HDR1`), `DynamicAuthPolicy` hot-reload, and hardened `KeyStore` (`0o600` files & macOS Keychain stdin).
- Bounded fail-closed `ReplayCache` wired into `RelayServer` and `LanPeerLocator`; `RelayClient` idle-tunnel eviction; `soak_test` verified flat RSS/FDs.
- Post-quantum TLS migration (`aws-lc-rs v1.20.0` + `X25519MLKEM768`) and `ed25519-dalek 3.0` (`curve25519-dalek >= 5.1.0`, resolving `RUSTSEC-2026-0620`).
- **JAHR** adaptive hedged multipath scheduler (`AdaptiveHedgedScheduler`, [ADR-0006](docs/adr/0006-adaptive-hedged-scheduler.md)), windowed EWMA loss + derived `rtt_var` (`PathMetricsTracker`), and `MultipathSession::path_snapshots()` recovery-streak progression.
- Continuous nightly `cargo-fuzz` (6 targets, 32.18M runs, 0 crashes), supply-chain CI (`cargo-deny` + `cargo-audit`), `windows-latest` CI, automated Linux `netns` + `tc netem` CI, and `.github/workflows/release.yml`.

**Remaining External Gates for Final `v1.0.0`:**
- Independent third-party cryptographic and security audit sign-off ([docs/AUDIT_SCOPE.md](docs/AUDIT_SCOPE.md)).
- Simultaneous physical dual-NIC roaming hardware validation (`examples/physical_dual_nic.rs`).

---

## Testing Strategy Across Environments

Every test suite must explicitly label whether it uses simulated or real networks:

1. **Deterministic Unit & Simulation Tests (macOS / Linux / CI):** Pure sans-I/O FSMs, scheduler policies, and in-process packet impairment (delay, jitter, loss, asymmetry, blackholes).
2. **Linux Network Namespace Tests (`netns` + `veth` + `tc netem`):** Multi-interface routing, source binding, link up/down events, asymmetric RTT/bandwidth/loss, reproducible in Linux CI / Lima / Docker.
3. **Physical Multi-Interface Tests (Phase 3+):** Real Ethernet + Wi-Fi + cellular/USB-tether transitions on hardware, documenting OS, NICs, and observed recovery behavior.
