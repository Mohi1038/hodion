# Changelog

All notable changes to HODION are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) (pre-`1.0`: minor versions may introduce breaking API changes).

---

## [0.1.0] - 2026-12-21

Developer preview release completing Phases 0–6 of the initial HODION roadmap. **Not yet Production-ready** (physical multi-NIC roaming hardware validation, Linux `netns` CI runs, continuous `cargo-fuzz`, and an independent third-party cryptographic audit remain pre-`1.0` gates).

### Added
- **Phase 0 — Foundation & Architecture:**
  - 4-crate Edition 2024 workspace (`hodion-core`, `hodion-net`, `hodion-transport`, `hodion`) with `#![forbid(unsafe_code)]`, `unwrap_used = "deny"`, `clippy::pedantic = "warn"`, `missing_docs = "warn"`, and dual `MIT OR Apache-2.0` licensing.
  - Design documentation: `README.md`, `ARCHITECTURE.md`, `RESEARCH.md`, `ROADMAP.md`, `THREAT_MODEL.md`, and ADRs `0001`–`0004`.
  - Pure sans-I/O `PeerId`, `SessionId`, `SessionState` FSM, `PathId`, `PathState` FSM, `StreamIntent`, `TransportCapabilities`, and `TransportKind` capability contracts.
- **Phase 1 — Authenticated Single-Path Session:**
  - Ed25519 `Keypair` (zeroized on drop, redacted `Debug`), strict signature verification, and `PeerAuthPolicy` (`AllowAnyAuthenticated` / `AllowList`).
  - Mutual TLS 1.3 authentication using RFC 7250 Raw Public Keys (RFC 8410 Ed25519 SPKI DER), ALPN `hodion/0.1`, 0-RTT disabled.
  - `quinn 0.11` adapter keeping `quinn` and `rustls` private; `Node`, `NodeBuilder`, `Session`, bidirectional streams, datagrams, and `ping_pong` example.
- **Phase 2 — Multi-Interface Network Awareness & Telemetry:**
  - `hodion-net`: `discover_interfaces` (`if-addrs`), deterministic `diff_snapshots`, abort-on-drop `InterfaceWatcher`, and safe `socket2` `bind_udp_to_interface`.
  - `hodion-core`: `ObservedPathMetrics` vs. `EstimatedPathMetrics`, hysteresis `evaluate_path_health`, `ProbePolicy` / 3× anti-amplification `ProbeBudget`, bounded `PathRegistry`, `EndpointFilterPolicy`, and `StaticPeerLocator`.
  - `hodion-transport`: live `quinn` metrics, `QuicEndpoint::from_udp_socket`, and deterministic loopback impairment proxy (`hodion::sim::ImpairmentProxy`).
  - `docs/adr/0005-multipath-quic-backend.md` selecting `noq 1.7` over `tquic 1.6`.
- **Phase 3 — Migration & Outage Recovery:**
  - `SessionEvent::PathMigrated`, `SessionEvent::Recovered`, `RecoveryPolicy`, `FailoverConfig`, and `select_failover_action`.
  - Live RFC 9000 socket/interface rebind migration (`migrate_session_to_socket`, `migrate_session_to_interface`) preserving open streams.
  - Automatic authenticated outage recovery (`connect_peer_with_recovery`) preserving `SessionId` and pinned `PeerId` (explicit closes never trigger recovery).
  - `live_migration` example and `phase3_migration` integration tests.
- **Phase 4 — Concurrent Multipath & Intent-Driven Scheduling:**
  - `noq 1.7` (`draft-ietf-quic-multipath`) backend reusing the shared RFC 7250 TLS layer; MSRV bumped from `1.85` to `1.89`.
  - Sans-I/O `MultipathScheduler` / `SchedulerPolicy` (`PrimaryBackup`, `MinRtt`, `Redundant`, `IntentAware` with HoL asymmetry gate and metered-cost guards) and bounded FIFO `RedundantDeduplicator`.
  - `MultipathNode`, `MultipathSession`, `send_redundant`, concurrent bounded `JoinSet` `recv_redundant` (preventing RFC 9000 §2.1 HoL stalls), `multipath_intents` example, and `phase4_multipath` tests.
- **Phase 5 — Benchmarks & Hardening:**
  - Zero-dependency control-plane microbenchmarks (`crates/hodion-core/benches/core_control_plane.rs`).
  - Release `quinn` vs. `noq` workload benchmark runner (`crates/hodion/examples/bench_suite.rs`) and published measurements in `docs/BENCHMARKS.md`.
  - Deterministic fuzz-style and stress hardening tests (`crates/hodion/tests/phase5_hardening.rs`).
  - Linux dual-`veth` `ip netns` + `tc netem` lab script (`scripts/netns_lab.sh`).
- **Phase 6 — Developer-Ready Release Prep:**
  - Validated `NodeConfig`, `HODION_*` environment loader, `ConfigError`, `NodeBuilder::from_config`, `MultipathNodeBuilder::from_config`, and Unix `0o600` keypair persistence (`save_keypair_file`, `load_keypair_file`, `load_or_generate_keypair`).
  - Runnable rustdoc examples across all 4 workspace crates.
  - `docs/DEVELOPER_GUIDE.md`, `docs/COMPATIBILITY.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, and `.github/workflows/ci.yml`.
  - Complete workspace crate metadata and `0.1.0` version bump.

### Fixed
- Prevented `Duration::from_secs_f64` panic/overflow in `schedule_bulk` when extreme synthetic RTT ratios are passed (`crates/hodion-core/src/scheduler.rs`).
- Resolved RFC 9000 §2.1 head-of-line blocking in `MultipathSession::recv_redundant` by draining incoming replica streams concurrently (bounded to 64 readers).
