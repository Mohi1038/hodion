# Changelog

All notable changes to HODION are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) (pre-`1.0`: minor versions may introduce breaking API changes).

---

## [Unreleased]

---

## [1.0.0-rc.1] - 2026-12-25

First production-hardened release candidate following the `0.1.0` developer preview. Feature-complete, post-quantum TLS migrated (`aws-lc-rs` + `X25519MLKEM768`), soak-tested, fuzz-hardened (32.18M runs, 0 crashes), supply-chain audited (`cargo-deny` + `cargo-audit`), and validated across `ubuntu-latest`, `macos-latest`, `windows-latest`, Linux `netns` + `tc netem`, and MSRV `1.89`. Frozen for the two remaining non-code external gates before final `1.0.0`: independent third-party cryptographic audit sign-off and simultaneous physical dual-NIC field validation.

### Added
- **Autonomous `PathManager` & `MultipathNode` parity:** `plan_multipath_actions`, `connect_managed`, `enable_path_manager`, `enable_health_monitor`, `PeerLocator`, datagrams, socket/interface migration, and Tier 2 outage recovery on `MultipathNode`.
- **Discovery, NAT Traversal & Encrypted Relay:** macOS native NIC/metered/constrained classification (`networksetup` / `ifconfig`, Bluetooth PAN/tether classified metered), Ed25519-signed LAN multicast discovery (`LanBeacon`, `LanPeerLocator`), RFC 5389 STUN codec + signed UDP hole punching, and authenticated opaque `HDR1` UDP relay (`RelayServer` / `RelayClient`).
- **Live Auth, Keystore & Framing:** `DynamicAuthPolicy` hot-reload, pluggable `KeyStore` (`FileKeyStore`, `MacosKeychainStore`), `#[non_exhaustive]` errors, and 14-byte versioned `HXR1` redundant framing.
- **Replay Protection (`ReplayCache`):** Bounded fail-closed `ReplayCache` / `ReplayVerdict` in `hodion-core` (re-exported by `hodion`), wired into both `RelayServer` (`replay_cache_entries`, `replay_rejected` counter) and `LanPeerLocator` (`replay_cache_entries`), with end-to-end mutation-tested coverage in `crates/hodion/tests/v05_production_hardening.rs`.
- **Continuous Fuzzing (`fuzz/`):** Six `libFuzzer` targets (`peer_id_hex`, `lan_beacon`, `stun_codec`, `punch_probe`, `relay_frame`, `redundant_frame`) scheduled nightly in `.github/workflows/fuzz.yml`; 32.18M native macOS executions with 0 crashes.
- **Soak Harness (`crates/hodion/examples/soak_test.rs`):** Sustained RSS and open-FD leak verification across `single`, `multipath`, `relay`, `reused`, and `all` modes.
- **JAHR Adaptive Hedged Scheduler (`AdaptiveHedgedScheduler`, [ADR-0006](docs/adr/0006-adaptive-hedged-scheduler.md)):** Sans-I/O jitter-aware hedged & HoL-guarded multipath scheduler combining a tail-aware completion estimator ($\hat{T}_p$), multi-signal risk score, RFC 6298 derived `RTTVAR` / counter-delta EWMA loss (for `noq 1.7`), and a debt-preserving token-bucket metered budget. Wired into `MultipathNodeBuilder::custom_scheduler`, `MultipathSession::set_custom_scheduler`, and `MultipathSession::send_hedged`, verified in `v06_adaptive_scheduler.rs`, and evaluated head-to-head against `MinRtt`, `StaticIntentAware`, and `AlwaysRedundant` in `scheduler_eval.rs` ([docs/SCHEDULER_EVAL.md](docs/SCHEDULER_EVAL.md): `-66.3%`/`-66.5%` `p99` vs. `MinRtt` with `3.4–4×` less metered TX than `AlwaysRedundant`, `0.0%` calm waste, `48–52 ns`/decision).
- **Supply-Chain & Cross-Platform CI:** Added `deny.toml` (`cargo-deny` v2 schema), `.github/workflows/security.yml` (`cargo-deny` + `cargo-audit`), `windows-latest` CI matrix, and automated Linux `netns` + `tc netem` CI job (`scripts/run_netns_validation.sh`, `netns_lab_runner.rs`).
- **Audit Preparation & Packaging:** Added `docs/AUDIT_SCOPE.md`, CI/Security badges, and `repository` package metadata across workspace `Cargo.toml` manifests.

### Changed
- **Post-Quantum TLS Migration:** Migrated `rustls 0.23`, `quinn 0.11`, and `noq 1.7` off deprecated `ring` to **`aws-lc-rs v1.20.0`** with `prefer-post-quantum` (`X25519MLKEM768` preferred), re-verified on macOS and Linux 6.10 `netns`.
- **`ed25519-dalek 3.0` Upgrade:** Upgraded `ed25519-dalek` from `2.2.0` to `3.0.0` (removed `std` feature; pulls `curve25519-dalek 5.1.0`, resolving `RUSTSEC-2026-0620`) in both `Cargo.lock` and `fuzz/Cargo.lock` with zero source code changes.
- **Windows Socket Binding:** `bind_udp_to_interface` returns `NetError::UnsupportedPlatform("windows")` under `#![forbid(unsafe_code)]` (no safe `IP_UNICAST_IF` wrapper in `socket2 0.6`).

### Security & Fixed
- **Idle Relay Tunnel Eviction (`RelayClient`):** Fixed a real FD/task exhaustion bug caught by `soak_test` at 64 peers by adding `tunnel_idle_ttl` (default `120s`), per-tunnel `last_active_ms` tracking, automatic idle pruning on refresh/limit hits, and public `remove_tunnel` / `active_tunnels` methods (`crates/hodion/src/relay.rs`).
- **macOS Keychain Secret Handling:** Hardened `MacosKeychainStore::save` (`crates/hodion/src/keystore.rs`) to pass secrets via `/usr/bin/security -i` stdin instead of CLI `-w` argv, with strict command quoting/validation and buffer zeroization.
- **Windowed Loss EWMA & Derived `rtt_var` (`hodion-transport`):** Replaced lifetime cumulative `lost_packets / sent_packets` in `MultipathConnection::path_stats()` and `QuicConnection::observed_metrics()` with `PathMetricsTracker` (asymmetric counter-delta EWMA `α_up = 0.45` / `α_down = 0.30` seeded at connection/path open + RFC 6298 derived `rtt_var`), eliminating both startup handshake PTO latches and burst-loss blindness on long sessions.
- **Path Recovery Streak Progression (`MultipathSession::path_snapshots()`):** Fixed a bug where `path_recovery_streaks` was read but never incremented when a `Degraded`/`Suspect` path received healthy inbound datagrams, allowing degraded paths to recover cleanly back to `Active` even without `enable_path_manager`.
- **Packaging & Lints:** Removed redundant `homepage` keys flagged by Cargo 1.100 and eliminated non-macOS `unused_mut` warnings in `hodion-net`.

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
