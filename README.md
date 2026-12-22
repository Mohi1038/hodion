# HODION

[![CI](https://github.com/Mohi1038/hodion/actions/workflows/ci.yml/badge.svg)](https://github.com/Mohi1038/hodion/actions/workflows/ci.yml)
[![Security](https://github.com/Mohi1038/hodion/actions/workflows/security.yml/badge.svg)](https://github.com/Mohi1038/hodion/actions/workflows/security.yml)

**HODION** is an embeddable, Rust-native, identity-addressed communication layer designed to separate logical device-to-device sessions from physical network paths.

Modern devices routinely carry multiple IP-capable interfaces (Ethernet, Wi-Fi, 4G/5G cellular, USB tethering), yet most applications remain tied to a single OS default route and a transient IP/port 4-tuple. When links degrade or switch, applications absorb the failure. HODION aims to provide the missing **multi-interface control plane and intent-driven multipath session layer** above standardized encrypted transports (QUIC and Multipath QUIC).

> **Project status:** `v0.1.0` — Developer Preview (Phases 0–6 complete; **not yet `Production-ready`**).
> All 4 workspace crates pass cross-platform CI (`ubuntu-latest`, `macos-latest`, `windows-latest`, Linux `netns-lab`, and MSRV Rust `1.89`), use `aws-lc-rs` with post-quantum hybrid key exchange (`X25519MLKEM768`), include `cargo-deny` + `cargo-audit` security checks, 6 nightly `cargo-fuzz` targets (32.18M local runs, 0 crashes), bounded `ReplayCache` defenses, hardened macOS Keychain `-i` stdin storage, and verified flat-RSS/FD soak testing (`soak_test`). **Only two non-code external gates remain before `1.0.0`:** (1) independent third-party cryptographic audit sign-off ([docs/AUDIT_SCOPE.md](docs/AUDIT_SCOPE.md)) and (2) simultaneous physical dual-NIC field validation. See [ROADMAP.md](ROADMAP.md).

---

## Five-Layer Separation

HODION strictly decouples five concepts:

1. **Peer Identity (`PeerId`)** — Stable 32-byte Ed25519 public key identifier, independent of IP addresses.
2. **Logical Session (`SessionId`, `SessionState`)** — Authenticated, long-lived communication relationship between two `PeerId`s.
3. **Transport Connection (`TransportKind`)** — Underlying protocol association (QUIC, Multipath QUIC, or optional reconnect-only TCP+TLS fallback) with explicit capability guarantees.
4. **Network Path (`PathId`, `PathState`)** — Concrete `(local_interface, local_addr, remote_addr)` tuple with observed transport telemetry and interface policy attributes.
5. **Application Channels (`StreamIntent`)** — Bidirectional ordered streams and unreliable datagrams annotated with delivery intent (`Interactive`, `Bulk`, `Redundant`, `Background`).

---

## Explicit Non-Goals

To keep engineering scope disciplined and avoid duplicating solved protocols:

- **Not a Layer-3 VPN / TUN driver** (use WireGuard or Tailscale if you need IP packet tunneling).
- **Not a custom cryptographic or L4 congestion-control protocol** (relies on TLS 1.3 / Ed25519 / QUIC / Multipath QUIC).
- **Not a global cloud relay or DHT network** (peer address discovery is designed around a pluggable `PeerLocator` trait).
- **Not an end-user application or UI product** (infrastructure crate for Rust developers first).

---

## Maturity Status

HODION tracks every component with explicit maturity stages:
`Planned` → `Designed` → `Implemented` → `Tested` → `Benchmarked` → `Production-ready`.

| Component | Crate | Status | Notes |
| :--- | :--- | :--- | :--- |
| `PeerId`, `Keypair`, `PeerAuthPolicy` & strict Ed25519 verify | `hodion-core` | Tested | Zeroized on drop; redacted `Debug` output |
| `SessionId`, `SessionState` FSM, `CloseReason`, `SessionEvent` | `hodion-core` | Tested | Exhaustive transition matrix + random IDs |
| `PathId` & `PathState` FSM | `hodion-core` | Tested | Exhaustive transition matrix verified |
| `StreamIntent` | `hodion-core` | Implemented | Recorded as stream metadata in Phase 1; scheduled in Phase 4 |
| `TransportCapabilities` | `hodion-core` | Implemented | Passive capability contract |
| `InvalidStateTransition` | `hodion-core` | Tested | Shared FSM error type |
| `InterfaceKind`, `InterfaceCost`, `InterfaceOperationalState`, `NetworkInterface`, `InterfaceEvent` | `hodion-net` | Tested | Honest OS classification + deterministic snapshot diffing |
| OS interface discovery (`discover_interfaces`) & `InterfaceWatcher` | `hodion-net` | Tested | `if-addrs` baseline with abort-on-drop polling watcher |
| Per-NIC UDP socket binding (`bind_udp_to_interface`) | `hodion-net` | Tested | Safe `socket2` (`IP_BOUND_IF` / `SO_BINDTODEVICE` / `IP_UNICAST_IF`) |
| Path telemetry (`ObservedPathMetrics`, `EstimatedPathMetrics`, `evaluate_path_health`) | `hodion-core` | Tested | Observed vs. derived metrics with hysteresis |
| Probe scheduling & 3× anti-amplification (`ProbePolicy`, `ProbeBudget`) | `hodion-core` | Tested | Suppresses redundant probes on active traffic |
| Bounded `PathRegistry`, `PathEndpoint`, `PathRecord` | `hodion-core` | Tested | Deduplicates tuples, caps paths, handles interface-down |
| `EndpointFilterPolicy`, `CandidateEndpoint`, `StaticPeerLocator` | `hodion-core` | Tested | Rejects invalid/disallowed ranges before dialing |
| `PeerLocator` trait & `Node::connect_peer` / `NodeBuilder::bind_interface` | `hodion` | Tested | Phase 2 integration tests passing |
| Live QUIC metrics & `QuicEndpoint::from_udp_socket` | `hodion-transport` | Tested | Reads real `quinn` path stats without extra wire traffic |
| Deterministic UDP impairment proxy (`hodion::sim::ImpairmentProxy`) | `hodion-transport` | Tested | **Simulated** loopback harness (not `netns`/`tc netem`) |
| `TransportKind` capability contracts | `hodion-transport` | Tested | Honest declarations for `Quic`, `MultipathQuic`, `TcpTls` |
| QUIC single-path adapter (`quinn`) | `hodion-transport` | Tested | Phase 1–2; `quinn`/`rustls` kept private |
| Peer authentication (Ed25519 RPK in TLS 1.3) | `hodion-transport` | Tested | RFC 7250 Raw Public Keys; 0-RTT disabled (ADR-0002) |
| Public async API (`Node`, `Session`, `BidiStream`, datagrams) | `hodion` | Tested | Single-path Phase 1–2 runtime with `tracing` events |
| Live QUIC socket/interface rebind & path migration (`migrate_session_to_*`) | `hodion-transport` / `hodion` | Tested | Preserves open streams (RFC 9000 `PATH_CHALLENGE`); tested on loopback `lo0` |
| Failover ranking & `RecoveryPolicy` (`select_failover_action`) | `hodion-core` | Tested | Deterministic ranking + capped exponential backoff |
| Session health eval & auto authenticated recovery (`connect_peer_with_recovery`) | `hodion` | Tested | `Active → Recovering → Active`; tested with **simulated** blackhole |
| Multipath QUIC backend (`noq 1.7.0`, `MultipathEndpoint` / `MultipathConnection`) | `hodion-transport` | Tested | Reuses RFC 7250 RPK auth; verified `StreamAffinity` & `PathStats` ([ADR-0005](docs/adr/0005-multipath-quic-backend.md)) |
| Intent-aware multipath scheduler & `RedundantDeduplicator` | `hodion-core` | Tested | `PrimaryBackup`, `MinRtt`, `Redundant`, `IntentAware` (HoL gate + metered guard) |
| `MultipathNode`, `MultipathSession`, concurrent `recv_redundant` | `hodion` | Tested | Avoids RFC 9000 §2.1 HoL stall; tested on simulated loopback proxies |
| Control-plane microbenchmarks (`core_control_plane`) | `hodion-core/benches/` | Benchmarked | Zero-dep release harness; results in [docs/BENCHMARKS.md](docs/BENCHMARKS.md) |
| Workload benchmark runner (`bench_suite`) | `hodion/examples/` | Benchmarked | `quinn` vs. `noq` on **simulated** loopback proxies |
| Adversarial fuzz-style & stress hardening (`phase5_hardening`) | `hodion/tests/` | Tested | 10k-step FSM/hex fuzz, 5k scheduler fuzz, 100k dedup, handshake flood |
| Linux `netns` + `tc netem` lab suite | `scripts/run_netns_validation.sh` | Benchmarked | Dual-veth `tc netem` + `ip link down` verified on Linux `6.10` (`aarch64`) and CI `ubuntu-latest` (`x86_64` `Linux 7.0`) |
| Validated `NodeConfig`, `HODION_*` env loader & `0o600` keypair persistence | `hodion` | Tested | `NodeBuilder::from_config`, `MultipathNodeBuilder::from_config`, zeroized buffers |
| `MultipathNode` parity (`PeerLocator`, datagrams, migration, Tier 2 recovery) | `hodion` | Tested | `connect_peer`, `connect_peer_with_recovery`, `send_datagram`/`recv_datagram`, `migrate_session_to_*` |
| Autonomous `PathManager` & `Session` health monitor (`Weak` task handles) | `hodion-core` / `hodion` | Tested | `plan_multipath_actions`, `connect_managed`, `enable_path_manager`, `enable_health_monitor`; real probe-failure `PATH_ABANDON` |
| macOS native NIC & metered/constrained detection (`networksetup` / `ifconfig`) | `hodion-net` / `hodion` | Tested | Classifies `en*` Wi-Fi/Ethernet/USB/iPhone, detects `expensive`/`constrained` → `PathCost::Metered` & `status: inactive` → `Down` |
| Ed25519-signed LAN multicast discovery (`LanBeacon`, `LanPeerLocator`) | `hodion-core` / `hodion-net` / `hodion` | Tested | 119-byte signed beacons with replay timestamp window; forged packets ignored; tested on loopback multicast |
| RFC 5389 STUN codec, NAT mapping probe & signed UDP hole punching | `hodion-core` / `hodion` | Tested | IPv4/IPv6 `XOR-MAPPED-ADDRESS`, `spawn_local_stun_server`, `punch_udp_hole` + `udp_socket(...)` handover |
| Authenticated opaque UDP relay (`RelayServer` / `RelayClient`) | `hodion-core` / `hodion` | Tested | Signed `HDR1` register, spoof-checked forward + rate cap, end-to-end TLS 1.3 preserved; tested with direct→relay multipath failover |
| Live allow-list hot-reload (`DynamicAuthPolicy`) | `hodion-core` / `hodion-transport` / `hodion` | Tested | Grant/revoke peers on running `Node` / `MultipathNode` without restart |
| Pluggable `KeyStore` (`FileKeyStore`, `MacosKeychainStore`) & `#[non_exhaustive]` errors | `hodion` / `hodion-net` / `hodion-transport` | Tested | `MacosKeychainStore::save` pipes secrets via `/usr/bin/security -i` stdin (never `argv`) with validation & zeroized buffers |
| Versioned redundant framing (`HXR1` header) | `hodion-core` / `hodion` | Tested | 14-byte magic/version/flags/seq header + 5k adversarial fuzz test |
| Replay protection (`ReplayCache`) | `hodion-core` / `hodion` | Tested | Bounded fail-closed nonce cache wired into `RelayServer` & `LanPeerLocator` (mutation-tested) |
| Post-quantum hybrid TLS (`aws-lc-rs`, `X25519MLKEM768`) | `hodion-transport` | Tested | Migrated off `ring`; verified on macOS and Linux 6.10 `netns` |
| Supply-chain CI (`cargo-deny` + `cargo-audit`) & `cargo-fuzz` | `deny.toml`, `.github/`, `fuzz/` | Tested | 6 `libFuzzer` targets (32.18M local runs, 0 crashes) + nightly fuzz & security workflows |
| Soak & resource-leak harness (`soak_test`) | `hodion/examples/` | Benchmarked | 30 s `mode=all` soak (3,591 streams): flat RSS (`11.0–11.3 MiB`) and FDs (`final=12`) |
| Developer guide, compatibility matrix, security/contributing/changelog & CI | `docs/`, `.github/` | Implemented | 5/5 CI matrix green; external audit & physical dual-NIC field test pending |

---

## Workspace Layout

```text
hodion/
├── Cargo.toml                  # Workspace root & strict Clippy/Rust lints
├── rustfmt.toml                # Formatting configuration
├── README.md                   # This file
├── ARCHITECTURE.md             # System design, FSMs, capabilities, API sketch
├── RESEARCH.md                 # Prior art evaluation & problem scope
├── ROADMAP.md                  # Phases 0–6, exit criteria, test strategy
├── THREAT_MODEL.md             # Assets, trust boundaries, 9 threat classes
├── docs/
│   └── adr/                    # Architecture Decision Records
│       ├── 0001-transport-strategy.md
│       ├── 0002-peer-identity-and-auth.md
│       ├── 0003-workspace-structure.md
│       ├── 0004-initial-topology-scope.md
│       └── 0005-multipath-quic-backend.md
└── crates/
    ├── hodion-core/            # Pure sans-I/O domain types & explicit FSMs
    ├── hodion-net/             # Interface descriptors & future OS multi-homing
    ├── hodion-transport/       # Transport capabilities & future QUIC adapters
    └── hodion/                 # Public facade crate & integration tests
```

---

## Build & Verification

Requires Rust `1.89+` (Edition 2024; bumped from `1.85` per [ADR-0005](docs/adr/0005-multipath-quic-backend.md)). Currently verified on stable `rustc 1.100.1`.

```bash
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p hodion --example ping_pong
cargo run -p hodion --example live_migration
cargo run -p hodion --example multipath_intents
cargo run -p hodion --example autonomous_multipath
cargo run -p hodion --example lan_discovery_and_nat
cargo run -p hodion --example relay_and_live_auth
cargo bench -p hodion-core --bench core_control_plane
cargo run --release -p hodion --example bench_suite
cargo run --release -p hodion --example soak_test -- --mode all --secs 30
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
```

---

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — Layered design, control/data plane separation, exact state tables, OS multi-homing considerations, and acyclic crate DAG.
- [RESEARCH.md](RESEARCH.md) — Prior art analysis (QUIC, Multipath QUIC, MPTCP, Iroh/`noq`, WireGuard, libp2p, WebRTC, scheduling literature) and why HODION focuses on the multi-interface control plane.
- [ROADMAP.md](ROADMAP.md) — Incremental phases (0–6), measurable exit criteria, `noq` vs `tquic` evaluation spike, and testing methodology.
- [THREAT_MODEL.md](THREAT_MODEL.md) — Security model covering peer impersonation, hijacking, replay, DoS/amplification, malicious peers, resource exhaustion, malformed packets, unauthorized path changes, and key compromise.
- [docs/DEVELOPER_GUIDE.md](docs/DEVELOPER_GUIDE.md) — Integration guide covering `Node` vs. `MultipathNode`, identity/persistence, interface binding, `StreamIntent`, recovery tiers, config/env, and `tracing`.
- [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) — MSRV, Edition 2024, SemVer `0.1.x`, wire/TLS protocol details, and honest platform matrix.
- [docs/BENCHMARKS.md](docs/BENCHMARKS.md) — Real Phase 5 control-plane microbenchmarks and simulated `quinn` vs. `noq` workload measurements with honest caveats.
- [SECURITY.md](SECURITY.md) — Reporting policy, supported versions, cryptographic summary, and audit status.
- [CONTRIBUTING.md](CONTRIBUTING.md) — Engineering standards, testing tiers, required checks, and commit hygiene.
- [CHANGELOG.md](CHANGELOG.md) — Keep a Changelog record for `v0.1.0`.
- [docs/adr/](docs/adr/) — Recorded architectural decisions and trade-offs.

---

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
