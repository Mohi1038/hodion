<div align="center">

<img src="docs/assets/hero-banner.png" alt="HODION — Identity-Addressed Multipath Communication Layer for Rust" width="100%" />

<p>
  <strong>Keep logical device-to-device sessions alive across Wi-Fi, Ethernet, 5G, NATs, and relays — without teaching your application about network transitions.</strong>
</p>

<p>
  <a href="https://github.com/Mohi1038/hodion/actions/workflows/ci.yml"><img src="https://github.com/Mohi1038/hodion/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/Mohi1038/hodion/actions/workflows/security.yml"><img src="https://github.com/Mohi1038/hodion/actions/workflows/security.yml/badge.svg" alt="Security" /></a>
  <img src="https://img.shields.io/badge/Rust-1.89%2B%20(Edition%202024)-0F172A?logo=rust&logoColor=white" alt="Rust 1.89+ Edition 2024" />
  <img src="https://img.shields.io/badge/unsafe-forbidden-059669" alt="#![forbid(unsafe_code)]" />
  <img src="https://img.shields.io/badge/TLS%201.3-X25519MLKEM768-4F46E5" alt="TLS 1.3 Post-Quantum Hybrid KX" />
  <a href="#license"><img src="https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-0891B2" alt="License: MIT OR Apache-2.0" /></a>
</p>

<p>
  <a href="#why-hodion">Why HODION</a> ·
  <a href="#how-it-works">How It Works</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#performance--verification">Benchmarks</a> ·
  <a href="#documentation">Documentation</a>
</p>

</div>

---

> [!NOTE]
> **Status: `v0.1.0` Developer Preview (Phases 0–6 complete — not yet `Production-ready`).**
> All 4 workspace crates pass cross-platform CI (`ubuntu-latest`, `macos-latest`, `windows-latest`, Linux `netns-lab`, and MSRV Rust `1.89`), `cargo-deny` + `cargo-audit` (zero advisories, zero ignores), 6 nightly `cargo-fuzz` targets (32.18M local runs, 0 crashes), bounded `ReplayCache` defenses, hardened macOS Keychain `-i` stdin storage, and verified flat-RSS/FD soak testing.
>
> **Only two non-code external gates remain before `1.0.0`:** (1) independent third-party cryptographic audit sign-off ([docs/AUDIT_SCOPE.md](docs/AUDIT_SCOPE.md)) and (2) simultaneous physical dual-NIC field validation. See [ROADMAP.md](ROADMAP.md).

---

## Why HODION

Modern devices carry multiple IP-capable interfaces (Ethernet, Wi-Fi, 4G/5G, USB tethering), yet most applications remain pinned to a single OS default route and transient IP/port 4-tuple. When a link degrades or switches, the application absorbs the failure.

**HODION** is an embeddable, Rust-native **multi-interface control plane and intent-driven multipath session layer** built directly above standardized encrypted transports (QUIC and Multipath QUIC).

| Capability | What HODION Provides |
| :--- | :--- |
| **Identity-Addressed Sessions** | Peers are addressed by stable 32-byte Ed25519 public keys (`PeerId`), completely decoupled from IP addresses, ports, and interfaces. |
| **Autonomous Multipath Failover** | `PathManager` monitors link health, validates backup paths, issues `PATH_ABANDON` on blackholes, and keeps the logical `SessionId` alive with zero app reconnects. |
| **Intent-Driven Scheduling** | Streams declare delivery intent (`Interactive`, `Bulk`, `Redundant`, `Background`). The scheduler enforces HoL asymmetry gates and metered-cost guards in `25–375 ns`. |
| **Zero-Config Connectivity** | Ed25519-signed LAN multicast discovery, RFC 5389 STUN + signed UDP hole punching, and opaque `HDR1` relay fallback preserving end-to-end TLS 1.3. |
| **Post-Quantum Hybrid Security** | `rustls` on `aws-lc-rs` with `X25519MLKEM768` preferred, RFC 7250 Raw Public Keys, **0-RTT disabled**, `ed25519-dalek 3.0` (`curve25519-dalek 5.1`), bounded `ReplayCache`, and `#![forbid(unsafe_code)]`. |
| **Proven Hygiene & Leaks** | 5/5 cross-platform CI matrix, `cargo-deny` + `cargo-audit` green, 6 `libFuzzer` targets, and flat RSS/FD under sustained 30 s churn (`soak_test`). |

---

## How It Works

### 1. Autonomous Multipath & Live Failover

Your application holds one logical `SessionId`. Beneath it, `PathManager` opens and validates candidate paths across interfaces, continuously tracks observed transport metrics, and seamlessly shifts live streams when a primary link drops.

<p align="center">
  <img src="docs/assets/flow-multipath-failover.gif" alt="Animated flow showing Wi-Fi failing, PATH_ABANDON(0), and live failover to 5G while the Logical Session stays unbroken" width="100%" />
</p>

On real Linux `ip netns` dual-`veth` links under `ip link set veth-a0 down` (`aws-lc-rs` + `X25519MLKEM768`), **autonomous multipath failover recovered in `779.6 ms`** compared to `3,654.1 ms` for single-path outage recovery (**4.7× faster**), preserving the exact `SessionId` and active stream.

---

### 2. Intent-Driven Multipath Scheduling

Not all bytes have the same goal. Rather than pushing every stream down one heuristic pipe, HODION routes each stream according to its declared `StreamIntent` and live RTT, loss, and link-cost measurements:

<p align="center">
  <img src="docs/assets/flow-intent-scheduler.gif" alt="Animated flow showing Interactive, Bulk, Redundant HXR1, and Background streams adapting from symmetric aggregation to asymmetric HoL-gated scheduling" width="100%" />
</p>

| `StreamIntent` | Symmetric Links (`18 ms` vs `22 ms`) | Asymmetric Links (`18 ms` vs `85 ms`) | Cost / Loss Policy |
| :--- | :--- | :--- | :--- |
| **`Interactive`** | Pinned to fastest path (`Pin(0)`) | Pinned to fastest path (`Pin(0)`) | Minimizes tail latency |
| **`Bulk`** | Aggregates across both paths (`Aggregate([0, 1])`) | Clamps to fastest path (**HoL Gate → `Pin(0)`**) | Prevents cross-path reorder stalls |
| **`Redundant`** | Twin `HXR1`-framed replicas on top-k paths | Twin replicas survive single-path drops | Receiver deduplicates (`HXR1 Dedup`) |
| **`Background`** | Uses unmetered paths only | Uses unmetered paths only | **Cost Guard** avoids metered 5G |

---

### 3. Zero-Config Discovery, NAT Traversal & Encrypted Relay

HODION prefers direct peer-to-peer paths whenever reachable, hardens discovery frames against spoofing and replay, and falls back to an opaque ciphertext-only relay when strict firewalls block direct UDP:

<p align="center">
  <img src="docs/assets/flow-discovery-nat-relay.gif" alt="Animated 3-stage flow showing LAN multicast with ReplayCache, STUN and signed PunchProbe NAT traversal, and opaque HDR1 encrypted relay fallback" width="100%" />
</p>

- **Stage 1 — LAN Multicast (`LanPeerLocator`):** 119-byte Ed25519-signed `LanBeacon` frames with timestamp freshness checks and a bounded fail-closed `ReplayCache` blocking spoofed replays.
- **Stage 2 — NAT Traversal (`STUN` + `PunchProbe`):** RFC 5389 `XOR-MAPPED-ADDRESS` discovery followed by synchronized, Ed25519-signed hole-punch probes that hand the live `UdpSocket` directly to QUIC.
- **Stage 3 — Opaque Relay (`HDR1`):** End-to-end TLS 1.3 (`X25519MLKEM768`) stays intact across the relay; the relay never holds session keys, verifies source-address ownership on every forward, and enforces rate limits + idle-tunnel eviction.

---

## Quick Start

Requires Rust `1.89+` (Edition 2024; see [ADR-0005](docs/adr/0005-multipath-quic-backend.md)).

```rust
use std::sync::Arc;
use hodion::{
    EndpointFilterPolicy, Keypair, MultipathNode, PathManagerConfig,
    RecoveryPolicy, StaticPeerLocator, StreamIntent,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Stable cryptographic identities — independent of IP addresses.
    let server_kp = Keypair::generate()?;
    let server_peer = server_kp.peer_id();
    let server = MultipathNode::builder().identity(server_kp).build()?;

    let client = MultipathNode::builder()
        .identity(Keypair::generate()?)
        .build()?;

    // Register candidate endpoints (or use LanPeerLocator / STUN discovery).
    let mut locator = StaticPeerLocator::new();
    locator.insert(server_peer, server.local_addr()?);

    // Establish an autonomous, self-healing logical session.
    let session = client
        .connect_managed(
            server_peer,
            Arc::new(locator),
            EndpointFilterPolicy::local_testing(),
            RecoveryPolicy::default(),
            PathManagerConfig::default(),
        )
        .await?;

    // Open intent-annotated streams over the same logical session.
    let mut interactive = session.open_stream(StreamIntent::Interactive).await?;
    interactive.write_all(b"ping").await?;
    interactive.finish()?;

    // Duplicate critical payloads across multiple paths with HXR1 dedup.
    let _used_paths = session.send_redundant(b"critical-state-sync").await?;

    session.close("done");
    client.close();
    server.close();
    Ok(())
}
```

Explore runnable examples in `crates/hodion/examples/`: `ping_pong`, `live_migration`, `multipath_intents`, `autonomous_multipath`, `lan_discovery_and_nat`, `relay_and_live_auth`, `bench_suite`, and `soak_test`.

---

## Architecture

HODION strictly decouples five logical concepts and maps them onto an acyclic 4-crate Rust workspace with zero circular dependencies and `#![forbid(unsafe_code)]` enforced in every crate:

<p align="center">
  <img src="docs/assets/architecture-layers.png" alt="HODION Five-Layer Logical Separation mapped to the 4-crate acyclic Rust workspace" width="100%" />
</p>

### Workspace Layout

```text
hodion/
├── Cargo.toml                  # Workspace manifest, deps & strict lints
├── deny.toml                   # cargo-deny v2 policy (licenses, bans, advisories)
├── crates/
│   ├── hodion-core/            # Pure sans-I/O types, FSMs, scheduler, ReplayCache, codecs
│   ├── hodion-net/             # OS interface discovery, macOS metered detection, safe sockets
│   ├── hodion-transport/       # quinn 0.11 + noq 1.7 adapters, RFC 7250 TLS 1.3, sim proxy
│   └── hodion/                 # Public facade, PathManager, LAN/STUN/Relay, KeyStore, examples
├── fuzz/                       # 6 cargo-fuzz (libFuzzer) targets for untrusted parsers
├── scripts/                    # Linux ip netns + tc netem lab & CI validation runner
└── docs/                       # Developer guide, benchmarks, compatibility, audit scope, ADRs, assets
```

### Explicit Non-Goals

To keep engineering scope disciplined and avoid duplicating solved protocols:

- **Not a Layer-3 VPN / TUN driver** (use WireGuard or Tailscale for IP packet tunneling).
- **Not a custom cryptographic or L4 congestion-control protocol** (builds on TLS 1.3 / Ed25519 / QUIC / Multipath QUIC).
- **Not a global cloud relay or DHT network** (discovery uses the pluggable `PeerLocator` trait).
- **Not an end-user application or UI product** (infrastructure crate for Rust developers first).

---

## Performance & Verification

All figures below are real measured results from this repository — full methodology, environments, and caveats live in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

| Benchmark / Verification | Environment | Measured Result |
| :--- | :--- | :--- |
| **Control-plane overhead** | `core_control_plane` release | Path health `5.3 ns` · Registry `15.4 ns` · Dedup `48.7 ns` · Scheduler `25.8–374.4 ns` |
| **Autonomous multipath failover** | Linux 6.10 `netns` + `ip link down` | **`779.6 ms`** (vs. `3,654.1 ms` single-path recovery — **4.7× faster**, `aws-lc-rs`) |
| **Linux `tc netem` throughput** | Linux 6.10 `netns` dual-`veth` | Symmetric `2.0 MiB`: `3.57 MiB/s` (`Aggregate([0,1])`) · Asymmetric: `1.42 MiB/s` (`Pin(0)`) |
| **Single-NIC Wi-Fi roaming** | macOS 27.3 `en0` (Hotspot ↔ Wi-Fi) | `0.55 s` IP convergence · `0.80 s` STUN ready |
| **30 s Churn Soak Test** | Release `soak_test --mode all` | `3,591` streams, `errors=0`, `replay_rejected=171`, flat RSS (`11.0–11.3 MiB`) & FDs (`final=12`) |
| **Continuous Fuzzing** | macOS `aarch64`, 6 `libFuzzer` targets | **`32,182,904` executions, `0` crashes** (nightly CI in `.github/workflows/fuzz.yml`) |
| **Cross-Platform CI & Supply Chain** | GitHub Actions (`d0f2250`) | **7/7 green:** `ubuntu`, `macos`, `windows`, `netns-lab`, `MSRV 1.89`, `cargo-deny`, `cargo-audit` |

---

<details>
<summary><strong>Component Maturity Matrix (Phases 0–6 & Hardening)</strong></summary>

HODION tracks every component with explicit maturity stages:
`Planned` → `Designed` → `Implemented` → `Tested` → `Benchmarked` → `Production-ready`.

| Component | Crate | Status | Notes |
| :--- | :--- | :--- | :--- |
| `PeerId`, `Keypair`, `PeerAuthPolicy` & strict Ed25519 verify | `hodion-core` | Tested | `ed25519-dalek 3.0`, zeroized on drop, redacted `Debug` |
| `SessionId`, `SessionState` FSM, `CloseReason`, `SessionEvent` | `hodion-core` | Tested | Exhaustive transition matrix + random IDs |
| `PathId` & `PathState` FSM | `hodion-core` | Tested | Exhaustive transition matrix verified |
| `StreamIntent` & `TransportCapabilities` | `hodion-core` | Tested | Scheduled in Phase 4; explicit capability contracts |
| `InvalidStateTransition` | `hodion-core` | Tested | Shared FSM error type |
| OS interface discovery (`discover_interfaces`) & `InterfaceWatcher` | `hodion-net` | Tested | `if-addrs` baseline + deterministic snapshot diffing |
| Per-NIC UDP socket binding (`bind_udp_to_interface`) | `hodion-net` | Tested | `IP_BOUND_IF` / `SO_BINDTODEVICE`; honest `UnsupportedPlatform` on Windows |
| macOS native NIC & metered/constrained detection | `hodion-net` | Tested | Classifies Wi-Fi/Ethernet/USB/Bluetooth PAN/tether via `networksetup`/`ifconfig` |
| Path telemetry (`Observed`/`Estimated`, `evaluate_path_health`) | `hodion-core` | Tested | Observed vs. derived metrics with hysteresis |
| Probe scheduling & 3× anti-amplification (`ProbePolicy`, `ProbeBudget`) | `hodion-core` | Tested | Suppresses redundant probes on active traffic |
| Bounded `PathRegistry`, `EndpointFilterPolicy`, `StaticPeerLocator` | `hodion-core` | Tested | Deduplicates tuples, caps paths, filters disallowed ranges |
| QUIC single-path adapter (`quinn 0.11`) & RFC 7250 RPK TLS 1.3 | `hodion-transport` | Tested | Mutual auth, 0-RTT disabled, `aws-lc-rs` + `X25519MLKEM768` |
| Multipath QUIC backend (`noq 1.7`) | `hodion-transport` | Tested | `draft-ietf-quic-multipath`, `StreamAffinity`, `PathStats` ([ADR-0005](docs/adr/0005-multipath-quic-backend.md)) |
| Deterministic UDP impairment proxy (`hodion::sim::ImpairmentProxy`) | `hodion-transport` | Tested | Simulated loopback harness |
| Live QUIC migration & auto outage recovery | `hodion-transport` / `hodion` | Tested | Preserves open streams & `SessionId` on both `Node` & `MultipathNode` |
| Intent-aware multipath scheduler & `RedundantDeduplicator` | `hodion-core` | Benchmarked | `PrimaryBackup`, `MinRtt`, `Redundant`, `IntentAware` (HoL + metered guard) |
| Autonomous `PathManager` & health monitor (`Weak` handles) | `hodion-core` / `hodion` | Tested | `connect_managed`, probe-failure `PATH_ABANDON` |
| Signed LAN multicast discovery (`LanBeacon`, `LanPeerLocator`) | `hodion-core` / `hodion` | Tested | 119-byte signed beacons + replay cache |
| RFC 5389 STUN codec & signed UDP hole punching | `hodion-core` / `hodion` | Tested | IPv4/IPv6 `XOR-MAPPED-ADDRESS` + socket handover |
| Authenticated opaque UDP relay (`RelayServer` / `RelayClient`) | `hodion-core` / `hodion` | Tested | Signed `HDR1`, rate caps, idle-tunnel eviction (`tunnel_idle_ttl`) |
| Live allow-list hot-reload (`DynamicAuthPolicy`) | `hodion-core` / `hodion` | Tested | Grant/revoke peers without node restart |
| Pluggable `KeyStore` (`FileKeyStore`, `MacosKeychainStore`) | `hodion` | Tested | `0o600` files & `/usr/bin/security -i` stdin (never `argv`) |
| Versioned redundant framing (`HXR1`) | `hodion-core` / `hodion` | Tested | 14-byte header + adversarial fuzzing |
| Bounded fail-closed `ReplayCache` | `hodion-core` / `hodion` | Tested | Wired into `RelayServer` & `LanPeerLocator` (mutation-tested) |
| Validated `NodeConfig` & `HODION_*` env loader | `hodion` | Tested | `from_config` on `NodeBuilder` & `MultipathNodeBuilder` |
| Linux `netns` + `tc netem` lab suite | `scripts/` | Benchmarked | Verified on local `aarch64` Linux 6.10 & CI `x86_64` Linux 7.0 |
| Supply-chain CI (`cargo-deny` + `cargo-audit`) & `cargo-fuzz` | `.github/`, `fuzz/` | Tested | 6 `libFuzzer` targets (32.18M runs, 0 crashes); 7/7 CI green |
| Soak & resource-leak harness (`soak_test`) | `hodion/examples/` | Benchmarked | 30 s `mode=all`: flat RSS (`11.0–11.3 MiB`), `final_fds=12` |
| Release docs & external gates | `docs/`, `.github/` | Implemented | External crypto audit & dual-NIC field test pending |

</details>

---

## Build & Verification

```bash
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

# Runnable demos & benchmarks
cargo run -p hodion --example ping_pong
cargo run -p hodion --example live_migration
cargo run -p hodion --example multipath_intents
cargo run -p hodion --example autonomous_multipath
cargo run -p hodion --example lan_discovery_and_nat
cargo run -p hodion --example relay_and_live_auth
cargo bench -p hodion-core --bench core_control_plane
cargo run --release -p hodion --example bench_suite
cargo run --release -p hodion --example soak_test -- --mode all --secs 30
```

---

## Documentation

| Document | Purpose |
| :--- | :--- |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Layered design, control/data plane separation, exact FSM tables, OS multi-homing |
| [RESEARCH.md](RESEARCH.md) | Prior art evaluation (QUIC, MPQUIC, MPTCP, Iroh/`noq`, WireGuard, libp2p, WebRTC) |
| [ROADMAP.md](ROADMAP.md) | Incremental phases (0–6), exit criteria, remaining `1.0.0` gates |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Assets, trust boundaries, and 9 threat classes |
| [docs/DEVELOPER_GUIDE.md](docs/DEVELOPER_GUIDE.md) | Integration guide for `Node`, `MultipathNode`, `StreamIntent`, recovery, and config |
| [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) | MSRV, Edition 2024, SemVer `0.1.x`, protocol matrix, and platform support |
| [docs/BENCHMARKS.md](docs/BENCHMARKS.md) | Control-plane, Linux `netns`, roaming, fuzzing, and soak measurements |
| [docs/AUDIT_SCOPE.md](docs/AUDIT_SCOPE.md) | Cryptographic inventory, trust boundaries, and external audit checklist |
| [SECURITY.md](SECURITY.md) | Vulnerability reporting, supported versions, and cryptographic summary |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Engineering standards, testing tiers, and commit hygiene |
| [CHANGELOG.md](CHANGELOG.md) | Keep a Changelog record |
| [docs/adr/](docs/adr/) | Architecture Decision Records (`0001`–`0005`) |

---

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
