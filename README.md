<div align="center">

<h1>HODION</h1>

<p><strong>Identity-addressed multipath communication for Rust.</strong><br/>One logical session across Wi-Fi, Ethernet, 5G, NATs, and relays.</p>

<p>
  <a href="https://github.com/Mohi1038/hodion/releases"><img src="https://img.shields.io/github/v/release/Mohi1038/hodion?include_prereleases&label=Release&color=38BDF8" alt="Release" /></a>
  <a href="https://crates.io/crates/hodion"><img src="https://img.shields.io/crates/v/hodion?include_prereleases&color=F97316&label=crates.io" alt="crates.io" /></a>
  <a href="https://github.com/Mohi1038/hodion/actions/workflows/ci.yml"><img src="https://github.com/Mohi1038/hodion/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/Mohi1038/hodion/actions/workflows/security.yml"><img src="https://github.com/Mohi1038/hodion/actions/workflows/security.yml/badge.svg" alt="Security" /></a>
  <a href="https://github.com/Mohi1038/hodion/actions/workflows/fuzz.yml"><img src="https://github.com/Mohi1038/hodion/actions/workflows/fuzz.yml/badge.svg" alt="Fuzz" /></a>
  <img src="https://img.shields.io/badge/Rust-1.89%2B-0D1117?logo=rust&logoColor=white" alt="Rust 1.89+" />
  <img src="https://img.shields.io/badge/unsafe-forbidden-34D399" alt="#![forbid(unsafe_code)]" />
  <img src="https://img.shields.io/badge/TLS%201.3-X25519MLKEM768-818CF8" alt="TLS 1.3 + X25519MLKEM768" />
  <a href="#license"><img src="https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-38BDF8" alt="License: MIT OR Apache-2.0" /></a>
</p>

<br/>

<img src="docs/assets/flow-multipath-failover.gif" alt="Autonomous multipath failover keeping a logical session alive as Wi-Fi drops to 5G and recovers" width="100%" />

<p><sub>When Wi-Fi drops, traffic shifts to 5G in <strong>779.6 ms</strong> (vs. 3,654.1 ms single-path recovery on Linux <code>netns</code>). The logical <code>SessionId</code> never reconnects.</sub></p>

</div>

---

## Intent-Driven Scheduling

<p align="center">
  <img src="docs/assets/flow-intent-scheduler.gif" alt="StreamIntent scheduling across symmetric and asymmetric Wi-Fi and 5G paths" width="100%" />
</p>

<p align="center"><sub><code>Interactive</code> pins to the fastest link · <code>Bulk</code> aggregates symmetrically and clamps on asymmetry · <code>Redundant</code> replicates across paths · <code>Background</code> avoids metered 5G.</sub></p>

---

## LAN · NAT · Relay

<p align="center">
  <img src="docs/assets/flow-discovery-nat-relay.gif" alt="LAN multicast with ReplayCache, STUN NAT traversal, and opaque encrypted relay fallback" width="100%" />
</p>

<p align="center"><sub>Signed LAN beacons with fail-closed <code>ReplayCache</code> → RFC 5389 STUN + signed UDP hole punch → opaque ciphertext-only relay preserving end-to-end TLS 1.3.</sub></p>

---

## Adaptive Hedged Scheduling (JAHR)

<p align="center">
  <img src="docs/assets/jahr-pareto-eval.png" alt="JAHR Pareto frontier showing 66.3%–66.5% p99 tail-latency reduction vs MinRtt with 3.4x–4x less metered cellular TX than AlwaysRedundant" width="100%" />
</p>

<p align="center"><sub><strong>JAHR</strong> cuts <code>p99</code> latency by <strong>66.3%–66.5%</strong> vs. <code>MinRtt</code> across 25,000 calibrated handoff samples (<code>51.9 ns</code>/decision), using <strong>3.4×–4× less metered data</strong> than <code>AlwaysRedundant</code> and <strong>0.0%</strong> when calm · <a href="docs/SCHEDULER_EVAL.md">Evaluation</a> · <a href="docs/adr/0006-adaptive-hedged-scheduler.md">ADR-0006</a></sub></p>

---

## Quick Start

Add HODION to your `Cargo.toml`:

```toml
[dependencies]
hodion = "1.0.0-rc.1"
```

```rust
use std::sync::Arc;
use hodion::{
    EndpointFilterPolicy, Keypair, MultipathNode, PathManagerConfig,
    RecoveryPolicy, StaticPeerLocator, StreamIntent,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let server_kp = Keypair::generate()?;
    let server_peer = server_kp.peer_id();
    let server = MultipathNode::builder().identity(server_kp).build()?;
    let client = MultipathNode::builder().identity(Keypair::generate()?).build()?;

    let mut locator = StaticPeerLocator::new();
    locator.insert(server_peer, server.local_addr()?);

    // Self-healing logical session decoupled from IP addresses.
    let session = client
        .connect_managed(
            server_peer,
            Arc::new(locator),
            EndpointFilterPolicy::local_testing(),
            RecoveryPolicy::default(),
            PathManagerConfig::default(),
        )
        .await?;

    let mut stream = session.open_stream(StreamIntent::Interactive).await?;
    stream.write_all(b"ping").await?;
    stream.finish()?;

    // Replicate critical state across available paths (HXR1 dedup).
    let _paths = session.send_redundant(b"critical-state").await?;

    session.close("done");
    client.close();
    server.close();
    Ok(())
}
```

---

## Architecture

<p align="center">
  <img src="docs/assets/architecture-layers.png" alt="HODION five-layer separation mapped to its acyclic 4-crate Rust workspace" width="100%" />
</p>

**Explicit non-goals:** not a Layer-3 VPN/TUN driver, not a custom crypto or L4 congestion protocol, not a global cloud relay/DHT, and not an end-user UI product.

---

## Benchmarks & Verification

| Check | Environment | Result |
| :--- | :--- | :--- |
| **Control-plane overhead** | `core_control_plane` release | Health `5.3 ns` · Registry `15.4 ns` · Dedup `48.7 ns` · Scheduler `25.8–374.4 ns` |
| **Multipath failover** | Linux 6.10 `netns` + `ip link down` | **`779.6 ms`** vs. `3,654.1 ms` single-path (**4.7× faster**, `aws-lc-rs`) |
| **Linux `tc netem` throughput** | Linux 6.10 `netns` dual-`veth` | Symmetric `3.57 MiB/s` · Asymmetric `1.42 MiB/s` |
| **Single-NIC Wi-Fi roaming** | macOS 27.3 `en0` (Hotspot ↔ Wi-Fi) | `0.55 s` IP convergence · `0.80 s` STUN ready |
| **30 s churn soak** | Release `soak_test --mode all` | `3,591` streams, `errors=0`, flat RSS (`11.0–11.3 MiB`) & FDs (`final=12`) |
| **Continuous fuzzing** | 6 `libFuzzer` targets (macOS) | **`32,182,904` runs, `0` crashes** (nightly CI) |
| **CI & supply chain** | GitHub Actions | **7/7 green:** `ubuntu`, `macos`, `windows`, `netns-lab`, `MSRV 1.89`, `cargo-deny`, `cargo-audit` |

> [!NOTE]
> **Status: `v1.0.0-rc.1` Production Release Candidate (frozen for final `1.0.0`).**
> Only **two non-code external gates** remain before `1.0.0`: (1) independent third-party cryptographic audit sign-off ([docs/AUDIT_SCOPE.md](docs/AUDIT_SCOPE.md)) and (2) simultaneous physical dual-NIC field validation.

<details>
<summary><strong>Component Maturity Matrix (Phases 0–6 & Hardening)</strong></summary>

`Planned` → `Designed` → `Implemented` → `Tested` → `Benchmarked` → `Production-ready`.

| Component | Crate | Status | Notes |
| :--- | :--- | :--- | :--- |
| `PeerId`, `Keypair`, `PeerAuthPolicy` & strict Ed25519 verify | `hodion-core` | Tested | `ed25519-dalek 3.0`, zeroized on drop, redacted `Debug` |
| `SessionId`, `SessionState` FSM, `CloseReason`, `SessionEvent` | `hodion-core` | Tested | Exhaustive transition matrix + random IDs |
| `PathId` & `PathState` FSM | `hodion-core` | Tested | Exhaustive transition matrix verified |
| `StreamIntent` & `TransportCapabilities` | `hodion-core` | Tested | Scheduled in Phase 4; explicit capability contracts |
| `InvalidStateTransition` | `hodion-core` | Tested | Shared FSM error type |
| OS interface discovery (`discover_interfaces`) & `InterfaceWatcher` | `hodion-net` | Tested | `if-addrs` baseline + deterministic snapshot diffing |
| Per-NIC UDP socket binding (`bind_udp_to_interface`) | `hodion-net` | Tested | `IP_BOUND_IF` / `SO_BINDTODEVICE`; `UnsupportedPlatform` on Windows |
| macOS native NIC & metered/constrained detection | `hodion-net` | Tested | Wi-Fi/Ethernet/USB/Bluetooth PAN/tether via `networksetup`/`ifconfig` |
| Path telemetry (`Observed`/`Estimated`, `evaluate_path_health`) | `hodion-core` | Tested | Observed vs. derived metrics with hysteresis |
| Probe scheduling & 3× anti-amplification (`ProbePolicy`, `ProbeBudget`) | `hodion-core` | Tested | Suppresses redundant probes on active traffic |
| Bounded `PathRegistry`, `EndpointFilterPolicy`, `StaticPeerLocator` | `hodion-core` | Tested | Deduplicates tuples, caps paths, filters disallowed ranges |
| QUIC single-path adapter (`quinn 0.11`) & RFC 7250 RPK TLS 1.3 | `hodion-transport` | Tested | Mutual auth, 0-RTT disabled, `aws-lc-rs` + `X25519MLKEM768` |
| Multipath QUIC backend (`noq 1.7`) | `hodion-transport` | Tested | `draft-ietf-quic-multipath`, `StreamAffinity`, `PathStats` ([ADR-0005](docs/adr/0005-multipath-quic-backend.md)) |
| Deterministic UDP impairment proxy (`hodion::sim::ImpairmentProxy`) | `hodion-transport` | Tested | Simulated loopback harness |
| Live QUIC migration & auto outage recovery | `hodion-transport` / `hodion` | Tested | Preserves open streams & `SessionId` on `Node` & `MultipathNode` |
| Intent-aware multipath scheduler & `RedundantDeduplicator` | `hodion-core` | Benchmarked | `PrimaryBackup`, `MinRtt`, `Redundant`, `IntentAware` |
| JAHR adaptive hedged scheduler (`AdaptiveHedgedScheduler`) | `hodion-core` / `hodion` | Benchmarked | `send_hedged`, debt-preserving metered budget, `48–52 ns` ([ADR-0006](docs/adr/0006-adaptive-hedged-scheduler.md)) |
| Autonomous `PathManager` & health monitor (`Weak` handles) | `hodion-core` / `hodion` | Tested | `connect_managed`, probe-failure `PATH_ABANDON` |
| Signed LAN multicast discovery (`LanBeacon`, `LanPeerLocator`) | `hodion-core` / `hodion` | Tested | 119-byte signed beacons + replay cache |
| RFC 5389 STUN codec & signed UDP hole punching | `hodion-core` / `hodion` | Tested | IPv4/IPv6 `XOR-MAPPED-ADDRESS` + socket handover |
| Authenticated opaque UDP relay (`RelayServer` / `RelayClient`) | `hodion-core` / `hodion` | Tested | Signed `HDR1`, rate caps, idle-tunnel eviction |
| Live allow-list hot-reload (`DynamicAuthPolicy`) | `hodion-core` / `hodion` | Tested | Grant/revoke peers without node restart |
| Pluggable `KeyStore` (`FileKeyStore`, `MacosKeychainStore`) | `hodion` | Tested | `0o600` files & `/usr/bin/security -i` stdin (never `argv`) |
| Versioned redundant framing (`HXR1`) | `hodion-core` / `hodion` | Tested | 14-byte header + adversarial fuzzing |
| Bounded fail-closed `ReplayCache` | `hodion-core` / `hodion` | Tested | Wired into `RelayServer` & `LanPeerLocator` (mutation-tested) |
| Validated `NodeConfig` & `HODION_*` env loader | `hodion` | Tested | `from_config` on `NodeBuilder` & `MultipathNodeBuilder` |
| Linux `netns` + `tc netem` lab suite | `scripts/` | Benchmarked | Local `aarch64` Linux 6.10 & CI `x86_64` Linux 7.0 |
| Supply-chain CI (`cargo-deny` + `cargo-audit`) & `cargo-fuzz` | `.github/`, `fuzz/` | Tested | 6 `libFuzzer` targets (32.18M runs, 0 crashes); 7/7 CI green |
| Soak & resource-leak harness (`soak_test`) | `hodion/examples/` | Benchmarked | 30 s `mode=all`: flat RSS (`11.0–11.3 MiB`), `final_fds=12` |
| Release docs & external gates | `docs/`, `.github/` | Implemented | External crypto audit & dual-NIC field test pending |

</details>

---

## Build & Documentation

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo run -p hodion --example autonomous_multipath
cargo run --release -p hodion --example soak_test -- --mode all --secs 30
```

[ARCHITECTURE.md](ARCHITECTURE.md) · [RESEARCH.md](RESEARCH.md) · [ROADMAP.md](ROADMAP.md) · [THREAT_MODEL.md](THREAT_MODEL.md) · [Developer Guide](docs/DEVELOPER_GUIDE.md) · [Compatibility](docs/COMPATIBILITY.md) · [Benchmarks](docs/BENCHMARKS.md) · [Scheduler Eval](docs/SCHEDULER_EVAL.md) · [Audit Scope](docs/AUDIT_SCOPE.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [ADRs](docs/adr/)

## License

Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
