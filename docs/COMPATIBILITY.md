# Compatibility Matrix

This document tracks toolchain, protocol, API versioning, and platform support guarantees for **HODION `v0.1.0`**.

---

## 1. Rust Toolchain & Versioning

| Property | Value | Notes |
| :--- | :--- | :--- |
| **MSRV** | Rust `1.89` | Bumped from `1.85` when integrating `noq 1.7` (see [ADR-0005](adr/0005-multipath-quic-backend.md)). |
| **Edition** | Rust `2024` | Applied workspace-wide. |
| **Unsafe code** | `#![forbid(unsafe_code)]` | Enforced in all 4 workspace crates; `unsafe_code = "deny"` at workspace level. |
| **Verified toolchain** | `rustc 1.100.1` | macOS `aarch64` (Apple M4). |
| **Versioning** | SemVer `0.1.x` | Pre-`1.0`: minor bumps (`0.2.0`, …) may contain breaking API changes with notes in [CHANGELOG.md](../CHANGELOG.md); patch bumps (`0.1.x`) stay backwards-compatible. |
| **License** | `MIT OR Apache-2.0` | Dual-licensed across all workspace crates. |

---

## 2. Wire Protocol & Cryptography

| Layer | Specification / Crate | Status |
| :--- | :--- | :--- |
| **ALPN** | `hodion/0.1` | Negotiated identically across `quinn` and `noq` endpoints. |
| **Peer Identity** | Ed25519 (32-byte public key) via `ed25519-dalek 2` | Strict signature verification (`verify_strict`), zeroized secret scalar on drop. |
| **Authentication** | TLS 1.3 RFC 7250 Raw Public Keys | Uses 12-byte RFC 8410 Ed25519 SPKI DER prefix; mandatory mutual auth; synthetic SNI `"hodion.invalid"`. |
| **0-RTT** | **Disabled** | Disabled by default to prevent replay attacks on non-idempotent application data. |
| **TLS Crypto Provider** | `rustls 0.23` (`ring`) | Post-quantum key agreement is not yet enabled; `ring::default_provider()` is isolated in `crates/hodion-transport/src/quic/tls.rs`. |
| **Single-Path Transport** | `quinn 0.11` (RFC 9000 QUIC) | Supports live socket rebind migration (`PATH_CHALLENGE` / `PATH_RESPONSE`). |
| **Multipath Transport** | `noq 1.7` (`draft-ietf-quic-multipath`) | Pre-RFC draft protocol; peers must use compatible `draft-ietf-quic-multipath` versions. |
| **Redundant Framing** | 8-byte big-endian `u64` sequence header | Internal framing for `send_redundant` / `recv_redundant`, bounded FIFO deduplication (`DEFAULT_DEDUP_WINDOW = 1024`). |
| **TCP+TLS Fallback** | *Not implemented* | `TransportKind::TcpTls` declares honest `reconnect_only: true` contract only. |

---

## 3. Platform Matrix

HODION distinguishes explicitly between **verified runtime platforms** and **API-targeted platforms not yet runtime-tested in this environment**:

| Platform | Interface Discovery (`if-addrs`) | Per-NIC UDP Binding (`socket2`) | Runtime & Tests Status |
| :--- | :--- | :--- | :--- |
| **macOS (`aarch64`)** | Enriched via `networksetup -listallhardwareports` & `ifconfig -a` (real `Wifi`/`Ethernet`/`Usb`/`Cellular`, `expensive`/`constrained` → `Metered`, `Bluetooth PAN`/tether classified metered, `status: active`/`inactive`). *Note:* macOS 27.3 lacks built-in Samsung RNDIS USB tethering (`0x04e8:0x6864`) and omits Bluetooth PAN from *Add Service*. | `IP_BOUND_IF` | **Verified** (all unit, integration, hardening tests, examples, loopback benchmarks, real WAN STUN egress, and live single-NIC Wi-Fi roaming handoff on macOS 27.3 / Apple M4). |
| **Linux (`x86_64` / `aarch64`)** | Supported (`eth*`/`enp*`/`wlan*`/`wwan*`/`usb*`/`lo*`) | `SO_BINDTODEVICE` | **`aarch64` Verified** (full workspace tests warning-free, `SO_BINDTODEVICE` on dual `veth`, `tc netem` profiles, and `ip link down` failover inside Docker Desktop `Linux 6.10.14-linuxkit aarch64`). `x86_64` CI configured in `.github/workflows/ci.yml`. |
| **Windows** | Supported (`if-addrs` baseline) | `IP_UNICAST_IF` | **API-targeted; untested** (not yet compiled or runtime-tested on Windows runners). |

---

## 4. Network & Hardware Validation Status

| Scenario | Status | Reference |
| :--- | :--- | :--- |
| Loopback `lo0` live QUIC migration | **Tested & Benchmarked** | `phase3_migration.rs`, [BENCHMARKS.md](BENCHMARKS.md) |
| Simulated delay / jitter / loss / blackhole (`hodion::sim`) | **Tested & Benchmarked** | `phase2_network.rs`–`phase5_hardening.rs`, [BENCHMARKS.md](BENCHMARKS.md) |
| Linux `ip netns` + dual `veth` + `tc netem` + `ip link down` | **Tested & Benchmarked (`Linux 6.10.14-linuxkit aarch64`)** | [scripts/run_netns_validation.sh](../scripts/run_netns_validation.sh), [BENCHMARKS.md](BENCHMARKS.md) |
| Physical single-NIC Wi-Fi roaming (`en0`: Android hotspot ↔ Home Wi-Fi) | **Tested on real hardware (`0.55 s` IP / `0.80 s` STUN)** | `examples/physical_dual_nic.rs`, [BENCHMARKS.md](BENCHMARKS.md) |
| Physical simultaneous dual-NIC roaming (Wi-Fi ↔ Ethernet / iPhone USB / 5G) | **Pending (pre-`1.0` gate; needs 2nd macOS-supported NIC)** | [ROADMAP.md](../ROADMAP.md) |
| Independent third-party cryptographic audit | **Pending (pre-`1.0` gate)** | [SECURITY.md](../SECURITY.md) |
