# HODION

**HODION** is an embeddable, Rust-native, identity-addressed communication layer designed to separate logical device-to-device sessions from physical network paths.

Modern devices routinely carry multiple IP-capable interfaces (Ethernet, Wi-Fi, 4G/5G cellular, USB tethering), yet most applications remain tied to a single OS default route and a transient IP/port 4-tuple. When links degrade or switch, applications absorb the failure. HODION aims to provide the missing **multi-interface control plane and intent-driven multipath session layer** above standardized encrypted transports (QUIC and Multipath QUIC).

> **Project status:** Phase 1 — Real Authenticated Logical Session (Single Path).
> Ed25519 mutual authentication via RFC 7250 Raw Public Keys over single-path `quinn`, logical sessions, bidirectional streams, unreliable datagrams, and structured `tracing` are implemented and tested. OS multi-interface discovery, path migration, and multipath scheduling remain planned for Phases 2–4. See [ROADMAP.md](ROADMAP.md) for the phased plan and exit criteria.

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
| `InterfaceKind`, `InterfaceCost`, `InterfaceOperationalState` | `hodion-net` | Implemented | Passive descriptors only; OS discovery is Planned (Phase 2) |
| OS interface discovery & per-NIC socket binding | `hodion-net` | Planned | Phase 2 (`IP_BOUND_IF`, `SO_BINDTODEVICE`, `IP_UNICAST_IF`) |
| `TransportKind` capability contracts | `hodion-transport` | Tested | Honest declarations for `Quic`, `MultipathQuic`, `TcpTls` |
| QUIC single-path adapter (`quinn`) | `hodion-transport` | Tested | Phase 1; `quinn`/`rustls` kept private |
| Peer authentication (Ed25519 RPK in TLS 1.3) | `hodion-transport` | Tested | RFC 7250 Raw Public Keys; 0-RTT disabled (ADR-0002) |
| Public async API (`Node`, `Session`, `BidiStream`, datagrams) | `hodion` | Tested | Single-path Phase 1 runtime with `tracing` events |
| Multipath QUIC backend (`noq` vs `tquic` spike) | `hodion-transport` | Planned | Spike in Phase 2/3; integration in Phase 4 |
| Path telemetry & adaptive probing | `hodion-core` / `hodion` | Designed | Phase 2 |
| Path migration & session recovery | `hodion` | Designed | Phase 3 |
| Intent-aware multipath scheduler | `hodion-core` | Designed | Phase 4 |
| Benchmark suite (`netns` / `tc netem`) | `benches/` | Planned | Phase 5 |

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
│       └── 0004-initial-topology-scope.md
└── crates/
    ├── hodion-core/            # Pure sans-I/O domain types & explicit FSMs
    ├── hodion-net/             # Interface descriptors & future OS multi-homing
    ├── hodion-transport/       # Transport capabilities & future QUIC adapters
    └── hodion/                 # Public facade crate & integration tests
```

---

## Build & Verification

Requires Rust `1.85+` (Edition 2024). Currently verified on stable `rustc 1.100.1`.

```bash
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p hodion --example ping_pong
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
```

---

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — Layered design, control/data plane separation, exact state tables, OS multi-homing considerations, and acyclic crate DAG.
- [RESEARCH.md](RESEARCH.md) — Prior art analysis (QUIC, Multipath QUIC, MPTCP, Iroh/`noq`, WireGuard, libp2p, WebRTC, scheduling literature) and why HODION focuses on the multi-interface control plane.
- [ROADMAP.md](ROADMAP.md) — Incremental phases (0–6), measurable exit criteria, `noq` vs `tquic` evaluation spike, and testing methodology.
- [THREAT_MODEL.md](THREAT_MODEL.md) — Security model covering peer impersonation, hijacking, replay, DoS/amplification, malicious peers, resource exhaustion, malformed packets, unauthorized path changes, and key compromise.
- [docs/adr/](docs/adr/) — Recorded architectural decisions and trade-offs.

---

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
