# Architecture

> **Status note:** This document distinguishes between **Implemented / Tested** Phase 0 components (which exist in `crates/` today) and **Designed / Planned** components (scheduled for Phases 1–4). No fake implementations exist in the workspace.

---

## 1. Core Architectural Principle

HODION strictly separates five concepts that traditional socket APIs conflate:

1. **Peer Identity (`PeerId`)** — Stable 32-byte Ed25519 public key. Never derived from an IP address, DNS name, or interface name.
2. **Logical Session (`SessionId`, `SessionState`)** — Authenticated peer-to-peer communication relationship that outlives individual address or interface transitions.
3. **Transport Connection (`TransportKind`, `TransportCapabilities`)** — Protocol-level association carrying encrypted frames, reporting honest capabilities.
4. **Network Path (`PathId`, `PathState`)** — Concrete `(local_interface, local_addr, remote_addr)` tuple with observed transport telemetry and OS interface policy metadata.
5. **Application Channels (`StreamIntent`)** — Bidirectional streams and unreliable datagrams tagged with scheduling intent (`Interactive`, `Bulk`, `Redundant`, `Background`).

---

## 2. High-Level System Architecture

```text
+-------------------------------------------------------------------+
|                      Public Developer API                         |
|   Node / Identity / Session / Stream(Intent) / Events / Metrics   |
+-------------------------------------------------------------------+
         |                                           |
         v (Control Plane - Sans-I/O)                v (Data Plane)
+------------------------+   +-------------------+   +--------------+
|    Session Manager     |-->| Multipath         |-->|  Transport   |
|  (Explicit State FSM)  |   | Scheduler         |   |  Adapter     |
+------------------------+   | (Policy Engine)   |   |  (QUIC /     |
         ^                   +-------------------+   |   MP-QUIC /  |
         |                             ^             |   TCP+TLS*)  |
+------------------------+   +-------------------+   +--------------+
|  Path Discovery Engine |-->| Path Telemetry &  |          |
| (OS NICs, Binding,     |   | Health Engine     |<---------+
|  PeerLocator hooks)    |   | (Observed vs Est) |   (per-path stats)
+------------------------+   +-------------------+
         |
         v
+-------------------------------------------------------------------+
|  OS Network Interfaces (Ethernet / Wi-Fi / 5G / USB) & Sockets    |
+-------------------------------------------------------------------+
* TCP+TLS is capability-bounded (reconnect/resumption only, not packet multipath)
```

### Why Packet-Level Multipath Stays Inside the Transport

HODION deliberately does **not** build a custom sequence-number, reassembly, and retransmission protocol on top of TCP or multiple independent QUIC connections. Doing so introduces double congestion control, double retransmission, and severe receive-buffer bloat under asymmetric RTTs.

Responsibilities are divided cleanly:
- **Transport layer (QUIC / Multipath QUIC):** Encryption, framing, packet numbers, per-path ACK/loss recovery, per-path congestion control, flow control, anti-amplification, and `PATH_CHALLENGE`/`PATH_RESPONSE` validation.
- **HODION layer:** Peer identity policy, OS interface awareness and per-NIC socket binding, candidate path lifecycle, observed-vs-estimated path health classification, intent-driven scheduling policy, graceful failover, and authenticated session resumption when all paths fail or when operating over a reconnect-only fallback transport.

---

## 3. Workspace Dependency DAG (Acyclic)

HODION starts with a lean **4-crate workspace** (see [ADR-0003](docs/adr/0003-workspace-structure.md)):

```text
          +--------------+
          |    hodion    |   (Public facade; Phase 1+: Tokio runtime orchestration)
          +--------------+
            /     |     \
           v      v      v
+--------------+  |  +------------------+
|  hodion-net  |  |  | hodion-transport |
+--------------+  |  +------------------+
                  |       |
                  v       v
              +--------------+
              | hodion-core  |   (Pure sans-I/O domain types, FSMs, future scheduler)
              +--------------+
```
*(In Phase 0, `hodion-net` holds only standalone passive interface descriptors and has no dependency on `hodion-core`; a `hodion-net -> hodion-core` edge will be added in Phase 2 when path descriptors reference `PathId` / `StreamIntent`.)*

- All four crates currently enforce `#![forbid(unsafe_code)]` and inherit workspace lints (`unsafe_code = "deny"`, `missing_docs = "warn"`, `unreachable_pub = "warn"`, `clippy::pedantic = "warn"`, `unwrap_used = "deny"`, `expect_used = "warn"`, `todo = "warn"`).
- When `hodion-net` introduces OS FFI/socket-option calls in Phase 2, any `unsafe` blocks will be strictly localized inside platform modules behind safe Rust interfaces, keeping `hodion-core` and `hodion` free of `unsafe`.
- Splitting further (e.g., extracting a `hodion-scheduler` or `hodion-sim` crate) will happen only when code size, compilation time, or reuse requirements justify it.

---

## 4. Subsystems

### 4.1 Identity Layer (`hodion-core` & `hodion-transport` — Tested)
- **Phase 0–1 (Tested):** `PeerId([u8; 32])` wrapping raw 32-byte Ed25519 public key bytes (hex parsing, `short_hex()`, strict `verify()`), `Keypair` (OS CSPRNG generation, secret zeroization on drop, redacted `Debug`), and `PeerAuthPolicy` (`AllowAnyAuthenticated` / `AllowList`).
- **Phase 1 (Tested, [ADR-0002](docs/adr/0002-peer-identity-and-auth.md)):** Mutual peer authentication directly inside the QUIC TLS 1.3 handshake via **RFC 7250 Raw Public Keys** encoding the Ed25519 public key in an RFC 8410 `SubjectPublicKeyInfo` DER structure. No CA dependency, no X.509 certificate chain, no extra handshake RTT, and 0-RTT early data disabled.
- **Explicit separation:** `PeerId` never encodes IP addresses or ports. Identity-to-endpoint resolution is delegated to a pluggable `PeerLocator` abstraction (Phase 2+).

### 4.2 Path Discovery Engine (`hodion-net` — Phase 0 descriptors Implemented; OS logic Planned for Phase 2)
- **Phase 0 (Implemented):** Passive, platform-independent enums: `InterfaceKind` (`Ethernet`, `Wifi`, `Cellular`, `Usb`, `Loopback`, `Other`), `InterfaceCost` (`Unmetered`, `Metered`, `Unknown`), `InterfaceOperationalState` (`Up`, `Down`, `Unknown`).
- **Phase 2 (Planned):**
  - Dynamic interface enumeration and link-change notifications per OS:
    - **macOS:** `getifaddrs` / routing socket / `SCDynamicStore` or `NWPathMonitor` equivalents.
    - **Linux:** `rtnetlink` (`NETLINK_ROUTE`) address and link state events.
    - **Windows:** IP Helper APIs (`NotifyIpInterfaceChange` / `GetAdaptersAddresses`).
  - **Per-interface UDP socket binding** (critical because binding to `0.0.0.0` routes all packets over the single OS default gateway):
    - **macOS:** `IP_BOUND_IF` / `IPV6_BOUND_IF`.
    - **Linux:** `SO_BINDTODEVICE` (noting privilege/capability requirements and `rp_filter` / source-based policy routing interactions).
    - **Windows:** `IP_UNICAST_IF` / `IPV6_UNICAST_IF`.
  - **Pluggable `PeerLocator`:** Resolves `PeerId` → candidate `SocketAddr` list. Initial scope (Phases 1–3) is direct IP / LAN / at-least-one-reachable-endpoint (see [ADR-0004](docs/adr/0004-initial-topology-scope.md)).

### 4.3 Path Telemetry & Health Engine (Designed — Phase 2)
Separates **observed** metrics from **estimated** metrics to prevent feedback loops and excessive probing:
- **Observed (from transport ACKs/counters — zero extra wire traffic):** smoothed RTT (`srtt`), RTT variance (`rttvar`), packet loss ratio, bytes in flight, congestion window (`cwnd`), last-received monotonic timestamp, ECN marks where exposed.
- **Estimated / derived:** jitter estimate, available send headroom, stability score, degradation/recovery hysteresis timers.
- **Active probing:** Strictly rate-limited with exponential backoff and bound by QUIC's 3x anti-amplification budget on unvalidated paths. Used only to validate candidate paths and keep warm standby paths fresh when idle.

### 4.4 Session Manager (`hodion-core` — FSM Tested; `hodion` Phase 1 Orchestration — Tested)
- Owns `SessionId([u8; 16])`, authenticated remote `PeerId`, `SessionState`, `CloseReason`, and `SessionEvent` broadcasts (`StateChanged`, `Closed`). Bound path sets and multi-path stream registries arrive in Phases 2–4.
- Phase 1 drives state atomically through `watch::Sender::send_if_modified`, rejecting self-transitions and aborting the weak-referenced close-watcher task immediately when the last `Session` handle drops (zero reference cycles, zero leaked tasks).
- All transitions are explicit and reject self-transitions (e.g., `Active -> Active`) so every transition represents a real state change suitable for structured `tracing` events.

#### `SessionState` Transition Table *(Implemented & exhaustively tested in `hodion-core`)*

| Current State | Allowed Next States | Notes |
| :--- | :--- | :--- |
| `Idle` | `Connecting`, `Closed` | Initial state before handshake begins |
| `Connecting` | `Active`, `Closed` | Mutual auth + initial transport handshake in flight |
| `Active` | `Degraded`, `Recovering`, `Closed` | At least one healthy validated path active |
| `Degraded` | `Active`, `Recovering`, `Closed` | Session usable, but path(s) impaired or reduced |
| `Recovering` | `Active`, `Degraded`, `Closed` | No healthy path; migration or resumption active |
| `Closed` | *(none)* | Terminal state |

#### `PathState` Transition Table *(Implemented & exhaustively tested in `hodion-core`)*

| Current State | Allowed Next States | Notes |
| :--- | :--- | :--- |
| `Candidate` | `Validating`, `Closed` | Discovered tuple; unverified |
| `Validating` | `Active`, `Failed`, `Closed` | Under active path challenge & anti-amplification |
| `Active` | `Degraded`, `Suspect`, `Failed`, `Closed` | Validated and healthy |
| `Degraded` | `Active`, `Suspect`, `Failed`, `Closed` | Reachable with elevated RTT/jitter/loss |
| `Suspect` | `Active`, `Degraded`, `Failed`, `Closed` | Silent or repeated loss; failover candidate |
| `Failed` | `Validating`, `Closed` | Unusable; may re-validate if interface/route returns |
| `Closed` | *(none)* | Terminal state |

### 4.5 Multipath Scheduler (Designed — Phase 4)
Implemented as a pure, sans-I/O policy engine inside `hodion-core` (or extracted crate when warranted) consuming:
- Read-only snapshots of validated paths (`PathState`, RTT/loss/cwnd, `InterfaceKind`, `InterfaceCost`).
- Per-stream `StreamIntent`:
  - `Interactive` — lowest-RTT stable path; avoid HoL stalls.
  - `Bulk` — aggregate multiple compatible paths only when beneficial to goodput and reorder buffers.
  - `Redundant` — duplicate critical small payloads across distinct active paths.
  - `Background` — avoid `InterfaceCost::Metered` paths when unmetered alternatives exist.

Planned policy progression (each benchmarked against single-path baseline):
1. `PrimaryBackup` (Phase 3–4 baseline)
2. `MinRtt` (Multipath baseline)
3. `Redundant` (for `StreamIntent::Redundant`)
4. Asymmetric HoL-avoiding scheduler (BLEST/ECF-inspired, evaluated against `MinRtt` in Phase 4–5)

### 4.6 Transport Abstraction (`hodion-transport` — Capabilities Tested; Adapters Designed)

Every backend honestly reports `TransportCapabilities`:

| `TransportKind` | `concurrent_multipath` | `single_path_migration` | `datagrams` | `reconnect_only` | Phase |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `Quic` | `false` | `true` | `true` | `false` | Phase 1 (`quinn`) |
| `MultipathQuic` | `true` | `true` | `true` | `false` | Phase 3/4 (`noq` vs `tquic` spike) |
| `TcpTls` | `false` | `false` | `false` | `true` | Future / optional fallback |

HODION must never silently fake `concurrent_multipath` or `single_path_migration` over `TcpTls`.

---

## 5. Public Developer API (`hodion` — Phase 1 Implemented; Phase 2–4 Extensions Planned)

Implemented in Phase 1 (single-path `quinn`, `StreamIntent` recorded as metadata/tracing only):

```rust
let server = hodion::Node::builder().build()?;
let client = hodion::Node::builder().build()?;
let session = client
    .connect(server.local_peer_id(), server.local_addr()?)
    .await?;
let mut control = session.open_stream(hodion::StreamIntent::Interactive).await?;
let mut events = session.subscribe_events();
```

`PeerLocator`, dynamic multi-interface binding, migration, and intent-driven multipath scheduling are scheduled for Phases 2–4.

Design goals:
- Applications address peers by `PeerId`, not `SocketAddr`.
- Delivery intent is declared once per stream/datagram channel.
- Connection/path transitions are surfaced as observable events without requiring the application to rebuild stream logic.

---

## 6. Observability

- Structured events via `tracing` (introduced in Phase 1) keyed by `session_id`, compact `peer_id` (`PeerId::short_hex()`), and `path_id`.
- Every `SessionState` and `PathState` transition emits an explicit structured event.
- Future alignment with `qlog` / `draft-huitema-quic-qlog-multipath` where supported by the chosen Multipath QUIC backend.
