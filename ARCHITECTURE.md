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
*(As of Phase 2, `hodion-net` has no dependency on `hodion-core`, keeping OS discovery/binding completely decoupled from domain state machines.)*

- All four crates currently enforce `#![forbid(unsafe_code)]` and inherit workspace lints (`unsafe_code = "deny"`, `missing_docs = "warn"`, `unreachable_pub = "warn"`, `clippy::pedantic = "warn"`, `unwrap_used = "deny"`, `expect_used = "warn"`, `todo = "warn"`).
- When `hodion-net` introduces OS FFI/socket-option calls in Phase 2, any `unsafe` blocks will be strictly localized inside platform modules behind safe Rust interfaces, keeping `hodion-core` and `hodion` free of `unsafe`.
- Splitting further (e.g., extracting a `hodion-scheduler` or `hodion-sim` crate) will happen only when code size, compilation time, or reuse requirements justify it.

---

## 4. Subsystems

### 4.1 Identity Layer (`hodion-core` & `hodion-transport` — Tested)
- **Phase 0–1 (Tested):** `PeerId([u8; 32])` wrapping raw 32-byte Ed25519 public key bytes (hex parsing, `short_hex()`, strict `verify()`), `Keypair` (OS CSPRNG generation, secret zeroization on drop, redacted `Debug`), and `PeerAuthPolicy` (`AllowAnyAuthenticated` / `AllowList`).
- **Phase 1 (Tested, [ADR-0002](docs/adr/0002-peer-identity-and-auth.md)):** Mutual peer authentication directly inside the QUIC TLS 1.3 handshake via **RFC 7250 Raw Public Keys** encoding the Ed25519 public key in an RFC 8410 `SubjectPublicKeyInfo` DER structure. No CA dependency, no X.509 certificate chain, no extra handshake RTT, and 0-RTT early data disabled.
- **Explicit separation:** `PeerId` never encodes IP addresses or ports. Identity-to-endpoint resolution is delegated to a pluggable `PeerLocator` abstraction (Phase 2+).

### 4.2 Path Discovery Engine (`hodion-net` & `hodion-core` — Tested in Phase 2)
- **Implemented & Tested (Phase 2):**
  - `discover_interfaces()` via `if-addrs` with conservative, honest classification (`lo*` → `Loopback`, `pdp_ip*`/`wwan*`/`wwp*` → `Cellular`, `wlan*`/`wlp*` → `Wifi`, `eth*`/`enp*`/`eno*` → `Ethernet`, `usb*` → `Usb`, ambiguous names such as macOS `en*` → `Other`).
  - Deterministic `diff_snapshots()` and live `InterfaceWatcher` (abort-on-drop `Weak`-referenced polling task; upgradable internally to event-driven `rtnetlink` / `SCDynamicStore`).
  - Per-interface UDP socket binding via safe `socket2` (`bind_udp_to_interface`):
    - **Apple platforms & Windows:** `bind_device_by_index_v4` / `bind_device_by_index_v6` (`IP_BOUND_IF` / `IPV6_BOUND_IF` / `IP_UNICAST_IF`).
    - **Linux & Android:** `bind_device` (`SO_BINDTODEVICE`, noting privilege and `rp_filter` interactions).
  - **Pluggable `PeerLocator` & `EndpointFilterPolicy`:** Resolves `PeerId` → untrusted candidate `SocketAddr`s, always rejecting port `0`, unspecified, and multicast addresses, applying loopback/private/link-local rules and per-peer candidate caps. Initial topology scope remains direct IP / LAN / at-least-one-reachable-endpoint ([ADR-0004](docs/adr/0004-initial-topology-scope.md)).

### 4.3 Path Telemetry & Health Engine (`hodion-core` & `hodion-transport` — Tested in Phase 2)
Separates **observed** metrics from **estimated** metrics to prevent feedback loops and excessive probing:
- **Observed (`ObservedPathMetrics`, read via `QuicConnection::observed_metrics`):** smoothed RTT, loss ratio (from `sent_packets`/`lost_packets`), congestion window, last inbound activity timestamp.
- **Estimated (`EstimatedPathMetrics::derive`):** jitter (`rtt_var`), congestion headroom, bounded deterministic stability score in `[0.0, 1.0]`, consecutive probe failures, and recovery hysteresis streak.
- **Active probing (`ProbePolicy`, `ProbeBudget`, `next_probe_delay`):** Suppresses redundant probes on healthy paths carrying traffic, applies capped exponential backoff on impaired/validating paths, and enforces the 3× anti-amplification budget on unvalidated paths.
- **Bounded `PathRegistry`:** Deduplicates tuples, enforces `DEFAULT_MAX_PATHS_PER_SESSION = 16`, evaluates health transitions with hysteresis, and cascades `mark_interface_down(name)` transitions to `Failed`.
- **Simulated impairment harness (`hodion::sim::ImpairmentProxy`):** Deterministic loopback UDP proxy injecting latency, jitter, packet loss, and blackholes for fast cross-platform testing (explicitly distinct from Linux `netns`/`tc netem` and real multi-NIC tests).

### 4.4 Session Manager (`hodion-core` & `hodion` — Tested through Phase 3)
- Owns `SessionId([u8; 16])`, authenticated remote `PeerId`, `SessionState`, `CloseReason`, per-session `PathRegistry`, and `SessionEvent` broadcasts (`StateChanged`, `PathMigrated`, `Recovered`, `Closed`).
- Two honest, explicitly separated continuity tiers:
  1. **Tier 1 — Live QUIC Connection Migration (`Node::migrate_session_to_*`):** Rebinds the underlying `quinn` endpoint to a fresh OS-interface-pinned UDP socket; preserves the active QUIC connection and open `BidiStream`s while emitting `SessionEvent::PathMigrated`.
  2. **Tier 2 — Authenticated Session Recovery (`Node::connect_peer_with_recovery`):** On total outage (`IdleTimeout` or `TransportError`), transitions `Active → Recovering → Active` using `RecoveryPolicy` capped exponential backoff, re-resolving candidates via `PeerLocator` and re-authenticating the exact pinned `PeerId`. Old streams from the dead transport fail explicitly; new streams open immediately on the same `SessionId`. Explicit `LocalClose` / `RemoteClose` never trigger recovery.
- `Session::evaluate_health` feeds live observed metrics into `PathRegistry` and synchronizes `SessionState` (`Active ↔ Degraded`).
- State transitions run atomically through `watch::Sender::send_if_modified`, rejecting self-transitions. Watcher tasks hold `Weak<SessionInner>`, are replaced cleanly on recovery, and abort immediately when the last `Session` handle drops (zero reference cycles, zero leaked tasks).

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

### 4.5 Multipath Scheduler (`hodion-core` & `hodion` — Tested in Phase 4)
Implemented as a pure, sans-I/O policy engine inside `hodion-core` (`SchedulerPolicy`, `MultipathScheduler`) consuming read-only `PathSnapshot`s (`PathState`, `PathCost`, `ObservedPathMetrics`, `EstimatedPathMetrics`) and `StreamIntent`:
- `Interactive` — `Pin` to the lowest-RTT stable active path (`StreamAffinity::Sticky`).
- `Bulk` — `Aggregate` compatible active paths whose `srtt <= fastest_srtt * max_asymmetry_ratio` (default `2.5×`) and `loss_rate < max_aggregate_loss_rate` (default `5%`); otherwise `Pin` to the fastest path to avoid asymmetric HoL stalls (`BLEST`-inspired gating).
- `Redundant` — `Duplicate` across up to `redundant_replicas` distinct active paths, framed with an 8-byte big-endian sequence ID and drained concurrently inside `MultipathSession::recv_redundant` (bounded `JoinSet` of 64 readers) so a stalled lower-numbered stream on a blackholed path cannot HoL-block a higher-numbered replica on a healthy path (RFC 9000 §2.1).
- `Background` — excludes `PathCost::Metered` paths when non-metered usable paths exist; when only `Metered` paths remain, returns `PathDirective::Defer` if `strict_metered_guard` is `true`, otherwise falls back to the best metered path.

Implemented baseline policies: `PrimaryBackup`, `MinRtt`, `Redundant { max_replicas }`, and `IntentAware(IntentSchedulerConfig)`.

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

## 6. Observability & Benchmarking

- Structured events via `tracing` (introduced in Phase 1) keyed by `session_id`, compact `peer_id` (`PeerId::short_hex()`), and `path_id`.
- Every `SessionState` and `PathState` transition emits an explicit structured event.
- Future alignment with `qlog` / `draft-huitema-quic-qlog-multipath` where supported by `noq`.
- Real measured control-plane microbenchmarks and simulated `quinn` vs. `noq` workload numbers are tracked in [docs/BENCHMARKS.md](docs/BENCHMARKS.md), alongside the Linux `netns` + `tc netem` test lab script ([scripts/netns_lab.sh](scripts/netns_lab.sh)).
