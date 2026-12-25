# Developer Integration Guide

This guide covers integrating **HODION** (`v1.0.0-rc.1`) into a Rust application using the public `hodion` facade crate.

> **Maturity note:** `v1.0.0-rc.1` is HODION's first production-hardened release candidate. Automated CI is green across `ubuntu-latest`, `macos-latest`, `windows-latest`, Linux `netns` + `tc netem`, MSRV `1.89`, `cargo-deny`, `cargo-audit`, and nightly `cargo-fuzz`. Only two external non-code gates remain before final `1.0.0`: independent third-party cryptographic audit sign-off ([docs/AUDIT_SCOPE.md](AUDIT_SCOPE.md)) and simultaneous physical dual-NIC field validation.

---

## 1. Choosing `Node` vs. `MultipathNode`

HODION exposes two honest runtime entry points instead of pretending every transport supports identical capabilities:

| Runtime | Underlying Backend | Capabilities | Best Fit |
| :--- | :--- | :--- | :--- |
| `Node` / `Session` | `quinn 0.11` (RFC 9000 QUIC) | `single_path_migration: true`, `datagrams: true`, `concurrent_multipath: false` | Single-path sessions needing live socket rebind migration and automatic outage recovery. |
| `MultipathNode` / `MultipathSession` | `noq 1.7` (`draft-ietf-quic-multipath`) | `concurrent_multipath: true`, `single_path_migration: true`, `datagrams: true` | Multi-NIC concurrent paths, intent-driven scheduling, and redundant tail-latency protection. |

Always inspect `session.capabilities()` at runtime if your application adapts behavior to the underlying transport.

---

## 2. Identity & Keypair Persistence

Every peer is identified solely by its 32-byte Ed25519 public key (`PeerId`), independent of IP addresses or ports. Both `Node` and `MultipathNode` enforce mutual TLS 1.3 authentication using RFC 7250 Raw Public Keys (Ed25519 SPKI per RFC 8410) with **0-RTT disabled**.

### Persisting a stable node identity

```rust
use std::path::Path;
use hodion::{load_or_generate_keypair, NodeBuilder, NodeConfig};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let keypair = load_or_generate_keypair(Path::new("state/node.key"))?;
let config = NodeConfig::default();
let node = NodeBuilder::from_config(&config)?
    .identity(keypair)
    .build()?;
# let _ = node;
# Ok(())
# }
```

- `save_keypair_file` writes 64 lowercase hexadecimal seed characters, sets owner-only permissions (`0o600`) on Unix, and zeroizes temporary secret buffers before returning.
- `load_keypair_file` trims ASCII whitespace, validates length and hex characters, and zeroizes temporary buffers.
- Keep `node.key` out of version control and consider OS keyring integration for production deployments.

### Restricting accepted peers with `PeerAuthPolicy`

By default, listening nodes use `PeerAuthPolicy::AllowAnyAuthenticated` (every peer must still prove possession of its private key during TLS 1.3). For private meshes or device pairs, supply an explicit allow-list:

```rust
use hodion::{Node, PeerAuthPolicy, PeerId};

# fn configure(trusted_peer: PeerId) -> hodion::NodeBuilder {
Node::builder().auth_policy(PeerAuthPolicy::allow_list([trusted_peer]))
# }
```

---

## 3. OS Interface Discovery & Binding

Use `hodion-net` (re-exported from `hodion`) to discover interfaces, watch dynamic link changes, and pin UDP sockets directly to a NIC:

```rust
use std::net::{IpAddr, SocketAddr};
use hodion::{discover_interfaces, InterfaceWatcher, Node};

# fn example() -> Result<(), Box<dyn std::error::Error>> {
let interfaces = discover_interfaces()?;
for iface in &interfaces {
    println!("{} ({:?}, {:?}): {:?}", iface.name, iface.kind, iface.cost, iface.addrs);
}

// Pick an interface with an IPv4 address and bind explicitly:
if let Some(iface) = interfaces.iter().find(|i| !i.addrs.is_empty()) {
    let ip: IpAddr = iface.addrs[0];
    let local_addr = SocketAddr::new(ip, 0);
    let _builder = Node::builder().bind_interface(iface.clone(), local_addr);
}
# Ok(())
# }
```

- Platform socket pinning uses `IP_BOUND_IF` (macOS), `SO_BINDTODEVICE` (Linux), and `IP_UNICAST_IF` (Windows) via safe `socket2` APIs.
- Classification heuristics (`InterfaceKind`, `InterfaceCost`) are intentionally conservative: macOS `en*` names cannot be reliably separated into Wi-Fi vs. Ethernet by name alone and report `InterfaceKind::Other`.
- `InterfaceWatcher` polls snapshots on a background task and aborts cleanly when dropped.

---

## 4. `StreamIntent` & `SchedulerPolicy`

On `MultipathSession`, every locally opened stream declares a `StreamIntent`:

- `StreamIntent::Interactive` — Pins to the lowest-RTT usable path (`StreamAffinity::Sticky`).
- `StreamIntent::Bulk` — Aggregates across healthy paths whose smoothed RTT is within `fastest_srtt * max_asymmetry_ratio` and whose loss rate is below `max_aggregate_loss_rate`; otherwise pins to the fastest path to avoid head-of-line stalls.
- `StreamIntent::Redundant` — Replicates small framed payloads via `send_redundant` / `recv_redundant` across up to `redundant_replicas` distinct paths. Incoming replica streams are drained concurrently (bounded to 64 readers) to prevent RFC 9000 §2.1 head-of-line blocking when one path blackholes.
- `StreamIntent::Background` — Avoids `PathCost::Metered` paths whenever any unmetered/unknown usable path exists. With `strict_metered_guard: true`, returns `PathDirective::Defer` (`HodionError::NoPermittedPathForIntent`) if only metered paths are available.

Built-in `SchedulerPolicy` variants:
- `SchedulerPolicy::IntentAware(IntentSchedulerConfig)` *(default)*
- `SchedulerPolicy::PrimaryBackup`
- `SchedulerPolicy::MinRtt`
- `SchedulerPolicy::Redundant { max_replicas }`

To override per session: `session.set_scheduler(SchedulerPolicy::MinRtt);`.

---

## 5. Two-Tier Continuity: Live Migration vs. Outage Recovery

HODION explicitly separates two continuity tiers on single-path `Node` / `Session`:

1. **Tier 1 — Live path migration (`migrate_session_to_socket` / `migrate_session_to_interface`):**
   Rebinds the `quinn` endpoint to a fresh UDP socket/interface and emits `SessionEvent::PathMigrated`. Existing open bidirectional streams remain intact via RFC 9000 `PATH_CHALLENGE` / `PATH_RESPONSE`.
2. **Tier 2 — Authenticated outage recovery (`connect_peer_with_recovery`):**
   When all paths suffer a total outage (`IdleTimeout` or `TransportError`), the logical session transitions `Active -> Recovering -> Active` using capped exponential backoff from `RecoveryPolicy`. The `SessionId` and pinned remote `PeerId` are preserved, and `SessionEvent::Recovered` is emitted. Streams bound to the dead underlying transport fail explicitly and must be reopened by the application. Explicit local or remote closes **never** trigger recovery.

---

## 6. Configuration & Environment Overrides

`NodeConfig` centralizes validated runtime bounds shared by `NodeBuilder::from_config` and `MultipathNodeBuilder::from_config`.

Supported `HODION_*` environment variables read by `NodeConfig::from_env()`:

| Variable | Format | Description |
| :--- | :--- | :--- |
| `HODION_BIND_ADDR` | `SocketAddr` (e.g. `127.0.0.1:4433`) | Local UDP bind address |
| `HODION_IDLE_TIMEOUT_MS` | `u64` (`> 0`) | Sets both `quic.max_idle_timeout` and `multipath.max_idle_timeout` (clears `keep_alive_interval` if it would be `>=` timeout) |
| `HODION_MAX_PATHS` | `u32` (`>= 1`) | Sets `multipath.max_concurrent_paths` |
| `HODION_STRICT_METERED_GUARD` | `true` / `false` / `1` / `0` | Sets `strict_metered_guard` when using `SchedulerPolicy::IntentAware` |

`NodeConfig::validate()` enforces:
- `max_idle_timeout > 0` for both `quic` and `multipath`
- `keep_alive_interval < max_idle_timeout` when set
- `max_concurrent_bidi_streams >= 1` for both backends
- `multipath.max_concurrent_paths >= 1`
- `endpoint_filter.max_candidates_per_peer >= 1`

---

## 7. Structured Observability (`tracing`)

HODION emits structured `tracing` events without embedding secret key material (`Keypair`'s `Debug` output intentionally redacts secret bytes).

Common structured fields to filter or index in your subscriber:
- `session_id` — Opaque logical session ID.
- `peer_id` — Truncated 16-char lowercase hex prefix (`peer_id.short_hex()`).
- `path_id` — Session-scoped path identifier.
- `from` / `to` — Explicit `SessionState` transitions.
- `intent` / `directive` — Per-stream `StreamIntent` and scheduler `PathDirective`.
- `interface` / `local_addr` / `remote_addr` — Socket binding and migration metadata.

Example subscriber setup:

```rust
tracing_subscriber::fmt()
    .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
    .init();
```

Run any bundled example with `RUST_LOG=info` or `RUST_LOG=debug`:

```bash
RUST_LOG=hodion=info cargo run -p hodion --example ping_pong
RUST_LOG=hodion=info cargo run -p hodion --example live_migration
RUST_LOG=hodion=debug cargo run -p hodion --example multipath_intents
RUST_LOG=hodion=info cargo run -p hodion --example autonomous_multipath
```

---

## 8. Autonomous Path Management & `MultipathNode` Parity

`MultipathNode` and `MultipathSession` support the same core lifecycle features as `Node` / `Session`:
- **Locator dialing:** `MultipathNode::connect_peer` and `MultipathNode::connect_peer_with_recovery` (Tier 2 outage recovery preserving `SessionId` and pinned `PeerId`).
- **Datagrams:** `MultipathSession::send_datagram`, `recv_datagram`, and `max_datagram_size`.
- **Live migration:** `MultipathNode::migrate_session_to_socket` and `migrate_session_to_interface`.
- **Autonomous path management:** `MultipathNode::connect_managed` (or `MultipathSession::enable_path_manager`) runs a non-owning (`Weak`) background task driven by the sans-I/O `plan_multipath_actions` planner. It:
  - Opens missing locator candidates up to `PathManagerConfig::max_managed_paths`.
  - Sends rate-limited `ping_path` probes on idle/degraded/suspect paths and suppresses probes on healthy traffic-carrying paths.
  - Tracks real probe successes and failures (`udp_rx_datagrams` progress) so silent blackholed paths transition `Active -> Suspect -> Failed` and are abandoned cleanly (`PATH_ABANDON`, emitting `SessionEvent::PathClosed`) while another usable path remains.
  - Exits automatically when the session closes or all caller handles are dropped.
- **Single-path health monitoring:** `Session::enable_health_monitor` runs the equivalent non-owning background loop calling `evaluate_health` and emitting `SessionEvent::PathStateChanged`.

```rust
use std::sync::Arc;
use hodion::{
    EndpointFilterPolicy, MultipathNode, PathManagerConfig, PeerId, RecoveryPolicy,
    StaticPeerLocator,
};

# async fn example(
#     client: &MultipathNode,
#     peer_id: PeerId,
#     locator: Arc<StaticPeerLocator>,
# ) -> Result<(), hodion::HodionError> {
let session = client
    .connect_managed(
        peer_id,
        locator,
        EndpointFilterPolicy::lan_and_direct(),
        RecoveryPolicy::default(),
        PathManagerConfig::default(),
    )
    .await?;
# session.close("done");
# Ok(())
# }
```

Try the end-to-end simulated example:

```bash
RUST_LOG=hodion=info cargo run -p hodion --example autonomous_multipath
```

---

## 9. LAN Discovery & NAT Traversal (`LanPeerLocator`, STUN, Hole Punching)

- **macOS native NIC & metered detection:** `discover_interfaces()` enriches macOS interfaces using `networksetup -listallhardwareports` and `ifconfig -a` so `en*` reports real `Wifi`/`Ethernet`/`Usb` kinds, `expensive`/`constrained`/hotspot links map to `InterfaceCost::Metered` (forwarded to `PathCost::Metered` via `MultipathNodeBuilder::bind_interface`), and `status: inactive` maps to `InterfaceOperationalState::Down`.
- **Signed LAN multicast discovery (`LanPeerLocator`):** Announces and verifies 119-byte Ed25519-signed `LanBeacon` datagrams over link-local IPv4 multicast (`239.255.72.79:47901`). Forged or stale beacons are discarded, and background tasks exit automatically on `.stop()` or `Drop`.
- **RFC 5389 STUN & NAT classification:** `discover_reflexive_addr` and `probe_nat_mapping` query one or two STUN servers (`spawn_local_stun_server` is included for local/self-hosted use) and classify `Direct`, `EndpointIndependent`, `AddressOrPortDependent`, or `Unknown`.
- **Signed UDP hole punching:** `punch_udp_hole` exchanges Ed25519-signed 140-byte `PunchProbe` packets over a `tokio::net::UdpSocket`. Hand the punched socket straight into `NodeBuilder::udp_socket(sock.into_std()?)` or `MultipathNodeBuilder::udp_socket(sock.into_std()?)` to preserve the NAT mapping for the QUIC handshake.
- **Encrypted UDP relay fallback (`RelayServer` / `RelayClient`):** For symmetric NATs (`NatMappingBehavior::AddressOrPortDependent`) or strict firewalls where direct hole punching cannot connect, run `RelayServer` on a reachable host and bridge peers via `RelayClient::connect`. Pass `client_relay.tunnel_addr_for(remote_peer).await?` to `connect`, `StaticPeerLocator`, or `PathManager` — peers still authenticate mutually via TLS 1.3 end-to-end, so the relay only forwards opaque encrypted packets and enforces signed registration, sender-address spoof checks, and per-peer rate limits.
- **Live allow-list rotation (`DynamicAuthPolicy`):** Call `node.auth_policy().allow_peer(peer_id)`, `revoke_peer(&peer_id)`, or `replace(policy)` on a running `Node` or `MultipathNode` to update incoming TLS 1.3 authorization immediately without restarting.
- **Pluggable `KeyStore`:** Use `FileKeyStore` (`0o600` hex file) or `MacosKeychainStore` (safe `/usr/bin/security` generic-password storage on macOS) behind the `KeyStore` trait.

```bash
cargo run -p hodion --example lan_discovery_and_nat
cargo run -p hodion --example relay_and_live_auth
```
