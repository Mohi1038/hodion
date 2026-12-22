//! **HODION** — an identity-addressed, multi-path device-to-device
//! communication layer for Rust.
//!
//! # Maturity
//!
//! **Release: `v0.1.0` (Phases 0–6 — Developer Preview; not yet Production-ready).**
//!
//! - **Implemented, Tested & Benchmarked:**
//!   - Ed25519 [`Keypair`], [`PeerId`], [`PeerAuthPolicy`], strict signature
//!     verification, and mutual TLS 1.3 authentication via RFC 7250 Raw Public
//!     Keys (0-RTT disabled) shared across both `quinn` and `noq` backends.
//!   - Validated [`NodeConfig`] (`from_env`, `validate`) and owner-only
//!     (`0o600` on Unix) keypair persistence ([`load_or_generate_keypair`]).
//!   - Explicit [`SessionState`] and [`PathState`] FSMs, [`SessionEvent`],
//!     [`CloseReason`], [`RecoveryPolicy`], and deterministic failover selection.
//!   - Single-path [`Node`] / [`Session`] (`quinn`) with live RFC 9000 socket
//!     rebind migration and automatic authenticated outage recovery.
//!   - Concurrent Multipath QUIC [`MultipathNode`] / [`MultipathSession`]
//!     (`noq`, `draft-ietf-quic-multipath`) with per-path counters,
//!     [`StreamIntent`] scheduling ([`SchedulerPolicy`]), metered-cost guards,
//!     asymmetric head-of-line gating, and bounded redundant deduplication.
//!   - OS interface discovery ([`discover_interfaces`]), dynamic
//!     [`InterfaceWatcher`], and per-NIC UDP binding ([`bind_udp_to_interface`]).
//!   - Deterministic loopback UDP impairment proxy ([`sim`]) for testing.
//! - **Pre-`1.0` Gates Still Pending:** Physical multi-NIC roaming hardware
//!   validation, executing `scripts/netns_lab.sh` on Linux/CI, continuous
//!   `cargo-fuzz` runs, and an independent third-party cryptographic audit.
//!
//! # Quickstart
//!
//! ```no_run
//! use hodion::{NodeBuilder, NodeConfig};
//!
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let config = NodeConfig::default();
//! config.validate()?;
//!
//! let node = NodeBuilder::from_config(&config)?.build()?;
//!
//! println!(
//!     "listening as {} on {}",
//!     node.local_peer_id().short_hex(),
//!     node.local_addr()?
//! );
//! node.close();
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]

mod config;
mod error;
mod keystore;
mod lan_discovery;
mod locator;
mod multipath;
mod nat;
mod node;
mod path_manager;
mod relay;
mod session;
mod stream;

pub use config::{
    ConfigError, NodeConfig, load_keypair_file, load_or_generate_keypair, save_keypair_file,
};
pub use error::HodionError;
pub use hodion_core::{
    AdaptiveHedgedConfig, AdaptiveHedgedScheduler, AdaptiveSchedulerStats, CandidateEndpoint,
    CloseReason, DEFAULT_DEDUP_WINDOW, DEFAULT_LAN_DISCOVERY_PORT, DEFAULT_LAN_MULTICAST_ADDR,
    DEFAULT_MAX_PATHS_PER_SESSION, DynamicAuthPolicy, EndpointFilterPolicy, EndpointSource,
    EstimatedPathMetrics, FailoverConfig, FailoverDecision, IdentityError, IntentSchedulerConfig,
    InvalidStateTransition, Keypair, LAN_BEACON_LEN, LanBeacon, LanBeaconError, MAX_RELAY_PAYLOAD,
    ManagedPathInfo, MultipathScheduler, MultipathStatusHint, NatMappingBehavior,
    ObservedPathMetrics, PUNCH_PROBE_LEN, PathAction, PathCost, PathDirective, PathEndpoint,
    PathHealthConfig, PathId, PathManagerConfig, PathRecord, PathRegistry, PathRegistryError,
    PathSnapshot, PathState, PeerAuthPolicy, PeerId, PeerIdParseError, ProbeBudget, ProbePolicy,
    PunchProbe, PunchProbeError, REDUNDANT_FRAME_HEADER_LEN, REDUNDANT_FRAME_MAGIC,
    REDUNDANT_FRAME_VERSION, RELAY_ACK_LEN, RELAY_FORWARD_HEADER_LEN, RELAY_MAGIC,
    RELAY_REGISTER_LEN, RecoveryPolicy, RedundantDeduplicator, RelayFrame, RelayFrameError,
    ReplayCache, ReplayVerdict, STUN_HEADER_LEN, STUN_MAGIC_COOKIE, SchedulerPolicy, SessionEvent,
    SessionId, SessionState, StaticPeerLocator, StreamIntent, StunError, StunTransactionId,
    TransportCapabilities, classify_nat_mapping, decode_binding_request, decode_binding_response,
    decode_redundant_frame, decode_relay_frame, encode_binding_request, encode_binding_response,
    encode_redundant_frame, encode_relay_ack, encode_relay_forward, encode_relay_register,
    evaluate_path_health, next_probe_delay, plan_multipath_actions, select_failover_action,
};
pub use hodion_net::{
    InterfaceCost, InterfaceEvent, InterfaceKind, InterfaceOperationalState, InterfaceWatcher,
    NetError, NetworkInterface, bind_lan_multicast_socket, bind_udp_to_interface, diff_snapshots,
    discover_interfaces,
};
pub use hodion_transport::{
    MultipathAffinity, MultipathConfig, MultipathPathStats, MultipathPathStatus, QuicConfig,
    TransportKind, sim,
};
pub use keystore::{FileKeyStore, KeyStore, MacosKeychainStore};
pub use lan_discovery::{LanDiscoveryConfig, LanPeerLocator};
pub use locator::PeerLocator;
pub use multipath::{
    MultipathBidiStream, MultipathNode, MultipathNodeBuilder, MultipathSession,
    interface_cost_to_path_cost,
};
pub use nat::{
    HolePunchConfig, NatProbeResult, discover_reflexive_addr, probe_nat_mapping, punch_udp_hole,
    spawn_local_stun_server,
};
pub use node::{Node, NodeBuilder};
pub use relay::{RelayClient, RelayClientConfig, RelayServer, RelayServerConfig, RelayServerStats};
pub use session::Session;
pub use stream::{BidiStream, RecvStream, SendStream};
