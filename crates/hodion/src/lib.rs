//! **HODION** — an identity-addressed, multi-path device-to-device
//! communication layer for Rust.
//!
//! # Maturity
//!
//! **Current Milestone: Phase 2 (Multi-Interface Network Awareness & Telemetry).**
//!
//! - **Implemented & Tested (Phase 0–2):**
//!   - Ed25519 [`Keypair`], [`PeerId`], [`PeerAuthPolicy`], strict signature
//!     verification, and mutual authentication directly inside QUIC TLS 1.3
//!     via RFC 7250 Raw Public Keys (0-RTT disabled).
//!   - Explicit [`SessionState`] and [`PathState`] FSMs, [`SessionEvent`], and
//!     [`CloseReason`].
//!   - [`Node`], [`NodeBuilder`] (including [`NodeBuilder::bind_interface`]),
//!     [`Session`], [`BidiStream`], [`SendStream`], [`RecvStream`], and
//!     unreliable datagrams backed by single-path `quinn`.
//!   - Path telemetry & health evaluation ([`ObservedPathMetrics`],
//!     [`EstimatedPathMetrics`], [`PathHealthConfig`], [`PathRegistry`]),
//!     rate-limited probing & 3× anti-amplification ([`ProbePolicy`],
//!     [`ProbeBudget`]), untrusted endpoint filtering
//!     ([`EndpointFilterPolicy`]), and pluggable [`PeerLocator`].
//!   - OS interface discovery ([`discover_interfaces`]), dynamic
//!     [`InterfaceWatcher`], and per-NIC UDP binding ([`bind_udp_to_interface`]).
//!   - Deterministic loopback UDP impairment proxy ([`sim`]) for testing.
//! - **Planned (Phases 3–4):** Automated path failure migration, session
//!   recovery across real interface transitions, `noq` Multipath QUIC backend
//!   integration (`ADR-0005`), and intent-driven multipath scheduling.

#![forbid(unsafe_code)]

mod error;
mod locator;
mod node;
mod session;
mod stream;

pub use error::HodionError;
pub use hodion_core::{
    CandidateEndpoint, CloseReason, DEFAULT_MAX_PATHS_PER_SESSION, EndpointFilterPolicy,
    EndpointSource, EstimatedPathMetrics, FailoverConfig, FailoverDecision, IdentityError,
    InvalidStateTransition, Keypair, ObservedPathMetrics, PathEndpoint, PathHealthConfig, PathId,
    PathRecord, PathRegistry, PathRegistryError, PathState, PeerAuthPolicy, PeerId,
    PeerIdParseError, ProbeBudget, ProbePolicy, RecoveryPolicy, SessionEvent, SessionId,
    SessionState, StaticPeerLocator, StreamIntent, TransportCapabilities, evaluate_path_health,
    next_probe_delay, select_failover_action,
};
pub use hodion_net::{
    InterfaceCost, InterfaceEvent, InterfaceKind, InterfaceOperationalState, InterfaceWatcher,
    NetError, NetworkInterface, bind_udp_to_interface, diff_snapshots, discover_interfaces,
};
pub use hodion_transport::{QuicConfig, TransportKind, sim};
pub use locator::PeerLocator;
pub use node::{Node, NodeBuilder};
pub use session::Session;
pub use stream::{BidiStream, RecvStream, SendStream};
