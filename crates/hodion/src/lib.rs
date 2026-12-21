//! **HODION** — an identity-addressed, multi-path device-to-device
//! communication layer for Rust.
//!
//! # Maturity
//!
//! **Current Milestone: Phase 4 (Concurrent Multipath & Intent-Driven Scheduling).**
//!
//! - **Implemented & Tested (Phase 0–4):**
//!   - Ed25519 [`Keypair`], [`PeerId`], [`PeerAuthPolicy`], strict signature
//!     verification, and mutual TLS 1.3 authentication via RFC 7250 Raw Public
//!     Keys (0-RTT disabled) shared across both `quinn` and `noq` backends.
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
//! - **Planned (Phases 5–6):** Reproducible `netns`/`tc netem` & Criterion
//!   benchmark suite, fuzzing, and stabilized v0.x public release.

#![forbid(unsafe_code)]

mod config;
mod error;
mod locator;
mod multipath;
mod node;
mod session;
mod stream;

pub use config::{
    ConfigError, NodeConfig, load_keypair_file, load_or_generate_keypair, save_keypair_file,
};
pub use error::HodionError;
pub use hodion_core::{
    CandidateEndpoint, CloseReason, DEFAULT_DEDUP_WINDOW, DEFAULT_MAX_PATHS_PER_SESSION,
    EndpointFilterPolicy, EndpointSource, EstimatedPathMetrics, FailoverConfig, FailoverDecision,
    IdentityError, IntentSchedulerConfig, InvalidStateTransition, Keypair, MultipathScheduler,
    ObservedPathMetrics, PathCost, PathDirective, PathEndpoint, PathHealthConfig, PathId,
    PathRecord, PathRegistry, PathRegistryError, PathSnapshot, PathState, PeerAuthPolicy, PeerId,
    PeerIdParseError, ProbeBudget, ProbePolicy, RecoveryPolicy, RedundantDeduplicator,
    SchedulerPolicy, SessionEvent, SessionId, SessionState, StaticPeerLocator, StreamIntent,
    TransportCapabilities, evaluate_path_health, next_probe_delay, select_failover_action,
};
pub use hodion_net::{
    InterfaceCost, InterfaceEvent, InterfaceKind, InterfaceOperationalState, InterfaceWatcher,
    NetError, NetworkInterface, bind_udp_to_interface, diff_snapshots, discover_interfaces,
};
pub use hodion_transport::{
    MultipathAffinity, MultipathConfig, MultipathPathStats, MultipathPathStatus, QuicConfig,
    TransportKind, sim,
};
pub use locator::PeerLocator;
pub use multipath::{MultipathBidiStream, MultipathNode, MultipathNodeBuilder, MultipathSession};
pub use node::{Node, NodeBuilder};
pub use session::Session;
pub use stream::{BidiStream, RecvStream, SendStream};
