//! Pure, sans-I/O foundational types, Ed25519 identity primitives, and
//! explicit state machines for HODION.
//!
//! # Maturity
//!
//! **Implemented, Tested & Benchmarked (Phases 0–5):**
//! - [`PeerId`], [`PeerIdParseError`], [`Keypair`], [`IdentityError`], and
//!   [`PeerAuthPolicy`]
//! - [`SessionId`], [`SessionState`], [`CloseReason`], and [`SessionEvent`]
//! - [`PathId`], [`PathState`], [`PathRegistry`], [`ObservedPathMetrics`],
//!   [`EstimatedPathMetrics`], and [`evaluate_path_health`]
//! - [`ProbePolicy`], [`ProbeBudget`], [`RecoveryPolicy`], and
//!   [`select_failover_action`]
//! - [`StreamIntent`], [`SchedulerPolicy`], [`MultipathScheduler`], and
//!   [`RedundantDeduplicator`]
//! - [`EndpointFilterPolicy`], [`CandidateEndpoint`], and [`StaticPeerLocator`]
//! - [`TransportCapabilities`] and [`InvalidStateTransition`]
//!
//! This crate intentionally contains no async runtime and no OS networking
//! calls. It is designed to remain deterministic and fast to test on any
//! platform.
//!
//! # Quick Example
//!
//! ```
//! use core::time::Duration;
//! use hodion_core::{
//!     EstimatedPathMetrics, Keypair, MultipathScheduler, ObservedPathMetrics, PathCost,
//!     PathDirective, PathId, PathSnapshot, PathState, SchedulerPolicy, SessionState, StreamIntent,
//! };
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! // Identity signing and strict verification.
//! let keypair = Keypair::generate()?;
//! let payload = b"hodion control message";
//! let sig = keypair.sign(payload);
//! keypair.peer_id().verify(payload, &sig)?;
//!
//! // Explicit logical session FSM.
//! let mut state = SessionState::Idle;
//! state.transition(SessionState::Connecting)?;
//! state.transition(SessionState::Active)?;
//! assert_eq!(state, SessionState::Active);
//!
//! // Deterministic intent-driven scheduling without I/O.
//! let fast_obs = ObservedPathMetrics {
//!     srtt: Some(Duration::from_millis(12)),
//!     cwnd: 65_536,
//!     ..ObservedPathMetrics::default()
//! };
//! let slow_obs = ObservedPathMetrics {
//!     srtt: Some(Duration::from_millis(80)),
//!     cwnd: 65_536,
//!     ..ObservedPathMetrics::default()
//! };
//! let paths = [
//!     PathSnapshot {
//!         id: PathId::new(0),
//!         state: PathState::Active,
//!         cost: PathCost::Unmetered,
//!         estimated: EstimatedPathMetrics::derive(&slow_obs, 0, 0),
//!         observed: slow_obs,
//!     },
//!     PathSnapshot {
//!         id: PathId::new(1),
//!         state: PathState::Active,
//!         cost: PathCost::Unmetered,
//!         estimated: EstimatedPathMetrics::derive(&fast_obs, 0, 0),
//!         observed: fast_obs,
//!     },
//! ];
//! let directive = SchedulerPolicy::default().schedule(&paths, StreamIntent::Interactive);
//! assert_eq!(directive, PathDirective::Pin(PathId::new(1)));
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]

mod adaptive_scheduler;
mod capability;
mod dedup;
mod discovery;
mod error;
mod failover;
mod identity;
mod intent;
mod locator;
mod metrics;
mod nat;
mod path;
mod path_manager;
mod probe;
mod recovery;
mod relay;
mod replay;
mod scheduler;
mod session;

pub use adaptive_scheduler::{
    AdaptiveHedgedConfig, AdaptiveHedgedScheduler, AdaptiveSchedulerStats,
};
pub use capability::TransportCapabilities;
pub use dedup::{
    DEFAULT_DEDUP_WINDOW, REDUNDANT_FRAME_HEADER_LEN, REDUNDANT_FRAME_MAGIC,
    REDUNDANT_FRAME_VERSION, RedundantDeduplicator, decode_redundant_frame, encode_redundant_frame,
};
pub use discovery::{
    DEFAULT_LAN_DISCOVERY_PORT, DEFAULT_LAN_MULTICAST_ADDR, LAN_BEACON_LEN, LanBeacon,
    LanBeaconError,
};
pub use error::InvalidStateTransition;
pub use failover::{FailoverConfig, FailoverDecision, select_failover_action};
pub use identity::{
    DynamicAuthPolicy, IdentityError, Keypair, PeerAuthPolicy, PeerId, PeerIdParseError,
};
pub use intent::StreamIntent;
pub use locator::{CandidateEndpoint, EndpointFilterPolicy, EndpointSource, StaticPeerLocator};
pub use metrics::{
    EstimatedPathMetrics, ObservedPathMetrics, PathHealthConfig, evaluate_path_health,
};
pub use nat::{
    NatMappingBehavior, PUNCH_PROBE_LEN, PunchProbe, PunchProbeError, STUN_HEADER_LEN,
    STUN_MAGIC_COOKIE, StunError, StunTransactionId, classify_nat_mapping, decode_binding_request,
    decode_binding_response, encode_binding_request, encode_binding_response,
};
pub use path::{
    DEFAULT_MAX_PATHS_PER_SESSION, PathEndpoint, PathId, PathRecord, PathRegistry,
    PathRegistryError, PathState,
};
pub use path_manager::{
    ManagedPathInfo, MultipathStatusHint, PathAction, PathManagerConfig, plan_multipath_actions,
};
pub use probe::{ProbeBudget, ProbePolicy, next_probe_delay};
pub use recovery::RecoveryPolicy;
pub use relay::{
    MAX_RELAY_PAYLOAD, RELAY_ACK_LEN, RELAY_FORWARD_HEADER_LEN, RELAY_MAGIC, RELAY_REGISTER_LEN,
    RelayFrame, RelayFrameError, decode_relay_frame, encode_relay_ack, encode_relay_forward,
    encode_relay_register,
};
pub use replay::{ReplayCache, ReplayVerdict};
pub use scheduler::{
    IntentSchedulerConfig, MultipathScheduler, PathCost, PathDirective, PathSnapshot,
    SchedulerPolicy,
};
pub use session::{CloseReason, SessionEvent, SessionId, SessionState};
