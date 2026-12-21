//! Pure, sans-I/O foundational types, Ed25519 identity primitives, and
//! explicit state machines for HODION.
//!
//! # Maturity
//!
//! **Implemented & Tested (Phase 0–1):**
//! - [`PeerId`], [`PeerIdParseError`], [`Keypair`], [`IdentityError`], and
//!   [`PeerAuthPolicy`]
//! - [`SessionId`], [`SessionState`], [`CloseReason`], and [`SessionEvent`]
//! - [`PathId`] and [`PathState`]
//! - [`StreamIntent`]
//! - [`TransportCapabilities`]
//! - [`InvalidStateTransition`]
//!
//! This crate intentionally contains no async runtime and no OS networking
//! calls. It is designed to remain deterministic and fast to test on any
//! platform.

#![forbid(unsafe_code)]

mod capability;
mod dedup;
mod error;
mod failover;
mod identity;
mod intent;
mod locator;
mod metrics;
mod path;
mod probe;
mod recovery;
mod scheduler;
mod session;

pub use capability::TransportCapabilities;
pub use dedup::{DEFAULT_DEDUP_WINDOW, RedundantDeduplicator};
pub use error::InvalidStateTransition;
pub use failover::{FailoverConfig, FailoverDecision, select_failover_action};
pub use identity::{IdentityError, Keypair, PeerAuthPolicy, PeerId, PeerIdParseError};
pub use intent::StreamIntent;
pub use locator::{CandidateEndpoint, EndpointFilterPolicy, EndpointSource, StaticPeerLocator};
pub use metrics::{
    EstimatedPathMetrics, ObservedPathMetrics, PathHealthConfig, evaluate_path_health,
};
pub use path::{
    DEFAULT_MAX_PATHS_PER_SESSION, PathEndpoint, PathId, PathRecord, PathRegistry,
    PathRegistryError, PathState,
};
pub use probe::{ProbeBudget, ProbePolicy, next_probe_delay};
pub use recovery::RecoveryPolicy;
pub use scheduler::{
    IntentSchedulerConfig, MultipathScheduler, PathCost, PathDirective, PathSnapshot,
    SchedulerPolicy,
};
pub use session::{CloseReason, SessionEvent, SessionId, SessionState};
