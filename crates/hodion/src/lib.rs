//! **HODION** — an identity-addressed, multi-path device-to-device
//! communication layer for Rust.
//!
//! # Maturity
//!
//! **Current Milestone: Phase 1 (Authenticated Logical Session, Single Path).**
//!
//! - **Implemented & Tested (Phase 0–1):**
//!   - Ed25519 [`Keypair`], [`PeerId`], [`PeerAuthPolicy`], strict signature
//!     verification, and mutual authentication directly inside QUIC TLS 1.3
//!     via RFC 7250 Raw Public Keys (0-RTT disabled).
//!   - Explicit [`SessionState`] and [`PathState`] FSMs, [`SessionEvent`], and
//!     [`CloseReason`].
//!   - [`Node`], [`NodeBuilder`], [`Session`], [`BidiStream`], [`SendStream`],
//!     [`RecvStream`], and unreliable datagrams backed by single-path `quinn`.
//!   - Structured `tracing` observability keyed by `session_id` and compact
//!     `peer_id`.
//! - **Planned (Phases 2–4):** OS interface discovery & per-NIC socket binding
//!   (`hodion-net`), path telemetry/probing, migration & session recovery,
//!   `noq` vs. `tquic` evaluation, and intent-driven multipath scheduling.
//!
//! In Phase 1, [`StreamIntent`] is recorded for metadata and observability
//! only; multipath scheduling takes effect in Phase 4.

#![forbid(unsafe_code)]

mod error;
mod node;
mod session;
mod stream;

pub use error::HodionError;
pub use hodion_core::{
    CloseReason, IdentityError, InvalidStateTransition, Keypair, PathId, PathState, PeerAuthPolicy,
    PeerId, PeerIdParseError, SessionEvent, SessionId, SessionState, StreamIntent,
    TransportCapabilities,
};
pub use hodion_net::{InterfaceCost, InterfaceKind, InterfaceOperationalState};
pub use hodion_transport::{QuicConfig, TransportKind};
pub use node::{Node, NodeBuilder};
pub use session::Session;
pub use stream::{BidiStream, RecvStream, SendStream};
