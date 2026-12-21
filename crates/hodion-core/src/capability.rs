//! Transport capability descriptor types.

/// Explicit guarantees supported by an underlying transport backend.
///
/// HODION never pretends that every transport supports identical migration or
/// multipath semantics. Every backend reports its exact capabilities using
/// this struct so higher layers (session recovery and scheduling) can enforce
/// honest behavior.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
#[allow(clippy::struct_excessive_bools)]
pub struct TransportCapabilities {
    /// True if a single logical transport connection can transmit over
    /// multiple 4-tuples simultaneously with per-path congestion control.
    pub concurrent_multipath: bool,
    /// True if an active connection can migrate sequentially from one path
    /// (4-tuple) to another without rebuilding transport state.
    pub single_path_migration: bool,
    /// True if the transport supports unreliable, unordered datagrams
    /// alongside reliable ordered streams.
    pub datagrams: bool,
    /// True if path transitions require opening a new transport connection
    /// and performing session-level resumption rather than migrating in place.
    pub reconnect_only: bool,
}
