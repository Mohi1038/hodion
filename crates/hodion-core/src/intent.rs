//! Application stream delivery intent annotations.

/// Describes the scheduling preference of an application stream or datagram.
///
/// The multipath scheduler (Phase 4) combines this intent with observed path
/// telemetry and interface cost policy (e.g., metered vs. unmetered) to select
/// which validated path(s) carry traffic.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
pub enum StreamIntent {
    /// Latency- and jitter-sensitive control or interactive traffic.
    /// Prefers the lowest-RTT stable path and avoids head-of-line stalls.
    Interactive,
    /// Throughput-oriented data transfer. May aggregate multiple compatible
    /// paths when doing so does not degrade receiver buffering or tail latency.
    Bulk,
    /// Critical small messages or frames that may be duplicated across
    /// distinct active paths to reduce loss and tail latency.
    Redundant,
    /// Deferrable background traffic. Subject to cost policies (for example,
    /// avoiding metered cellular interfaces when unmetered paths exist).
    Background,
}
