//! Platform-independent network interface descriptor types for HODION.
//!
//! # Maturity
//!
//! **Status: Planned (Phase 2).**
//!
//! In Phase 0, this crate contains only passive descriptor enums representing
//! OS interface classification and state. Platform-specific interface
//! enumeration, dynamic link-change watchers, and per-interface socket binding
//! (`IP_BOUND_IF` on macOS, `SO_BINDTODEVICE` + policy routing on Linux, and
//! `IP_UNICAST_IF` on Windows) are intentionally **not implemented yet** and
//! will be introduced in Phase 2.

#![forbid(unsafe_code)]

/// Coarse classification of a local network interface.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
pub enum InterfaceKind {
    /// Wired IEEE 802.3 Ethernet interface.
    Ethernet,
    /// Wireless IEEE 802.11 (Wi-Fi) interface.
    Wifi,
    /// Cellular modem interface (e.g., 4G LTE / 5G NR).
    Cellular,
    /// USB networking tether or point-to-point USB link.
    Usb,
    /// Loopback interface (typically excluded from remote peer paths).
    Loopback,
    /// Any other IP-capable interface not classified above.
    Other,
}

/// Monetary or quota cost hint associated with a local network interface.
///
/// The multipath scheduler (Phase 4) uses this policy signal to keep
/// `StreamIntent::Background` traffic off metered links when suitable
/// unmetered alternatives are available.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
pub enum InterfaceCost {
    /// No per-byte usage restriction reported by the OS or operator policy.
    Unmetered,
    /// Usage-limited or billed link (e.g., cellular tether).
    Metered,
    /// Cost characteristics could not be determined.
    Unknown,
}

/// Operational link state reported for a local network interface.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
pub enum InterfaceOperationalState {
    /// Interface is administratively enabled and has link carrier.
    Up,
    /// Interface is disabled or lacks link carrier.
    Down,
    /// Operational state could not be determined on this platform.
    Unknown,
}
