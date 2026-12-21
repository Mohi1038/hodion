//! OS network interface discovery, dynamic change monitoring, and
//! per-interface UDP socket binding for HODION.
//!
//! # Maturity
//!
//! **Status: Phase 2 (Implemented & Tested).**
//! - **Implemented & Tested:** [`NetworkInterface`], [`InterfaceEvent`],
//!   [`discover_interfaces`], deterministic [`diff_snapshots`],
//!   [`InterfaceWatcher`], and [`bind_udp_to_interface`].

#![forbid(unsafe_code)]

mod error;
mod interface;
mod socket;
mod watcher;

pub use error::NetError;
pub use interface::{
    InterfaceCost, InterfaceEvent, InterfaceKind, InterfaceOperationalState, NetworkInterface,
    diff_snapshots, discover_interfaces,
};
pub use socket::bind_udp_to_interface;
pub use watcher::InterfaceWatcher;
