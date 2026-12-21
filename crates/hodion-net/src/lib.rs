//! OS network interface discovery, dynamic change monitoring, and
//! per-interface UDP socket binding for HODION.
//!
//! # Maturity
//!
//! **Status: Phase 2 (in progress).**
//! - **Implemented & Tested:** [`NetworkInterface`], [`InterfaceEvent`],
//!   [`discover_interfaces`], and deterministic [`diff_snapshots`].

#![forbid(unsafe_code)]

mod error;
mod interface;

pub use error::NetError;
pub use interface::{
    InterfaceCost, InterfaceEvent, InterfaceKind, InterfaceOperationalState, NetworkInterface,
    diff_snapshots, discover_interfaces,
};
