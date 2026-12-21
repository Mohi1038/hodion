//! OS network interface discovery, dynamic change monitoring, and
//! per-interface UDP socket binding for HODION.
//!
//! # Maturity
//!
//! **Implemented & Tested (Phases 2–6; verified on macOS `aarch64`, Linux/Windows API-targeted):**
//! - [`NetworkInterface`], [`InterfaceEvent`], [`discover_interfaces`],
//!   deterministic [`diff_snapshots`], [`InterfaceWatcher`], and
//!   [`bind_udp_to_interface`].
//!
//! # Quick Example
//!
//! ```
//! use hodion_net::{diff_snapshots, discover_interfaces};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let before = discover_interfaces()?;
//! assert!(!before.is_empty());
//! let events = diff_snapshots(&before, &before);
//! assert!(events.is_empty());
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]

mod error;
mod interface;
mod macos;
mod multicast;
mod socket;
mod watcher;

pub use error::NetError;
pub use interface::{
    InterfaceCost, InterfaceEvent, InterfaceKind, InterfaceOperationalState, NetworkInterface,
    diff_snapshots, discover_interfaces,
};
pub use multicast::bind_lan_multicast_socket;
pub use socket::bind_udp_to_interface;
pub use watcher::InterfaceWatcher;
