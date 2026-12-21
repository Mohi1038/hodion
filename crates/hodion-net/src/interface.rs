//! Network interface descriptors, OS enumeration, and snapshot diffing.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use crate::error::NetError;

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

/// Snapshot of a discovered local OS network interface.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct NetworkInterface {
    /// OS interface name (e.g., `lo0`, `en0`, `eth0`, `wlan0`).
    pub name: String,
    /// OS interface index when reported by the platform (required for
    /// `IP_BOUND_IF` on Apple platforms and `IP_UNICAST_IF` on Windows).
    pub index: Option<u32>,
    /// Assigned IP addresses sorted deterministically.
    pub addrs: Vec<IpAddr>,
    /// Best-effort interface classification.
    pub kind: InterfaceKind,
    /// Cost hint inferred from interface classification.
    pub cost: InterfaceCost,
    /// Operational link state (`Up` when addresses are present via `if-addrs`,
    /// or updated by platform-specific monitors).
    pub state: InterfaceOperationalState,
}

/// Dynamic change detected between two [`NetworkInterface`] snapshots.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum InterfaceEvent {
    /// A new interface appeared.
    Added(NetworkInterface),
    /// A previously observed interface disappeared.
    Removed {
        /// Name of the removed interface.
        name: String,
    },
    /// One or more IP addresses were added to or removed from an interface.
    AddressesChanged {
        /// Interface name.
        name: String,
        /// Newly assigned IP addresses.
        added: Vec<IpAddr>,
        /// IP addresses that are no longer present.
        removed: Vec<IpAddr>,
    },
    /// The interface operational state changed.
    StateChanged {
        /// Interface name.
        name: String,
        /// Previous operational state.
        from: InterfaceOperationalState,
        /// New operational state.
        to: InterfaceOperationalState,
    },
}

/// Enumerates local IP-capable network interfaces using `if-addrs`.
///
/// Classification uses a conservative, honest name/loopback heuristic:
/// - `lo*` or loopback addresses → [`InterfaceKind::Loopback`]
/// - `pdp_ip*`, `wwan*`, `wwp*` → [`InterfaceKind::Cellular`]
/// - `wlan*`, `wlp*` → [`InterfaceKind::Wifi`]
/// - `eth*`, `enp*`, `eno*` → [`InterfaceKind::Ethernet`]
/// - `usb*` → [`InterfaceKind::Usb`]
/// - All others (including macOS `en*`, which cannot be reliably separated
///   into Wi-Fi vs. Ethernet by name alone) → [`InterfaceKind::Other`]
///
/// # Errors
///
/// Returns [`NetError::Discovery`] if querying OS interfaces fails.
pub fn discover_interfaces() -> Result<Vec<NetworkInterface>, NetError> {
    let raw = if_addrs::get_if_addrs().map_err(NetError::Discovery)?;
    let mut grouped: BTreeMap<String, (Option<u32>, bool, BTreeSet<IpAddr>)> = BTreeMap::new();

    for iface in raw {
        let is_loopback = iface.is_loopback();
        let ip = iface.ip();
        let index = iface.index;
        let entry = grouped
            .entry(iface.name)
            .or_insert_with(|| (index, is_loopback, BTreeSet::new()));
        if entry.0.is_none() {
            entry.0 = index;
        }
        entry.1 |= is_loopback;
        entry.2.insert(ip);
    }

    #[cfg(target_os = "macos")]
    let macos_ports = crate::macos::query_macos_hardware_ports();
    #[cfg(target_os = "macos")]
    let macos_ifconfig = crate::macos::query_macos_ifconfig();

    let interfaces = grouped
        .into_iter()
        .map(|(name, (index, is_loopback, addrs))| {
            let base_kind = classify_interface(&name, is_loopback);
            let base_cost = default_cost(base_kind);
            let base_state = InterfaceOperationalState::Up;

            #[cfg(target_os = "macos")]
            let (kind, cost, state) = if base_kind == InterfaceKind::Loopback {
                (base_kind, base_cost, base_state)
            } else {
                let port_info = macos_ports.get(&name).copied();
                let ifcfg_info = macos_ifconfig.get(&name).copied();
                let kind = port_info
                    .filter(|p| p.kind != InterfaceKind::Other)
                    .map_or(base_kind, |p| p.kind);
                let is_metered = kind == InterfaceKind::Cellular
                    || port_info.is_some_and(|p| p.likely_metered)
                    || ifcfg_info.is_some_and(|i| i.expensive || i.constrained);
                let cost = if is_metered {
                    InterfaceCost::Metered
                } else {
                    default_cost(kind)
                };
                let state = if ifcfg_info.and_then(|i| i.active) == Some(false) {
                    InterfaceOperationalState::Down
                } else {
                    base_state
                };
                (kind, cost, state)
            };

            #[cfg(not(target_os = "macos"))]
            let (kind, cost, state) = (base_kind, base_cost, base_state);

            NetworkInterface {
                name,
                index,
                addrs: addrs.into_iter().collect(),
                kind,
                cost,
                state,
            }
        })
        .collect();

    Ok(interfaces)
}

/// Computes deterministic [`InterfaceEvent`]s transforming `prev` into `next`.
#[must_use]
pub fn diff_snapshots(prev: &[NetworkInterface], next: &[NetworkInterface]) -> Vec<InterfaceEvent> {
    let prev_map: BTreeMap<&str, &NetworkInterface> =
        prev.iter().map(|i| (i.name.as_str(), i)).collect();
    let next_map: BTreeMap<&str, &NetworkInterface> =
        next.iter().map(|i| (i.name.as_str(), i)).collect();

    let mut events = Vec::new();

    for (name, prev_iface) in &prev_map {
        if !next_map.contains_key(name) {
            events.push(InterfaceEvent::Removed {
                name: (*name).to_owned(),
            });
            continue;
        }

        if let Some(next_iface) = next_map.get(name) {
            if prev_iface.state != next_iface.state {
                events.push(InterfaceEvent::StateChanged {
                    name: (*name).to_owned(),
                    from: prev_iface.state,
                    to: next_iface.state,
                });
            }

            let prev_addrs: BTreeSet<IpAddr> = prev_iface.addrs.iter().copied().collect();
            let next_addrs: BTreeSet<IpAddr> = next_iface.addrs.iter().copied().collect();
            let added: Vec<IpAddr> = next_addrs.difference(&prev_addrs).copied().collect();
            let removed: Vec<IpAddr> = prev_addrs.difference(&next_addrs).copied().collect();

            if !added.is_empty() || !removed.is_empty() {
                events.push(InterfaceEvent::AddressesChanged {
                    name: (*name).to_owned(),
                    added,
                    removed,
                });
            }
        }
    }

    for (name, next_iface) in &next_map {
        if !prev_map.contains_key(name) {
            events.push(InterfaceEvent::Added((*next_iface).clone()));
        }
    }

    events
}

fn classify_interface(name: &str, is_loopback: bool) -> InterfaceKind {
    if is_loopback || name.starts_with("lo") {
        InterfaceKind::Loopback
    } else if name.starts_with("pdp_ip") || name.starts_with("wwan") || name.starts_with("wwp") {
        InterfaceKind::Cellular
    } else if name.starts_with("wlan") || name.starts_with("wlp") {
        InterfaceKind::Wifi
    } else if name.starts_with("eth") || name.starts_with("enp") || name.starts_with("eno") {
        InterfaceKind::Ethernet
    } else if name.starts_with("usb") {
        InterfaceKind::Usb
    } else {
        InterfaceKind::Other
    }
}

const fn default_cost(kind: InterfaceKind) -> InterfaceCost {
    match kind {
        InterfaceKind::Cellular => InterfaceCost::Metered,
        InterfaceKind::Ethernet | InterfaceKind::Wifi | InterfaceKind::Loopback => {
            InterfaceCost::Unmetered
        }
        InterfaceKind::Usb | InterfaceKind::Other => InterfaceCost::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use core::str::FromStr;

    use super::*;

    fn ip(s: &str) -> IpAddr {
        match IpAddr::from_str(s) {
            Ok(addr) => addr,
            Err(err) => panic!("invalid test ip {s}: {err}"),
        }
    }

    fn iface(name: &str, addrs: Vec<IpAddr>, state: InterfaceOperationalState) -> NetworkInterface {
        let kind = classify_interface(name, name.starts_with("lo"));
        NetworkInterface {
            name: name.to_owned(),
            index: Some(1),
            addrs,
            kind,
            cost: default_cost(kind),
            state,
        }
    }

    #[test]
    fn discover_interfaces_finds_loopback() {
        let interfaces = match discover_interfaces() {
            Ok(list) => list,
            Err(err) => panic!("discover_interfaces failed: {err}"),
        };
        assert!(!interfaces.is_empty(), "expected at least one interface");
        assert!(
            interfaces
                .iter()
                .any(|i| i.kind == InterfaceKind::Loopback && !i.addrs.is_empty()),
            "expected a loopback interface with at least one address: {interfaces:?}"
        );
    }

    #[test]
    fn classify_interface_uses_honest_heuristics() {
        assert_eq!(classify_interface("lo0", true), InterfaceKind::Loopback);
        assert_eq!(classify_interface("eth0", false), InterfaceKind::Ethernet);
        assert_eq!(classify_interface("wlan0", false), InterfaceKind::Wifi);
        assert_eq!(
            classify_interface("pdp_ip0", false),
            InterfaceKind::Cellular
        );
        assert_eq!(classify_interface("usb0", false), InterfaceKind::Usb);
        // macOS `en0` can be Wi-Fi or Ethernet; must not guess.
        assert_eq!(classify_interface("en0", false), InterfaceKind::Other);
    }

    #[test]
    fn diff_snapshots_reports_add_remove_addr_and_state_changes() {
        let eth_old = iface("eth0", vec![ip("10.0.0.2")], InterfaceOperationalState::Up);
        let eth_new = iface(
            "eth0",
            vec![ip("10.0.0.3")],
            InterfaceOperationalState::Down,
        );
        let old_only = iface(
            "usb0",
            vec![ip("192.168.7.2")],
            InterfaceOperationalState::Up,
        );
        let new_only = iface(
            "wlan0",
            vec![ip("192.168.1.9")],
            InterfaceOperationalState::Up,
        );

        let unchanged = diff_snapshots(
            core::slice::from_ref(&eth_old),
            core::slice::from_ref(&eth_old),
        );
        assert_eq!(unchanged, []);

        let events = diff_snapshots(&[eth_old, old_only], &[eth_new, new_only.clone()]);
        assert_eq!(
            events,
            vec![
                InterfaceEvent::StateChanged {
                    name: String::from("eth0"),
                    from: InterfaceOperationalState::Up,
                    to: InterfaceOperationalState::Down,
                },
                InterfaceEvent::AddressesChanged {
                    name: String::from("eth0"),
                    added: vec![ip("10.0.0.3")],
                    removed: vec![ip("10.0.0.2")],
                },
                InterfaceEvent::Removed {
                    name: String::from("usb0"),
                },
                InterfaceEvent::Added(new_only),
            ]
        );
    }
}
