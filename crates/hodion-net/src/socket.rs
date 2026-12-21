//! Per-interface UDP socket binding using safe `socket2` wrappers.
//!
//! Binding a socket to `0.0.0.0` causes the OS routing table to transmit all
//! packets over the single default gateway even when multiple NICs are up.
//! [`bind_udp_to_interface`] pins outbound/inbound traffic to a specific OS
//! interface:
//! - Apple platforms: `IP_BOUND_IF` / `IPV6_BOUND_IF` via `interface.index`.
//! - Linux & Android: `SO_BINDTODEVICE` via `interface.name` (noting
//!   `CAP_NET_RAW` / kernel version requirements and `rp_filter` interactions).
//! - Other platforms (including Windows, because `socket2 0.6` does not expose
//!   safe `IP_UNICAST_IF` wrappers and this crate enforces
//!   `#![forbid(unsafe_code)]`): returns [`NetError::UnsupportedPlatform`].

use std::net::{SocketAddr, UdpSocket};

use socket2::{Domain, Protocol, Socket, Type};

use crate::error::NetError;
use crate::interface::NetworkInterface;

/// Creates a non-blocking UDP socket pinned to `interface` and bound to
/// `local_addr`.
///
/// # Errors
///
/// Returns:
/// - [`NetError::InterfaceNotFound`] if the required platform interface
///   identifier (such as `index` on macOS/Windows) is missing or zero.
/// - [`NetError::SocketBind`] if socket creation, interface binding, or
///   address binding fails.
/// - [`NetError::UnsupportedPlatform`] on targets without a binding backend.
pub fn bind_udp_to_interface(
    interface: &NetworkInterface,
    local_addr: SocketAddr,
) -> Result<UdpSocket, NetError> {
    let domain = if local_addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)).map_err(|source| {
        NetError::SocketBind {
            interface: interface.name.clone(),
            source,
        }
    })?;
    socket
        .set_nonblocking(true)
        .map_err(|source| NetError::SocketBind {
            interface: interface.name.clone(),
            source,
        })?;

    pin_socket_to_interface(&socket, interface, local_addr)?;

    socket
        .bind(&local_addr.into())
        .map_err(|source| NetError::SocketBind {
            interface: interface.name.clone(),
            source,
        })?;

    Ok(socket.into())
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos",
    target_os = "visionos"
))]
fn pin_socket_to_interface(
    socket: &Socket,
    interface: &NetworkInterface,
    local_addr: SocketAddr,
) -> Result<(), NetError> {
    use core::num::NonZeroU32;

    let index = interface
        .index
        .and_then(NonZeroU32::new)
        .ok_or_else(|| NetError::InterfaceNotFound(interface.name.clone()))?;

    let result = if local_addr.is_ipv4() {
        socket.bind_device_by_index_v4(Some(index))
    } else {
        socket.bind_device_by_index_v6(Some(index))
    };

    result.map_err(|source| NetError::SocketBind {
        interface: interface.name.clone(),
        source,
    })
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn pin_socket_to_interface(
    socket: &Socket,
    interface: &NetworkInterface,
    _local_addr: SocketAddr,
) -> Result<(), NetError> {
    socket
        .bind_device(Some(interface.name.as_bytes()))
        .map_err(|source| NetError::SocketBind {
            interface: interface.name.clone(),
            source,
        })
}

#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos",
    target_os = "visionos",
    target_os = "linux",
    target_os = "android"
)))]
fn pin_socket_to_interface(
    _socket: &Socket,
    _interface: &NetworkInterface,
    _local_addr: SocketAddr,
) -> Result<(), NetError> {
    Err(NetError::UnsupportedPlatform(std::env::consts::OS))
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};

    use super::*;
    use crate::interface::{
        InterfaceCost, InterfaceKind, InterfaceOperationalState, discover_interfaces,
    };

    #[test]
    fn bind_two_udp_sockets_to_loopback_and_exchange_datagram() {
        let interfaces = match discover_interfaces() {
            Ok(list) => list,
            Err(err) => panic!("discover_interfaces failed: {err}"),
        };
        let Some(lo) = interfaces
            .iter()
            .find(|i| i.kind == InterfaceKind::Loopback && i.index.is_some())
        else {
            panic!("expected loopback interface with index: {interfaces:?}");
        };

        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        #[cfg(target_os = "windows")]
        {
            assert!(matches!(
                bind_udp_to_interface(lo, addr),
                Err(NetError::UnsupportedPlatform(_))
            ));
            return;
        }
        #[cfg(not(target_os = "windows"))]
        {
            let sender = match bind_udp_to_interface(lo, addr) {
                Ok(s) => s,
                Err(err) => panic!("bind sender failed: {err}"),
            };
            let receiver = match bind_udp_to_interface(lo, addr) {
                Ok(s) => s,
                Err(err) => panic!("bind receiver failed: {err}"),
            };
            let recv_addr = match receiver.local_addr() {
                Ok(a) => a,
                Err(err) => panic!("receiver local_addr failed: {err}"),
            };
            let _ = sender.set_nonblocking(false);
            let _ = receiver.set_nonblocking(false);
            let _ = receiver.set_read_timeout(Some(core::time::Duration::from_secs(2)));

            let payload = b"hodion-if-bound";
            assert_eq!(sender.send_to(payload, recv_addr).ok(), Some(payload.len()));

            let mut buf = [0_u8; 64];
            let (n, _) = match receiver.recv_from(&mut buf) {
                Ok(pair) => pair,
                Err(err) => panic!("recv_from failed: {err}"),
            };
            assert_eq!(&buf[..n], payload);
        }
    }

    #[test]
    fn bind_invalid_interface_returns_error() {
        let bogus = NetworkInterface {
            name: String::from("hodion_nonexistent0"),
            index: None,
            addrs: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            kind: InterfaceKind::Other,
            cost: InterfaceCost::Unknown,
            state: InterfaceOperationalState::Down,
        };
        let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        assert!(bind_udp_to_interface(&bogus, addr).is_err());
    }
}
