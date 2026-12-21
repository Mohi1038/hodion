//! IPv4 multicast UDP socket setup for signed LAN peer discovery.

use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};

use socket2::{Domain, Protocol, Socket, Type};

use crate::error::NetError;

/// Creates a non-blocking IPv4 UDP socket joined to `multicast_addr` on `port`
/// via `interface` (`TTL = 1`, link-local scope).
///
/// Enables `SO_REUSEADDR` (and `SO_REUSEPORT` on Unix) so multiple HODION
/// processes or test nodes on the same host can share the discovery port.
///
/// # Errors
///
/// Returns [`NetError::Multicast`] if socket creation, reuse options, binding,
/// or multicast group membership configuration fails.
pub fn bind_lan_multicast_socket(
    multicast_addr: Ipv4Addr,
    port: u16,
    interface: Ipv4Addr,
    loopback: bool,
) -> Result<UdpSocket, NetError> {
    let socket =
        Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).map_err(NetError::Multicast)?;
    socket.set_nonblocking(true).map_err(NetError::Multicast)?;
    socket
        .set_reuse_address(true)
        .map_err(NetError::Multicast)?;
    #[cfg(unix)]
    socket.set_reuse_port(true).map_err(NetError::Multicast)?;

    let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port);
    socket
        .bind(&bind_addr.into())
        .map_err(NetError::Multicast)?;
    socket
        .join_multicast_v4(&multicast_addr, &interface)
        .map_err(NetError::Multicast)?;
    socket
        .set_multicast_if_v4(&interface)
        .map_err(NetError::Multicast)?;
    socket
        .set_multicast_loop_v4(loopback)
        .map_err(NetError::Multicast)?;
    socket
        .set_multicast_ttl_v4(1)
        .map_err(NetError::Multicast)?;

    Ok(socket.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multicast_sockets_exchange_loopback_datagram() {
        let group = Ipv4Addr::new(239, 255, 72, 79);
        let port = 47_941;
        let rx = match bind_lan_multicast_socket(group, port, Ipv4Addr::LOCALHOST, true) {
            Ok(s) => s,
            Err(err) => panic!("bind rx multicast failed: {err}"),
        };
        let tx = match bind_lan_multicast_socket(group, port, Ipv4Addr::LOCALHOST, true) {
            Ok(s) => s,
            Err(err) => panic!("bind tx multicast failed: {err}"),
        };
        let _ = rx.set_nonblocking(false);
        let _ = rx.set_read_timeout(Some(core::time::Duration::from_secs(2)));

        let msg = b"hodion-mcast-test";
        let dest = SocketAddrV4::new(group, port);
        assert_eq!(tx.send_to(msg, dest).ok(), Some(msg.len()));

        let mut buf = [0_u8; 64];
        let (n, _) = match rx.recv_from(&mut buf) {
            Ok(pair) => pair,
            Err(err) => panic!("recv_from multicast failed: {err}"),
        };
        assert_eq!(&buf[..n], msg);
    }
}
