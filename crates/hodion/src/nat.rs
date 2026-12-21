//! Async RFC 5389 STUN reflexive address discovery, NAT mapping probes,
//! Ed25519-signed UDP hole punching, and a lightweight local STUN responder.

use std::net::SocketAddr;
use std::time::Duration;

use hodion_core::{
    Keypair, NatMappingBehavior, PUNCH_PROBE_LEN, PeerId, PunchProbe, StunTransactionId,
    classify_nat_mapping, decode_binding_request, decode_binding_response, encode_binding_request,
    encode_binding_response,
};
use tokio::net::UdpSocket;
use tokio::task::AbortHandle;

use crate::error::HodionError;

const STUN_MAX_ATTEMPTS: usize = 3;
const NAT_RECV_BUF_LEN: usize = 512;

/// Combined local and reflexive address observations from
/// [`probe_nat_mapping`].
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct NatProbeResult {
    /// Local address bound by the probed UDP socket.
    pub local_addr: SocketAddr,
    /// Reflexive address observed by the primary STUN server.
    pub reflexive_addr: SocketAddr,
    /// Reflexive address observed by the secondary STUN server, if queried.
    pub secondary_reflexive_addr: Option<SocketAddr>,
    /// Coarse NAT mapping behavior inferred from the observations.
    pub mapping: NatMappingBehavior,
}

/// Timing bounds for coordinated [`punch_udp_hole`] attempts.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct HolePunchConfig {
    /// Interval between probe rounds.
    pub interval: Duration,
    /// Maximum number of probe rounds emitted before stopping.
    pub max_rounds: u32,
    /// Total wall-clock timeout for the hole-punch operation.
    pub timeout: Duration,
}

impl Default for HolePunchConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_millis(50),
            max_rounds: 20,
            timeout: Duration::from_secs(3),
        }
    }
}

/// Sends an RFC 5389 STUN Binding Request from `socket` to `stun_server` and
/// returns the observed reflexive [`SocketAddr`].
///
/// Retries up to 3 times within `timeout`, ignoring unrelated datagrams.
///
/// # Errors
///
/// Returns [`HodionError::Identity`], [`HodionError::Net`], or
/// [`HodionError::NatTimeout`] if no valid response arrives in time.
pub async fn discover_reflexive_addr(
    socket: &UdpSocket,
    stun_server: SocketAddr,
    timeout: Duration,
) -> Result<SocketAddr, HodionError> {
    let tx_id = StunTransactionId::generate()?;
    let request = encode_binding_request(tx_id);
    let per_attempt =
        (timeout / u32::try_from(STUN_MAX_ATTEMPTS).unwrap_or(3)).max(Duration::from_millis(20));
    let mut buf = [0_u8; NAT_RECV_BUF_LEN];

    for _ in 0..STUN_MAX_ATTEMPTS {
        socket
            .send_to(&request, stun_server)
            .await
            .map_err(hodion_net::NetError::Discovery)?;
        let deadline = tokio::time::Instant::now() + per_attempt;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, socket.recv_from(&mut buf)).await {
                Ok(Ok((len, src))) if src == stun_server => {
                    if let Ok(mapped) = decode_binding_response(&buf[..len], tx_id) {
                        return Ok(mapped);
                    }
                }
                Ok(Ok(_)) => {}
                Ok(Err(err)) => return Err(hodion_net::NetError::Discovery(err).into()),
                Err(_) => break,
            }
        }
    }

    Err(HodionError::NatTimeout("STUN binding request"))
}

/// Queries one or two STUN servers from `socket` and classifies the observed
/// NAT mapping behavior.
///
/// # Errors
///
/// Returns [`HodionError`] if querying the local address or STUN server fails.
pub async fn probe_nat_mapping(
    socket: &UdpSocket,
    primary_stun: SocketAddr,
    secondary_stun: Option<SocketAddr>,
    timeout: Duration,
) -> Result<NatProbeResult, HodionError> {
    let local_addr = socket
        .local_addr()
        .map_err(hodion_net::NetError::Discovery)?;
    let reflexive_addr = discover_reflexive_addr(socket, primary_stun, timeout).await?;
    let secondary_reflexive_addr = if let Some(secondary) = secondary_stun {
        Some(discover_reflexive_addr(socket, secondary, timeout).await?)
    } else {
        None
    };
    let mapping = classify_nat_mapping(local_addr, reflexive_addr, secondary_reflexive_addr);
    Ok(NatProbeResult {
        local_addr,
        reflexive_addr,
        secondary_reflexive_addr,
        mapping,
    })
}

/// Performs coordinated UDP hole punching using Ed25519-signed [`PunchProbe`]
/// datagrams over `socket`, returning the verified remote [`SocketAddr`] on
/// success so `socket` can be handed directly into `NodeBuilder::udp_socket`
/// or `MultipathNodeBuilder::udp_socket`.
///
/// Unverified or forged packets are silently discarded.
///
/// # Errors
///
/// Returns [`HodionError::NatTimeout`] if no valid signed probe arrives from
/// `remote_peer` before `config.timeout` or `config.max_rounds` expires.
pub async fn punch_udp_hole(
    socket: &UdpSocket,
    identity: &Keypair,
    remote_peer: PeerId,
    candidates: &[SocketAddr],
    config: &HolePunchConfig,
) -> Result<SocketAddr, HodionError> {
    if candidates.is_empty() {
        return Err(HodionError::NoReachableEndpoints(remote_peer));
    }

    let local_peer = identity.peer_id();
    let deadline = tokio::time::Instant::now() + config.timeout;
    let interval = config.interval.max(Duration::from_millis(10));
    let mut ticker = tokio::time::interval(interval);
    let mut rounds_sent = 0_u32;
    let mut buf = [0_u8; NAT_RECV_BUF_LEN];

    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(HodionError::NatTimeout("UDP hole punch"));
        }

        tokio::select! {
            () = tokio::time::sleep(remaining) => {
                return Err(HodionError::NatTimeout("UDP hole punch"));
            }
            _ = ticker.tick(), if rounds_sent < config.max_rounds => {
                let probe = PunchProbe::encode_signed(identity, remote_peer)?;
                for &addr in candidates {
                    let _ = socket.send_to(&probe, addr).await;
                }
                rounds_sent = rounds_sent.saturating_add(1);
            }
            recv_res = socket.recv_from(&mut buf) => {
                let Ok((len, src)) = recv_res else {
                    continue;
                };
                if len != PUNCH_PROBE_LEN {
                    continue;
                }
                if PunchProbe::decode_and_verify(&buf[..len], remote_peer, local_peer).is_ok() {
                    // Send a final authenticated probe back so the peer also unblocks immediately.
                    if let Ok(reply) = PunchProbe::encode_signed(identity, remote_peer) {
                        let _ = socket.send_to(&reply, src).await;
                    }
                    return Ok(src);
                }
            }
        }
    }
}

/// Spawns a lightweight RFC 5389 STUN Binding responder bound to `bind_addr`.
///
/// Useful for offline loopback testing and self-hosted STUN deployments.
/// Abort the returned [`AbortHandle`] when finished.
///
/// # Errors
///
/// Returns [`HodionError::Net`] if binding the UDP socket fails.
pub async fn spawn_local_stun_server(
    bind_addr: SocketAddr,
) -> Result<(SocketAddr, AbortHandle), HodionError> {
    let socket = UdpSocket::bind(bind_addr)
        .await
        .map_err(hodion_net::NetError::Discovery)?;
    let local_addr = socket
        .local_addr()
        .map_err(hodion_net::NetError::Discovery)?;

    let task = tokio::spawn(async move {
        let mut buf = [0_u8; NAT_RECV_BUF_LEN];
        while let Ok((len, src)) = socket.recv_from(&mut buf).await {
            if let Ok(tx_id) = decode_binding_request(&buf[..len]) {
                let resp = encode_binding_response(tx_id, src);
                let _ = socket.send_to(&resp, src).await;
            }
        }
    });

    Ok((local_addr, task.abort_handle()))
}
