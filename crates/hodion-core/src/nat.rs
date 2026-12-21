//! RFC 5389 STUN Binding codec, NAT mapping classification, and
//! Ed25519-signed UDP hole-punch probe framing.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use thiserror::Error;

use crate::identity::{IdentityError, Keypair, PeerId};

/// Exact byte length of an RFC 5389 STUN message header.
pub const STUN_HEADER_LEN: usize = 20;

/// Fixed RFC 5389 magic cookie (`0x2112A442`).
pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;

const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_RESPONSE: u16 = 0x0101;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const FAMILY_IPV4: u8 = 0x01;
const FAMILY_IPV6: u8 = 0x02;

/// Exact byte length of an Ed25519-signed [`PunchProbe`].
///
/// Layout: `magic(4) | sender(32) | target(32) | nonce(8) | signature(64)`.
pub const PUNCH_PROBE_LEN: usize = 140;

const PUNCH_MAGIC: [u8; 4] = *b"HDP1";
const PUNCH_SENDER_OFFSET: usize = 4;
const PUNCH_TARGET_OFFSET: usize = 36;
const PUNCH_NONCE_OFFSET: usize = 68;
const PUNCH_SIG_OFFSET: usize = 76;

/// Random 96-bit transaction identifier used to correlate STUN messages.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
pub struct StunTransactionId([u8; 12]);

impl StunTransactionId {
    /// Generates a cryptographically random STUN transaction ID.
    ///
    /// # Errors
    ///
    /// Returns [`IdentityError::Randomness`] if the OS CSPRNG fails.
    pub fn generate() -> Result<Self, IdentityError> {
        let mut bytes = [0_u8; 12];
        getrandom::fill(&mut bytes).map_err(|err| IdentityError::Randomness(err.to_string()))?;
        Ok(Self(bytes))
    }

    /// Wraps a raw 12-byte transaction identifier.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 12]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 12-byte transaction identifier.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 12] {
        &self.0
    }
}

/// Error returned when decoding an RFC 5389 STUN packet.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Error)]
pub enum StunError {
    /// Packet was shorter than the required header or declared body length.
    #[error("STUN packet is truncated")]
    Truncated,
    /// Magic cookie did not equal `0x2112A442`.
    #[error("invalid STUN magic cookie")]
    InvalidMagicCookie,
    /// Message type did not match the expected Binding request/response.
    #[error("unexpected STUN message type: 0x{0:04x}")]
    UnexpectedMessageType(u16),
    /// Response transaction ID did not match the outstanding request.
    #[error("STUN transaction ID mismatch")]
    TransactionIdMismatch,
    /// A TLV attribute was truncated, malformed, or used an unknown family.
    #[error("malformed STUN attribute")]
    MalformedAttribute,
    /// Response contained neither `XOR-MAPPED-ADDRESS` nor `MAPPED-ADDRESS`.
    #[error("STUN response missing mapped address attribute")]
    MissingMappedAddress,
}

/// Encodes an RFC 5389 STUN Binding Request with no attributes.
#[must_use]
pub fn encode_binding_request(tx_id: StunTransactionId) -> [u8; STUN_HEADER_LEN] {
    let mut buf = [0_u8; STUN_HEADER_LEN];
    buf[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    buf[2..4].copy_from_slice(&0_u16.to_be_bytes());
    buf[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    buf[8..20].copy_from_slice(&tx_id.0);
    buf
}

/// Decodes and validates an RFC 5389 STUN Binding Request, returning its
/// transaction ID.
///
/// # Errors
///
/// Returns [`StunError`] if the header is truncated, has an invalid cookie, or
/// is not a Binding Request.
pub fn decode_binding_request(packet: &[u8]) -> Result<StunTransactionId, StunError> {
    if packet.len() < STUN_HEADER_LEN {
        return Err(StunError::Truncated);
    }
    let msg_type = u16::from_be_bytes([packet[0], packet[1]]);
    if msg_type != STUN_BINDING_REQUEST {
        return Err(StunError::UnexpectedMessageType(msg_type));
    }
    let msg_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if packet.len() < STUN_HEADER_LEN.saturating_add(msg_len) {
        return Err(StunError::Truncated);
    }
    let cookie = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    if cookie != STUN_MAGIC_COOKIE {
        return Err(StunError::InvalidMagicCookie);
    }
    let tx: [u8; 12] = packet[8..20].try_into().map_err(|_| StunError::Truncated)?;
    Ok(StunTransactionId(tx))
}

/// Encodes an RFC 5389 STUN Binding Success Response carrying an
/// `XOR-MAPPED-ADDRESS` attribute for `mapped` (IPv4 or IPv6).
#[must_use]
pub fn encode_binding_response(tx_id: StunTransactionId, mapped: SocketAddr) -> Vec<u8> {
    let cookie_bytes = STUN_MAGIC_COOKIE.to_be_bytes();
    let xport = mapped.port() ^ u16::from_be_bytes([cookie_bytes[0], cookie_bytes[1]]);

    let attr_value_len: u16 = match mapped.ip() {
        IpAddr::V4(_) => 8,
        IpAddr::V6(_) => 20,
    };
    let msg_len = 4_u16.saturating_add(attr_value_len);

    let mut out = Vec::with_capacity(STUN_HEADER_LEN + usize::from(msg_len));
    out.extend_from_slice(&STUN_BINDING_RESPONSE.to_be_bytes());
    out.extend_from_slice(&msg_len.to_be_bytes());
    out.extend_from_slice(&cookie_bytes);
    out.extend_from_slice(&tx_id.0);

    out.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    out.extend_from_slice(&attr_value_len.to_be_bytes());
    out.push(0);
    match mapped.ip() {
        IpAddr::V4(v4) => {
            out.push(FAMILY_IPV4);
            out.extend_from_slice(&xport.to_be_bytes());
            let ip_bytes = v4.octets();
            for (b, c) in ip_bytes.iter().zip(cookie_bytes.iter()) {
                out.push(b ^ c);
            }
        }
        IpAddr::V6(v6) => {
            out.push(FAMILY_IPV6);
            out.extend_from_slice(&xport.to_be_bytes());
            let ip_bytes = v6.octets();
            let mut mask = [0_u8; 16];
            mask[..4].copy_from_slice(&cookie_bytes);
            mask[4..16].copy_from_slice(&tx_id.0);
            for (b, m) in ip_bytes.iter().zip(mask.iter()) {
                out.push(b ^ m);
            }
        }
    }

    out
}

/// Decodes and validates an RFC 5389 STUN Binding Success Response.
///
/// Prefers `XOR-MAPPED-ADDRESS` (`0x0020`) and falls back to
/// `MAPPED-ADDRESS` (`0x0001`). All attribute length arithmetic is checked so
/// malformed packets never panic.
///
/// # Errors
///
/// Returns [`StunError`] if validation fails or no mapped address exists.
pub fn decode_binding_response(
    packet: &[u8],
    expected_tx: StunTransactionId,
) -> Result<SocketAddr, StunError> {
    if packet.len() < STUN_HEADER_LEN {
        return Err(StunError::Truncated);
    }
    let msg_type = u16::from_be_bytes([packet[0], packet[1]]);
    if msg_type != STUN_BINDING_RESPONSE {
        return Err(StunError::UnexpectedMessageType(msg_type));
    }
    let msg_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    let body_end = STUN_HEADER_LEN
        .checked_add(msg_len)
        .ok_or(StunError::MalformedAttribute)?;
    if packet.len() < body_end {
        return Err(StunError::Truncated);
    }
    let cookie = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    if cookie != STUN_MAGIC_COOKIE {
        return Err(StunError::InvalidMagicCookie);
    }
    if packet[8..20] != expected_tx.0 {
        return Err(StunError::TransactionIdMismatch);
    }

    let mut offset = STUN_HEADER_LEN;
    let mut mapped_fallback: Option<SocketAddr> = None;
    let cookie_bytes = STUN_MAGIC_COOKIE.to_be_bytes();

    while offset < body_end {
        let header_end = offset.checked_add(4).ok_or(StunError::MalformedAttribute)?;
        if header_end > body_end {
            return Err(StunError::MalformedAttribute);
        }
        let attr_type = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let attr_len = usize::from(u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]));
        let value_end = header_end
            .checked_add(attr_len)
            .ok_or(StunError::MalformedAttribute)?;
        if value_end > body_end {
            return Err(StunError::MalformedAttribute);
        }
        let value = &packet[header_end..value_end];

        match attr_type {
            ATTR_XOR_MAPPED_ADDRESS => {
                return decode_address_attr(value, true, cookie_bytes, expected_tx.0);
            }
            ATTR_MAPPED_ADDRESS if mapped_fallback.is_none() => {
                mapped_fallback = Some(decode_address_attr(
                    value,
                    false,
                    cookie_bytes,
                    expected_tx.0,
                )?);
            }
            _ => {}
        }

        let padding = (4 - (attr_len % 4)) % 4;
        offset = value_end
            .checked_add(padding)
            .ok_or(StunError::MalformedAttribute)?;
    }

    mapped_fallback.ok_or(StunError::MissingMappedAddress)
}

fn decode_address_attr(
    value: &[u8],
    xor_mapped: bool,
    cookie_bytes: [u8; 4],
    tx_id: [u8; 12],
) -> Result<SocketAddr, StunError> {
    if value.len() < 4 {
        return Err(StunError::MalformedAttribute);
    }
    let family = value[1];
    let raw_port = u16::from_be_bytes([value[2], value[3]]);
    let port = if xor_mapped {
        raw_port ^ u16::from_be_bytes([cookie_bytes[0], cookie_bytes[1]])
    } else {
        raw_port
    };

    match family {
        FAMILY_IPV4 => {
            if value.len() != 8 {
                return Err(StunError::MalformedAttribute);
            }
            let mut octets = [value[4], value[5], value[6], value[7]];
            if xor_mapped {
                for (b, c) in octets.iter_mut().zip(cookie_bytes.iter()) {
                    *b ^= *c;
                }
            }
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port))
        }
        FAMILY_IPV6 => {
            if value.len() != 20 {
                return Err(StunError::MalformedAttribute);
            }
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(&value[4..20]);
            if xor_mapped {
                let mut mask = [0_u8; 16];
                mask[..4].copy_from_slice(&cookie_bytes);
                mask[4..16].copy_from_slice(&tx_id);
                for (b, m) in octets.iter_mut().zip(mask.iter()) {
                    *b ^= *m;
                }
            }
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => Err(StunError::MalformedAttribute),
    }
}

/// Coarse NAT mapping behavior observed via one or two STUN servers.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
pub enum NatMappingBehavior {
    /// Local socket address matches the reflexive address observed externally.
    Direct,
    /// Two distinct external destinations observed the same reflexive mapping
    /// (typically amenable to direct UDP hole punching).
    EndpointIndependent,
    /// Two distinct destinations observed different reflexive mappings
    /// (symmetric NAT; usually requires an encrypted relay fallback).
    AddressOrPortDependent,
    /// Only one STUN observation was available and it differed from local.
    Unknown,
}

/// Classifies NAT mapping behavior from a local socket address and one or two
/// STUN reflexive observations.
#[must_use]
pub fn classify_nat_mapping(
    local_addr: SocketAddr,
    primary_reflexive: SocketAddr,
    secondary_reflexive: Option<SocketAddr>,
) -> NatMappingBehavior {
    if secondary_reflexive.is_none() {
        return if primary_reflexive == local_addr {
            NatMappingBehavior::Direct
        } else {
            NatMappingBehavior::Unknown
        };
    }

    if let Some(secondary) = secondary_reflexive {
        if primary_reflexive == local_addr && secondary == local_addr {
            return NatMappingBehavior::Direct;
        }
        if primary_reflexive == secondary {
            return NatMappingBehavior::EndpointIndependent;
        }
        return NatMappingBehavior::AddressOrPortDependent;
    }

    NatMappingBehavior::Unknown
}

/// Error returned when encoding or verifying a signed [`PunchProbe`].
#[derive(Debug, Clone, Eq, PartialEq, Error)]
pub enum PunchProbeError {
    /// Datagram length did not equal [`PUNCH_PROBE_LEN`].
    #[error("invalid punch probe length: expected {expected} bytes, got {actual}")]
    InvalidLength {
        /// Expected exact byte length.
        expected: usize,
        /// Observed datagram length.
        actual: usize,
    },
    /// Magic prefix did not match `HDP1`.
    #[error("invalid punch probe magic prefix")]
    InvalidMagic,
    /// Probe sender or target peer ID did not match expected values.
    #[error("unexpected peer identity in punch probe")]
    UnexpectedPeer,
    /// Cryptographic randomness or signature verification failed.
    #[error(transparent)]
    Identity(#[from] IdentityError),
}

/// Verified payload of an Ed25519-signed UDP hole-punch coordination probe.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct PunchProbe {
    /// Identity of the peer transmitting the probe.
    pub sender: PeerId,
    /// Intended remote peer identity.
    pub target: PeerId,
    /// Random 64-bit nonce generated per probe.
    pub nonce: [u8; 8],
}

impl PunchProbe {
    /// Encodes and Ed25519-signs a hole-punch probe directed at `target`.
    ///
    /// # Errors
    ///
    /// Returns [`PunchProbeError::Identity`] if OS randomness fails.
    pub fn encode_signed(
        keypair: &Keypair,
        target: PeerId,
    ) -> Result<[u8; PUNCH_PROBE_LEN], PunchProbeError> {
        let mut nonce = [0_u8; 8];
        getrandom::fill(&mut nonce)
            .map_err(|err| PunchProbeError::Identity(IdentityError::Randomness(err.to_string())))?;

        let mut buf = [0_u8; PUNCH_PROBE_LEN];
        buf[..4].copy_from_slice(&PUNCH_MAGIC);
        buf[PUNCH_SENDER_OFFSET..PUNCH_TARGET_OFFSET].copy_from_slice(keypair.peer_id().as_bytes());
        buf[PUNCH_TARGET_OFFSET..PUNCH_NONCE_OFFSET].copy_from_slice(target.as_bytes());
        buf[PUNCH_NONCE_OFFSET..PUNCH_SIG_OFFSET].copy_from_slice(&nonce);

        let sig = keypair.sign(&buf[..PUNCH_SIG_OFFSET]);
        buf[PUNCH_SIG_OFFSET..].copy_from_slice(&sig);
        Ok(buf)
    }

    /// Parses and strictly verifies a hole-punch probe against expected sender
    /// and target identities.
    ///
    /// # Errors
    ///
    /// Returns [`PunchProbeError`] if framing, peer IDs, or the Ed25519
    /// signature fails verification.
    pub fn decode_and_verify(
        bytes: &[u8],
        expected_sender: PeerId,
        expected_target: PeerId,
    ) -> Result<Self, PunchProbeError> {
        if bytes.len() != PUNCH_PROBE_LEN {
            return Err(PunchProbeError::InvalidLength {
                expected: PUNCH_PROBE_LEN,
                actual: bytes.len(),
            });
        }
        if bytes[..4] != PUNCH_MAGIC {
            return Err(PunchProbeError::InvalidMagic);
        }
        let sender_bytes: [u8; 32] = bytes[PUNCH_SENDER_OFFSET..PUNCH_TARGET_OFFSET]
            .try_into()
            .map_err(|_| PunchProbeError::InvalidLength {
                expected: PUNCH_PROBE_LEN,
                actual: bytes.len(),
            })?;
        let target_bytes: [u8; 32] = bytes[PUNCH_TARGET_OFFSET..PUNCH_NONCE_OFFSET]
            .try_into()
            .map_err(|_| PunchProbeError::InvalidLength {
                expected: PUNCH_PROBE_LEN,
                actual: bytes.len(),
            })?;
        let nonce: [u8; 8] = bytes[PUNCH_NONCE_OFFSET..PUNCH_SIG_OFFSET]
            .try_into()
            .map_err(|_| PunchProbeError::InvalidLength {
                expected: PUNCH_PROBE_LEN,
                actual: bytes.len(),
            })?;
        let sig: [u8; 64] =
            bytes[PUNCH_SIG_OFFSET..]
                .try_into()
                .map_err(|_| PunchProbeError::InvalidLength {
                    expected: PUNCH_PROBE_LEN,
                    actual: bytes.len(),
                })?;

        let sender = PeerId::from_bytes(sender_bytes);
        let target = PeerId::from_bytes(target_bytes);
        if sender != expected_sender || target != expected_target {
            return Err(PunchProbeError::UnexpectedPeer);
        }
        sender.verify(&bytes[..PUNCH_SIG_OFFSET], &sig)?;

        Ok(Self {
            sender,
            target,
            nonce,
        })
    }
}

#[cfg(test)]
mod tests {
    use core::str::FromStr;

    use super::*;

    fn addr(s: &str) -> SocketAddr {
        match SocketAddr::from_str(s) {
            Ok(a) => a,
            Err(err) => panic!("invalid addr {s}: {err}"),
        }
    }

    fn keypair() -> Keypair {
        match Keypair::generate() {
            Ok(kp) => kp,
            Err(err) => panic!("keygen failed: {err}"),
        }
    }

    #[test]
    fn stun_binding_roundtrip_v4_v6_and_known_xor_vector() {
        let tx = StunTransactionId::from_bytes([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
        let req = encode_binding_request(tx);
        assert_eq!(decode_binding_request(&req), Ok(tx));

        let v4 = addr("203.0.113.42:54321");
        let resp_v4 = encode_binding_response(tx, v4);
        // Verify exact RFC 5389 §15.2 XOR against magic cookie 0x2112A442.
        assert_eq!(resp_v4[20..22], ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        assert_eq!(resp_v4[26..28], (0xd431_u16 ^ 0x2112).to_be_bytes());
        assert_eq!(
            resp_v4[28..32],
            [0xcb ^ 0x21, 0x12, 0x71 ^ 0xa4, 0x2a ^ 0x42]
        );
        assert_eq!(decode_binding_response(&resp_v4, tx), Ok(v4));

        let v6 = addr("[2001:db8::1234]:41234");
        let resp_v6 = encode_binding_response(tx, v6);
        assert_eq!(decode_binding_response(&resp_v6, tx), Ok(v6));
    }

    #[test]
    fn stun_mapped_address_fallback_and_malformed_packets() {
        let tx = StunTransactionId::from_bytes([0xaa; 12]);
        // Hand-crafted MAPPED-ADDRESS (0x0001) IPv4 198.51.100.7:9999 response.
        let mut resp = Vec::new();
        resp.extend_from_slice(&STUN_BINDING_RESPONSE.to_be_bytes());
        resp.extend_from_slice(&12_u16.to_be_bytes());
        resp.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        resp.extend_from_slice(&tx.0);
        resp.extend_from_slice(&ATTR_MAPPED_ADDRESS.to_be_bytes());
        resp.extend_from_slice(&8_u16.to_be_bytes());
        resp.extend_from_slice(&[0, FAMILY_IPV4]);
        resp.extend_from_slice(&9999_u16.to_be_bytes());
        resp.extend_from_slice(&[198, 51, 100, 7]);
        assert_eq!(
            decode_binding_response(&resp, tx),
            Ok(addr("198.51.100.7:9999"))
        );

        let wrong_tx = StunTransactionId::from_bytes([0xbb; 12]);
        assert_eq!(
            decode_binding_response(&resp, wrong_tx),
            Err(StunError::TransactionIdMismatch)
        );

        let mut bad_cookie = resp.clone();
        bad_cookie[4] ^= 0xff;
        assert_eq!(
            decode_binding_response(&bad_cookie, tx),
            Err(StunError::InvalidMagicCookie)
        );

        assert_eq!(
            decode_binding_response(&resp[..10], tx),
            Err(StunError::Truncated)
        );

        // Declared attribute length larger than message body -> MalformedAttribute.
        let mut overflow_attr = resp;
        overflow_attr[22..24].copy_from_slice(&999_u16.to_be_bytes());
        assert_eq!(
            decode_binding_response(&overflow_attr, tx),
            Err(StunError::MalformedAttribute)
        );
    }

    #[test]
    fn classify_nat_mapping_covers_all_variants() {
        let local = addr("192.168.1.5:40000");
        let ext1 = addr("203.0.113.1:50000");
        let ext2 = addr("203.0.113.1:50001");

        assert_eq!(
            classify_nat_mapping(local, local, None),
            NatMappingBehavior::Direct
        );
        assert_eq!(
            classify_nat_mapping(local, local, Some(local)),
            NatMappingBehavior::Direct
        );
        assert_eq!(
            classify_nat_mapping(local, ext1, None),
            NatMappingBehavior::Unknown
        );
        assert_eq!(
            classify_nat_mapping(local, ext1, Some(ext1)),
            NatMappingBehavior::EndpointIndependent
        );
        assert_eq!(
            classify_nat_mapping(local, ext1, Some(ext2)),
            NatMappingBehavior::AddressOrPortDependent
        );
    }

    #[test]
    fn punch_probe_roundtrip_and_rejections() {
        let a = keypair();
        let b = keypair();
        let c = keypair();

        let raw = match PunchProbe::encode_signed(&a, b.peer_id()) {
            Ok(p) => p,
            Err(err) => panic!("encode probe failed: {err}"),
        };
        assert_eq!(raw.len(), PUNCH_PROBE_LEN);

        let decoded = match PunchProbe::decode_and_verify(&raw, a.peer_id(), b.peer_id()) {
            Ok(p) => p,
            Err(err) => panic!("verify probe failed: {err}"),
        };
        assert_eq!(decoded.sender, a.peer_id());
        assert_eq!(decoded.target, b.peer_id());

        assert_eq!(
            PunchProbe::decode_and_verify(&raw, c.peer_id(), b.peer_id()),
            Err(PunchProbeError::UnexpectedPeer)
        );
        assert_eq!(
            PunchProbe::decode_and_verify(&raw, a.peer_id(), c.peer_id()),
            Err(PunchProbeError::UnexpectedPeer)
        );

        let mut tampered = raw;
        tampered[PUNCH_NONCE_OFFSET] ^= 0x55;
        assert!(matches!(
            PunchProbe::decode_and_verify(&tampered, a.peer_id(), b.peer_id()),
            Err(PunchProbeError::Identity(IdentityError::InvalidSignature))
        ));
    }
}
