//! Authenticated opaque UDP relay wire codec for symmetric NAT traversal.
//!
//! Relays only forward opaque end-to-end-encrypted QUIC datagrams between
//! cryptographically registered [`PeerId`]s. Because peers still enforce mutual
//! TLS 1.3 authentication with pinned Ed25519 keys, a malicious or compromised
//! relay can drop packets or perform traffic analysis, but **cannot**
//! impersonate peers, decrypt application data, or tamper with streams.

use thiserror::Error;

use crate::identity::{IdentityError, Keypair, PeerId};

/// Magic prefix identifying HODION relay protocol v1 datagrams.
pub const RELAY_MAGIC: [u8; 4] = *b"HDR1";

const RELAY_VERSION: u8 = 1;
const KIND_REGISTER: u8 = 1;
const KIND_REGISTERED_ACK: u8 = 2;
const KIND_FORWARD: u8 = 3;

/// Exact byte length of a signed `Register` datagram.
///
/// Layout: `magic(4) | ver(1) | kind(1) | peer_id(32) | timestamp(8) |
/// nonce(8) | signature(64)`.
pub const RELAY_REGISTER_LEN: usize = 118;

/// Exact byte length of a `RegisteredAck` datagram.
///
/// Layout: `magic(4) | ver(1) | kind(1) | nonce(8)`.
pub const RELAY_ACK_LEN: usize = 14;

/// Header byte length of a `Forward` datagram.
///
/// Layout: `magic(4) | ver(1) | kind(1) | dst(32) | src(32) | payload_len(2)`.
pub const RELAY_FORWARD_HEADER_LEN: usize = 72;

/// Maximum opaque payload carried inside a single `Forward` datagram.
///
/// Keeps relayed UDP datagrams safely under the standard 1500-byte Ethernet
/// MTU to minimize IP fragmentation.
pub const MAX_RELAY_PAYLOAD: usize = 1_400;

const REG_SIGNED_PREFIX_LEN: usize = 54;
const REG_PEER_OFFSET: usize = 6;
const REG_TS_OFFSET: usize = 38;
const REG_NONCE_OFFSET: usize = 46;
const REG_SIG_OFFSET: usize = 54;

const FWD_DST_OFFSET: usize = 6;
const FWD_SRC_OFFSET: usize = 38;
const FWD_LEN_OFFSET: usize = 70;

/// Error returned when encoding or decoding a [`RelayFrame`].
#[derive(Debug, Clone, Eq, PartialEq, Error)]
pub enum RelayFrameError {
    /// Datagram length did not match the frame's required length.
    #[error("invalid relay frame length: expected {expected} bytes, got {actual}")]
    InvalidLength {
        /// Expected exact or minimum byte count.
        expected: usize,
        /// Observed datagram length.
        actual: usize,
    },
    /// Magic prefix did not match `HDR1`.
    #[error("invalid relay frame magic prefix")]
    InvalidMagic,
    /// Protocol version byte is unsupported.
    #[error("unsupported relay protocol version: {0}")]
    UnsupportedVersion(u8),
    /// Frame kind discriminator byte is unknown.
    #[error("unknown relay frame kind: {0}")]
    UnknownFrameKind(u8),
    /// Forward payload exceeded [`MAX_RELAY_PAYLOAD`].
    #[error("relay forward payload exceeds maximum {MAX_RELAY_PAYLOAD} bytes")]
    PayloadTooLarge,
    /// Registration timestamp is older than the allowed age window.
    #[error("stale relay registration timestamp")]
    StaleTimestamp,
    /// Registration timestamp lies too far in the future.
    #[error("relay registration timestamp is too far in the future")]
    FutureTimestamp,
    /// Cryptographic randomness or signature verification failed.
    #[error(transparent)]
    Identity(#[from] IdentityError),
}

/// Decoded HODION relay protocol frame.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum RelayFrame<'a> {
    /// Signed peer registration mapping `peer_id` to the sender's UDP address.
    Register {
        /// Authenticated peer identity registering with the relay.
        peer_id: PeerId,
        /// Unix epoch timestamp (seconds) signed into the registration.
        timestamp_secs: u64,
        /// Random 64-bit nonce echoed back in [`Self::RegisteredAck`].
        nonce: [u8; 8],
    },
    /// Relay acknowledgement echoing a registration's nonce.
    RegisteredAck {
        /// Nonce copied from the accepted [`Self::Register`] frame.
        nonce: [u8; 8],
    },
    /// Opaque end-to-end-encrypted datagram forwarded between peers.
    Forward {
        /// Intended destination peer identity.
        dst: PeerId,
        /// Claimed source peer identity (must match sender's registered addr).
        src: PeerId,
        /// Opaque inner datagram bytes (e.g., encrypted QUIC packet).
        payload: &'a [u8],
    },
}

/// Encodes and Ed25519-signs a `Register` datagram, returning both the raw
/// wire bytes and the generated 8-byte nonce.
///
/// # Errors
///
/// Returns [`RelayFrameError::Identity`] if OS randomness fails.
pub fn encode_relay_register(
    keypair: &Keypair,
    timestamp_secs: u64,
) -> Result<([u8; RELAY_REGISTER_LEN], [u8; 8]), RelayFrameError> {
    let mut nonce = [0_u8; 8];
    getrandom::fill(&mut nonce)
        .map_err(|err| RelayFrameError::Identity(IdentityError::Randomness(err.to_string())))?;

    let mut buf = [0_u8; RELAY_REGISTER_LEN];
    buf[..4].copy_from_slice(&RELAY_MAGIC);
    buf[4] = RELAY_VERSION;
    buf[5] = KIND_REGISTER;
    buf[REG_PEER_OFFSET..REG_TS_OFFSET].copy_from_slice(keypair.peer_id().as_bytes());
    buf[REG_TS_OFFSET..REG_NONCE_OFFSET].copy_from_slice(&timestamp_secs.to_be_bytes());
    buf[REG_NONCE_OFFSET..REG_SIG_OFFSET].copy_from_slice(&nonce);

    let sig = keypair.sign(&buf[..REG_SIGNED_PREFIX_LEN]);
    buf[REG_SIG_OFFSET..].copy_from_slice(&sig);
    Ok((buf, nonce))
}

/// Encodes a `RegisteredAck` datagram echoing `nonce`.
#[must_use]
pub fn encode_relay_ack(nonce: [u8; 8]) -> [u8; RELAY_ACK_LEN] {
    let mut buf = [0_u8; RELAY_ACK_LEN];
    buf[..4].copy_from_slice(&RELAY_MAGIC);
    buf[4] = RELAY_VERSION;
    buf[5] = KIND_REGISTERED_ACK;
    buf[6..].copy_from_slice(&nonce);
    buf
}

/// Encodes a `Forward` datagram carrying opaque `payload` from `src` to `dst`.
///
/// # Errors
///
/// Returns [`RelayFrameError::PayloadTooLarge`] if `payload.len() >
/// MAX_RELAY_PAYLOAD`.
pub fn encode_relay_forward(
    dst: PeerId,
    src: PeerId,
    payload: &[u8],
) -> Result<Vec<u8>, RelayFrameError> {
    if payload.len() > MAX_RELAY_PAYLOAD {
        return Err(RelayFrameError::PayloadTooLarge);
    }
    let payload_len = u16::try_from(payload.len()).map_err(|_| RelayFrameError::PayloadTooLarge)?;
    let mut out = Vec::with_capacity(RELAY_FORWARD_HEADER_LEN + payload.len());
    out.extend_from_slice(&RELAY_MAGIC);
    out.push(RELAY_VERSION);
    out.push(KIND_FORWARD);
    out.extend_from_slice(dst.as_bytes());
    out.extend_from_slice(src.as_bytes());
    out.extend_from_slice(&payload_len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decodes and validates a [`RelayFrame`], verifying freshness and strict
/// Ed25519 signature for [`RelayFrame::Register`].
///
/// # Errors
///
/// Returns [`RelayFrameError`] on invalid framing, unsupported version,
/// unknown kind, oversized payload, stale/future timestamp, or invalid
/// signature.
pub fn decode_relay_frame(
    bytes: &[u8],
    now_secs: u64,
    max_age_secs: u64,
    max_future_skew_secs: u64,
) -> Result<RelayFrame<'_>, RelayFrameError> {
    if bytes.len() < 6 {
        return Err(RelayFrameError::InvalidLength {
            expected: 6,
            actual: bytes.len(),
        });
    }
    if bytes[..4] != RELAY_MAGIC {
        return Err(RelayFrameError::InvalidMagic);
    }
    let version = bytes[4];
    if version != RELAY_VERSION {
        return Err(RelayFrameError::UnsupportedVersion(version));
    }

    match bytes[5] {
        KIND_REGISTER => decode_register(bytes, now_secs, max_age_secs, max_future_skew_secs),
        KIND_REGISTERED_ACK => decode_ack(bytes),
        KIND_FORWARD => decode_forward(bytes),
        other => Err(RelayFrameError::UnknownFrameKind(other)),
    }
}

fn decode_register(
    bytes: &[u8],
    now_secs: u64,
    max_age_secs: u64,
    max_future_skew_secs: u64,
) -> Result<RelayFrame<'_>, RelayFrameError> {
    if bytes.len() != RELAY_REGISTER_LEN {
        return Err(RelayFrameError::InvalidLength {
            expected: RELAY_REGISTER_LEN,
            actual: bytes.len(),
        });
    }
    let peer_bytes: [u8; 32] = bytes[REG_PEER_OFFSET..REG_TS_OFFSET]
        .try_into()
        .map_err(|_| RelayFrameError::InvalidLength {
            expected: RELAY_REGISTER_LEN,
            actual: bytes.len(),
        })?;
    let ts_bytes: [u8; 8] = bytes[REG_TS_OFFSET..REG_NONCE_OFFSET]
        .try_into()
        .map_err(|_| RelayFrameError::InvalidLength {
            expected: RELAY_REGISTER_LEN,
            actual: bytes.len(),
        })?;
    let nonce: [u8; 8] = bytes[REG_NONCE_OFFSET..REG_SIG_OFFSET]
        .try_into()
        .map_err(|_| RelayFrameError::InvalidLength {
            expected: RELAY_REGISTER_LEN,
            actual: bytes.len(),
        })?;
    let sig: [u8; 64] =
        bytes[REG_SIG_OFFSET..]
            .try_into()
            .map_err(|_| RelayFrameError::InvalidLength {
                expected: RELAY_REGISTER_LEN,
                actual: bytes.len(),
            })?;

    let timestamp_secs = u64::from_be_bytes(ts_bytes);
    if timestamp_secs.saturating_add(max_age_secs) < now_secs {
        return Err(RelayFrameError::StaleTimestamp);
    }
    if timestamp_secs > now_secs.saturating_add(max_future_skew_secs) {
        return Err(RelayFrameError::FutureTimestamp);
    }

    let peer_id = PeerId::from_bytes(peer_bytes);
    peer_id.verify(&bytes[..REG_SIGNED_PREFIX_LEN], &sig)?;
    Ok(RelayFrame::Register {
        peer_id,
        timestamp_secs,
        nonce,
    })
}

fn decode_ack(bytes: &[u8]) -> Result<RelayFrame<'_>, RelayFrameError> {
    if bytes.len() != RELAY_ACK_LEN {
        return Err(RelayFrameError::InvalidLength {
            expected: RELAY_ACK_LEN,
            actual: bytes.len(),
        });
    }
    let nonce: [u8; 8] = bytes[6..]
        .try_into()
        .map_err(|_| RelayFrameError::InvalidLength {
            expected: RELAY_ACK_LEN,
            actual: bytes.len(),
        })?;
    Ok(RelayFrame::RegisteredAck { nonce })
}

fn decode_forward(bytes: &[u8]) -> Result<RelayFrame<'_>, RelayFrameError> {
    if bytes.len() < RELAY_FORWARD_HEADER_LEN {
        return Err(RelayFrameError::InvalidLength {
            expected: RELAY_FORWARD_HEADER_LEN,
            actual: bytes.len(),
        });
    }
    let dst_bytes: [u8; 32] = bytes[FWD_DST_OFFSET..FWD_SRC_OFFSET]
        .try_into()
        .map_err(|_| RelayFrameError::InvalidLength {
            expected: RELAY_FORWARD_HEADER_LEN,
            actual: bytes.len(),
        })?;
    let src_bytes: [u8; 32] = bytes[FWD_SRC_OFFSET..FWD_LEN_OFFSET]
        .try_into()
        .map_err(|_| RelayFrameError::InvalidLength {
            expected: RELAY_FORWARD_HEADER_LEN,
            actual: bytes.len(),
        })?;
    let payload_len = usize::from(u16::from_be_bytes([
        bytes[FWD_LEN_OFFSET],
        bytes[FWD_LEN_OFFSET + 1],
    ]));
    if payload_len > MAX_RELAY_PAYLOAD {
        return Err(RelayFrameError::PayloadTooLarge);
    }
    let expected_total = RELAY_FORWARD_HEADER_LEN.saturating_add(payload_len);
    if bytes.len() != expected_total {
        return Err(RelayFrameError::InvalidLength {
            expected: expected_total,
            actual: bytes.len(),
        });
    }
    Ok(RelayFrame::Forward {
        dst: PeerId::from_bytes(dst_bytes),
        src: PeerId::from_bytes(src_bytes),
        payload: &bytes[RELAY_FORWARD_HEADER_LEN..],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keypair() -> Keypair {
        match Keypair::generate() {
            Ok(kp) => kp,
            Err(err) => panic!("keygen failed: {err}"),
        }
    }

    #[test]
    fn register_ack_and_forward_roundtrip() {
        let a = keypair();
        let b = keypair();

        let (reg, nonce) = match encode_relay_register(&a, 1_700_000_000) {
            Ok(pair) => pair,
            Err(err) => panic!("encode register: {err}"),
        };
        assert_eq!(
            decode_relay_frame(&reg, 1_700_000_005, 60, 15),
            Ok(RelayFrame::Register {
                peer_id: a.peer_id(),
                timestamp_secs: 1_700_000_000,
                nonce,
            })
        );

        let ack = encode_relay_ack(nonce);
        assert_eq!(
            decode_relay_frame(&ack, 0, 0, 0),
            Ok(RelayFrame::RegisteredAck { nonce })
        );

        let fwd = match encode_relay_forward(b.peer_id(), a.peer_id(), b"opaque-quic-bytes") {
            Ok(bytes) => bytes,
            Err(err) => panic!("encode forward: {err}"),
        };
        assert_eq!(
            decode_relay_frame(&fwd, 0, 0, 0),
            Ok(RelayFrame::Forward {
                dst: b.peer_id(),
                src: a.peer_id(),
                payload: b"opaque-quic-bytes",
            })
        );
    }

    #[test]
    fn rejects_tampered_stale_oversized_and_corrupt_frames() {
        let a = keypair();
        let b = keypair();

        let (mut bad_sig, _) = match encode_relay_register(&a, 1_000) {
            Ok(pair) => pair,
            Err(err) => panic!("encode register: {err}"),
        };
        bad_sig[RELAY_REGISTER_LEN - 1] ^= 0xff;
        assert!(matches!(
            decode_relay_frame(&bad_sig, 1_000, 60, 15),
            Err(RelayFrameError::Identity(IdentityError::InvalidSignature))
        ));

        let (reg, _) = match encode_relay_register(&a, 1_000) {
            Ok(pair) => pair,
            Err(err) => panic!("encode register: {err}"),
        };
        assert_eq!(
            decode_relay_frame(&reg, 2_000, 60, 15),
            Err(RelayFrameError::StaleTimestamp)
        );
        assert_eq!(
            decode_relay_frame(&reg, 900, 60, 15),
            Err(RelayFrameError::FutureTimestamp)
        );

        let big = vec![0_u8; MAX_RELAY_PAYLOAD + 1];
        assert_eq!(
            encode_relay_forward(b.peer_id(), a.peer_id(), &big),
            Err(RelayFrameError::PayloadTooLarge)
        );

        assert!(matches!(
            decode_relay_frame(b"short", 0, 0, 0),
            Err(RelayFrameError::InvalidLength { .. })
        ));
        assert_eq!(
            decode_relay_frame(b"XXXX\x01\x02", 0, 0, 0),
            Err(RelayFrameError::InvalidMagic)
        );
        assert_eq!(
            decode_relay_frame(b"HDR1\x09\x02", 0, 0, 0),
            Err(RelayFrameError::UnsupportedVersion(9))
        );
        assert_eq!(
            decode_relay_frame(b"HDR1\x01\x7f", 0, 0, 0),
            Err(RelayFrameError::UnknownFrameKind(0x7f))
        );
    }
}
