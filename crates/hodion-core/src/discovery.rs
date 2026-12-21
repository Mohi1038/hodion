//! Ed25519-signed LAN multicast discovery beacon codec.
//!
//! Every announcement carries a fixed 119-byte wire format signed by the
//! announcing peer's Ed25519 identity key. Receivers must still treat the
//! resulting socket address as an untrusted candidate hint (subject to
//! `EndpointFilterPolicy` and mutual TLS 1.3 authentication).

use std::net::Ipv4Addr;

use thiserror::Error;

use crate::identity::{IdentityError, Keypair, PeerId};

/// Default link-local IPv4 multicast group used for HODION LAN discovery.
pub const DEFAULT_LAN_MULTICAST_ADDR: Ipv4Addr = Ipv4Addr::new(239, 255, 72, 79);

/// Default UDP port used for HODION LAN multicast discovery.
pub const DEFAULT_LAN_DISCOVERY_PORT: u16 = 47_901;

/// Exact encoded byte length of a signed [`LanBeacon`].
///
/// Layout: `magic(4) | version(1) | peer_id(32) | port(2) | timestamp(8) |
/// nonce(8) | signature(64)`.
pub const LAN_BEACON_LEN: usize = 119;

const MAGIC: [u8; 4] = *b"HDN1";
const VERSION: u8 = 1;
const SIGNED_PREFIX_LEN: usize = 55;
const PEER_ID_OFFSET: usize = 5;
const PORT_OFFSET: usize = 37;
const TIMESTAMP_OFFSET: usize = 39;
const NONCE_OFFSET: usize = 47;
const SIGNATURE_OFFSET: usize = 55;

/// Error returned when encoding or verifying a [`LanBeacon`].
#[derive(Debug, Clone, Eq, PartialEq, Error)]
pub enum LanBeaconError {
    /// Datagram length did not equal [`LAN_BEACON_LEN`].
    #[error("invalid LAN beacon length: expected {expected} bytes, got {actual}")]
    InvalidLength {
        /// Expected exact length.
        expected: usize,
        /// Observed datagram length.
        actual: usize,
    },
    /// Magic prefix did not match `HDN1`.
    #[error("invalid LAN beacon magic prefix")]
    InvalidMagic,
    /// Protocol version byte is unsupported.
    #[error("unsupported LAN beacon version: {0}")]
    UnsupportedVersion(u8),
    /// Advertised UDP port was zero.
    #[error("invalid LAN beacon port: must be non-zero")]
    InvalidPort,
    /// Beacon timestamp is older than the allowed age window.
    #[error("stale LAN beacon timestamp")]
    StaleTimestamp,
    /// Beacon timestamp lies too far in the future.
    #[error("LAN beacon timestamp is too far in the future")]
    FutureTimestamp,
    /// Cryptographic randomness or signature verification failed.
    #[error(transparent)]
    Identity(#[from] IdentityError),
}

/// Verified payload of a signed HODION LAN discovery announcement.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct LanBeacon {
    /// Cryptographic identity of the announcing peer.
    pub peer_id: PeerId,
    /// UDP port on which the peer's QUIC endpoint is listening.
    pub port: u16,
    /// Unix epoch timestamp (seconds) recorded when the beacon was signed.
    pub timestamp_secs: u64,
    /// Random 64-bit nonce generated per beacon transmission.
    pub nonce: [u8; 8],
}

impl LanBeacon {
    /// Builds and Ed25519-signs a fixed-size LAN beacon datagram.
    ///
    /// # Errors
    ///
    /// Returns [`LanBeaconError::InvalidPort`] if `port == 0`, or
    /// [`LanBeaconError::Identity`] if OS randomness fails.
    pub fn encode_signed(
        keypair: &Keypair,
        port: u16,
        timestamp_secs: u64,
    ) -> Result<[u8; LAN_BEACON_LEN], LanBeaconError> {
        if port == 0 {
            return Err(LanBeaconError::InvalidPort);
        }
        let mut nonce = [0_u8; 8];
        getrandom::fill(&mut nonce)
            .map_err(|err| LanBeaconError::Identity(IdentityError::Randomness(err.to_string())))?;

        let mut buf = [0_u8; LAN_BEACON_LEN];
        buf[..4].copy_from_slice(&MAGIC);
        buf[4] = VERSION;
        buf[PEER_ID_OFFSET..PORT_OFFSET].copy_from_slice(keypair.peer_id().as_bytes());
        buf[PORT_OFFSET..TIMESTAMP_OFFSET].copy_from_slice(&port.to_be_bytes());
        buf[TIMESTAMP_OFFSET..NONCE_OFFSET].copy_from_slice(&timestamp_secs.to_be_bytes());
        buf[NONCE_OFFSET..SIGNATURE_OFFSET].copy_from_slice(&nonce);

        let sig = keypair.sign(&buf[..SIGNED_PREFIX_LEN]);
        buf[SIGNATURE_OFFSET..].copy_from_slice(&sig);
        Ok(buf)
    }

    /// Parses and strictly verifies a signed LAN beacon against the caller's
    /// freshness window.
    ///
    /// # Errors
    ///
    /// Returns [`LanBeaconError`] if framing, port, freshness, or the Ed25519
    /// signature fails verification.
    pub fn decode_and_verify(
        bytes: &[u8],
        now_secs: u64,
        max_age_secs: u64,
        max_future_skew_secs: u64,
    ) -> Result<Self, LanBeaconError> {
        if bytes.len() != LAN_BEACON_LEN {
            return Err(LanBeaconError::InvalidLength {
                expected: LAN_BEACON_LEN,
                actual: bytes.len(),
            });
        }
        if bytes[..4] != MAGIC {
            return Err(LanBeaconError::InvalidMagic);
        }
        let version = bytes[4];
        if version != VERSION {
            return Err(LanBeaconError::UnsupportedVersion(version));
        }

        let peer_bytes: [u8; 32] = bytes[PEER_ID_OFFSET..PORT_OFFSET].try_into().map_err(|_| {
            LanBeaconError::InvalidLength {
                expected: LAN_BEACON_LEN,
                actual: bytes.len(),
            }
        })?;
        let port_bytes: [u8; 2] =
            bytes[PORT_OFFSET..TIMESTAMP_OFFSET]
                .try_into()
                .map_err(|_| LanBeaconError::InvalidLength {
                    expected: LAN_BEACON_LEN,
                    actual: bytes.len(),
                })?;
        let ts_bytes: [u8; 8] = bytes[TIMESTAMP_OFFSET..NONCE_OFFSET]
            .try_into()
            .map_err(|_| LanBeaconError::InvalidLength {
                expected: LAN_BEACON_LEN,
                actual: bytes.len(),
            })?;
        let nonce: [u8; 8] = bytes[NONCE_OFFSET..SIGNATURE_OFFSET]
            .try_into()
            .map_err(|_| LanBeaconError::InvalidLength {
                expected: LAN_BEACON_LEN,
                actual: bytes.len(),
            })?;
        let sig: [u8; 64] =
            bytes[SIGNATURE_OFFSET..]
                .try_into()
                .map_err(|_| LanBeaconError::InvalidLength {
                    expected: LAN_BEACON_LEN,
                    actual: bytes.len(),
                })?;

        let port = u16::from_be_bytes(port_bytes);
        if port == 0 {
            return Err(LanBeaconError::InvalidPort);
        }
        let timestamp_secs = u64::from_be_bytes(ts_bytes);
        if timestamp_secs.saturating_add(max_age_secs) < now_secs {
            return Err(LanBeaconError::StaleTimestamp);
        }
        if timestamp_secs > now_secs.saturating_add(max_future_skew_secs) {
            return Err(LanBeaconError::FutureTimestamp);
        }

        let peer_id = PeerId::from_bytes(peer_bytes);
        peer_id.verify(&bytes[..SIGNED_PREFIX_LEN], &sig)?;

        Ok(Self {
            peer_id,
            port,
            timestamp_secs,
            nonce,
        })
    }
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
    fn signed_beacon_roundtrip_and_tamper_rejection() {
        let kp = keypair();
        let raw = match LanBeacon::encode_signed(&kp, 4433, 1_700_000_000) {
            Ok(b) => b,
            Err(err) => panic!("encode failed: {err}"),
        };
        assert_eq!(raw.len(), LAN_BEACON_LEN);

        let decoded = match LanBeacon::decode_and_verify(&raw, 1_700_000_010, 60, 15) {
            Ok(b) => b,
            Err(err) => panic!("verify failed: {err}"),
        };
        assert_eq!(decoded.peer_id, kp.peer_id());
        assert_eq!(decoded.port, 4433);
        assert_eq!(decoded.timestamp_secs, 1_700_000_000);

        let mut tampered_port = raw;
        tampered_port[PORT_OFFSET] ^= 0x01;
        assert!(matches!(
            LanBeacon::decode_and_verify(&tampered_port, 1_700_000_010, 60, 15),
            Err(LanBeaconError::Identity(IdentityError::InvalidSignature))
        ));

        let mut tampered_sig = raw;
        tampered_sig[LAN_BEACON_LEN - 1] ^= 0xff;
        assert!(matches!(
            LanBeacon::decode_and_verify(&tampered_sig, 1_700_000_010, 60, 15),
            Err(LanBeaconError::Identity(IdentityError::InvalidSignature))
        ));

        let other = keypair();
        let mut wrong_peer = raw;
        wrong_peer[PEER_ID_OFFSET..PORT_OFFSET].copy_from_slice(other.peer_id().as_bytes());
        assert!(matches!(
            LanBeacon::decode_and_verify(&wrong_peer, 1_700_000_010, 60, 15),
            Err(LanBeaconError::Identity(IdentityError::InvalidSignature))
        ));
    }

    #[test]
    fn rejects_invalid_framing_ports_and_timestamps() {
        let kp = keypair();
        assert_eq!(
            LanBeacon::encode_signed(&kp, 0, 100),
            Err(LanBeaconError::InvalidPort)
        );
        let raw = match LanBeacon::encode_signed(&kp, 5000, 1_000) {
            Ok(b) => b,
            Err(err) => panic!("encode failed: {err}"),
        };

        assert!(matches!(
            LanBeacon::decode_and_verify(&raw[..20], 1_000, 60, 15),
            Err(LanBeaconError::InvalidLength {
                expected: LAN_BEACON_LEN,
                actual: 20
            })
        ));
        assert_eq!(
            LanBeacon::decode_and_verify(&raw, 2_000, 60, 15),
            Err(LanBeaconError::StaleTimestamp)
        );
        assert_eq!(
            LanBeacon::decode_and_verify(&raw, 900, 60, 15),
            Err(LanBeaconError::FutureTimestamp)
        );

        let mut bad_magic = raw;
        bad_magic[0] = b'X';
        assert_eq!(
            LanBeacon::decode_and_verify(&bad_magic, 1_000, 60, 15),
            Err(LanBeaconError::InvalidMagic)
        );

        let mut bad_ver = raw;
        bad_ver[4] = 9;
        assert_eq!(
            LanBeacon::decode_and_verify(&bad_ver, 1_000, 60, 15),
            Err(LanBeaconError::UnsupportedVersion(9))
        );
    }
}
