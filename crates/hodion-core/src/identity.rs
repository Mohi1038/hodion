//! Cryptographic peer identity types and authorization policy.
//!
//! Each peer is identified by its 32-byte Ed25519 public key ([`PeerId`]),
//! completely decoupled from IP addresses, ports, and network interfaces.
//! Key material is managed by [`Keypair`], which zeroizes secret bytes on drop
//! and redacts them in `Debug` output.

use alloc_or_std::BTreeSet;
use core::fmt;
use core::str::FromStr;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use thiserror::Error;
use zeroize::Zeroize;

mod alloc_or_std {
    pub(super) use std::collections::BTreeSet;
}

const PEER_ID_LEN: usize = 32;
const PEER_ID_HEX_LEN: usize = PEER_ID_LEN * 2;
const SHORT_HEX_BYTES: usize = 8;
const SIGNATURE_LEN: usize = 64;

/// Error returned when generating keys, accessing randomness, or verifying
/// Ed25519 identities and signatures.
#[derive(Debug, Clone, Eq, PartialEq, Error)]
pub enum IdentityError {
    /// The operating system CSPRNG failed to provide random bytes.
    #[error("failed to obtain cryptographic randomness: {0}")]
    Randomness(String),
    /// The 32-byte value is not a valid Ed25519 public key.
    #[error("invalid Ed25519 public key")]
    InvalidPublicKey,
    /// The Ed25519 signature did not verify strictly for the message and key.
    #[error("invalid Ed25519 signature")]
    InvalidSignature,
}

/// Error returned when parsing a [`PeerId`] from a hexadecimal string.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Error)]
pub enum PeerIdParseError {
    /// The input string did not contain exactly 64 hexadecimal characters.
    #[error("invalid peer id length: expected {expected} hex characters, got {actual}")]
    InvalidLength {
        /// Required length in ASCII bytes/characters (64).
        expected: usize,
        /// Observed length of the input string.
        actual: usize,
    },
    /// The input string contained a non-hexadecimal byte.
    #[error("invalid hexadecimal character at byte index {index}: 0x{byte:02x}")]
    InvalidHexChar {
        /// Zero-based byte offset of the invalid character.
        index: usize,
        /// Raw offending byte value.
        byte: u8,
    },
}

/// Ed25519 signing identity for a local HODION peer.
///
/// The underlying `ed25519_dalek::SigningKey` zeroizes its secret scalar on
/// drop. The [`fmt::Debug`] implementation intentionally redacts secret bytes.
pub struct Keypair(SigningKey);

impl Keypair {
    /// Generates a new random Ed25519 keypair using OS randomness.
    ///
    /// # Errors
    ///
    /// Returns [`IdentityError::Randomness`] if the OS CSPRNG fails.
    pub fn generate() -> Result<Self, IdentityError> {
        let mut seed = [0_u8; PEER_ID_LEN];
        getrandom::fill(&mut seed).map_err(|err| IdentityError::Randomness(err.to_string()))?;
        let signing_key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        Ok(Self(signing_key))
    }

    /// Reconstructs a keypair from raw 32-byte Ed25519 secret seed bytes.
    #[must_use]
    pub fn from_secret_bytes(bytes: [u8; PEER_ID_LEN]) -> Self {
        Self(SigningKey::from_bytes(&bytes))
    }

    /// Exports the raw 32-byte Ed25519 secret seed bytes.
    ///
    /// Callers must treat the returned bytes as sensitive secret key material
    /// and zeroize them once persisted or transferred.
    #[must_use]
    pub fn to_secret_bytes(&self) -> [u8; PEER_ID_LEN] {
        self.0.to_bytes()
    }

    /// Returns the public [`PeerId`] corresponding to this keypair.
    #[must_use]
    pub fn peer_id(&self) -> PeerId {
        PeerId::from_bytes(self.0.verifying_key().to_bytes())
    }

    /// Signs `message` using Ed25519 and returns the 64-byte signature.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; SIGNATURE_LEN] {
        self.0.sign(message).to_bytes()
    }
}

impl Clone for Keypair {
    fn clone(&self) -> Self {
        let mut bytes = self.0.to_bytes();
        let cloned = SigningKey::from_bytes(&bytes);
        bytes.zeroize();
        Self(cloned)
    }
}

impl fmt::Debug for Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Keypair({:?})", self.peer_id())
    }
}

/// Stable cryptographic identifier for a HODION peer.
///
/// A `PeerId` wraps a 32-byte Ed25519 public key and is completely decoupled
/// from IP addresses, ports, and network interfaces.
#[derive(Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct PeerId([u8; PEER_ID_LEN]);

impl PeerId {
    /// Constructs a `PeerId` from raw 32-byte Ed25519 public key bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; PEER_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the underlying 32-byte public key representation.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; PEER_ID_LEN] {
        &self.0
    }

    /// Encodes the full 32-byte identifier as 64 lowercase hexadecimal chars.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }

    /// Encodes the first 8 bytes (16 lowercase hex chars) for compact logging.
    #[must_use]
    pub fn short_hex(&self) -> String {
        encode_hex(&self.0[..SHORT_HEX_BYTES])
    }

    /// Parses a `PeerId` from exactly 64 ASCII hexadecimal characters.
    ///
    /// Both lowercase and uppercase hex digits are accepted.
    ///
    /// # Errors
    ///
    /// Returns [`PeerIdParseError::InvalidLength`] if `s.len() != 64`, or
    /// [`PeerIdParseError::InvalidHexChar`] if any byte is not ASCII hex.
    pub fn from_hex(s: &str) -> Result<Self, PeerIdParseError> {
        let input = s.as_bytes();
        if input.len() != PEER_ID_HEX_LEN {
            return Err(PeerIdParseError::InvalidLength {
                expected: PEER_ID_HEX_LEN,
                actual: input.len(),
            });
        }

        let mut bytes = [0_u8; PEER_ID_LEN];
        for (i, slot) in bytes.iter_mut().enumerate() {
            let hi_idx = i * 2;
            let lo_idx = hi_idx + 1;
            let hi = decode_nibble(input[hi_idx], hi_idx)?;
            let lo = decode_nibble(input[lo_idx], lo_idx)?;
            *slot = (hi << 4) | lo;
        }
        Ok(Self(bytes))
    }

    /// Strictly verifies an Ed25519 signature over `message` against this
    /// peer's public key, rejecting malleable signatures.
    ///
    /// # Errors
    ///
    /// Returns [`IdentityError::InvalidPublicKey`] if the bytes do not encode a
    /// valid Ed25519 curve point, or [`IdentityError::InvalidSignature`] if
    /// verification fails.
    pub fn verify(
        &self,
        message: &[u8],
        signature: &[u8; SIGNATURE_LEN],
    ) -> Result<(), IdentityError> {
        let verifying_key =
            VerifyingKey::from_bytes(&self.0).map_err(|_| IdentityError::InvalidPublicKey)?;
        let sig = Signature::from_bytes(signature);
        verifying_key
            .verify_strict(message, &sig)
            .map_err(|_| IdentityError::InvalidSignature)
    }
}

/// Authorization policy controlling which authenticated remote peers a
/// listening node accepts.
///
/// Regardless of policy, every remote peer must still cryptographically prove
/// possession of its Ed25519 private key during the TLS 1.3 handshake.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum PeerAuthPolicy {
    /// Accepts any remote peer that completes mutual Ed25519 authentication.
    AllowAnyAuthenticated,
    /// Accepts only remote peers whose [`PeerId`] appears in this allow-list.
    AllowList(BTreeSet<PeerId>),
}

impl PeerAuthPolicy {
    /// Constructs an [`Self::AllowList`] policy from an iterator of peer IDs.
    #[must_use]
    pub fn allow_list(peers: impl IntoIterator<Item = PeerId>) -> Self {
        Self::AllowList(peers.into_iter().collect())
    }

    /// Returns `true` if the given authenticated `peer_id` is authorized.
    #[must_use]
    pub fn is_allowed(&self, peer_id: &PeerId) -> bool {
        match self {
            Self::AllowAnyAuthenticated => true,
            Self::AllowList(allowed) => allowed.contains(peer_id),
        }
    }
}

/// Thread-safe, hot-reloadable wrapper around [`PeerAuthPolicy`] supporting
/// live peer allow-list grants, revocations, and policy replacements without
/// restarting a listening node.
///
/// Cloning shares the same underlying policy state. If the internal lock is
/// poisoned, [`Self::is_allowed`] fails closed (`false`).
#[derive(Debug, Clone)]
pub struct DynamicAuthPolicy(std::sync::Arc<std::sync::RwLock<PeerAuthPolicy>>);

impl DynamicAuthPolicy {
    /// Wraps an initial [`PeerAuthPolicy`].
    #[must_use]
    pub fn new(policy: PeerAuthPolicy) -> Self {
        Self(std::sync::Arc::new(std::sync::RwLock::new(policy)))
    }

    /// Returns `true` if `peer_id` is currently authorized (fails closed if
    /// poisoned).
    #[must_use]
    pub fn is_allowed(&self, peer_id: &PeerId) -> bool {
        self.0.read().is_ok_and(|policy| policy.is_allowed(peer_id))
    }

    /// Atomically replaces the active authorization policy.
    pub fn replace(&self, policy: PeerAuthPolicy) {
        if let Ok(mut guard) = self.0.write() {
            *guard = policy;
        }
    }

    /// Adds `peer_id` to an active [`PeerAuthPolicy::AllowList`], returning
    /// `true` if newly inserted.
    ///
    /// Returns `false` if the active policy is
    /// [`PeerAuthPolicy::AllowAnyAuthenticated`] (use [`Self::replace`] to
    /// switch to an allow-list explicitly).
    #[must_use]
    pub fn allow_peer(&self, peer_id: PeerId) -> bool {
        self.0.write().is_ok_and(|mut guard| match &mut *guard {
            PeerAuthPolicy::AllowList(set) => set.insert(peer_id),
            PeerAuthPolicy::AllowAnyAuthenticated => false,
        })
    }

    /// Removes `peer_id` from an active [`PeerAuthPolicy::AllowList`],
    /// returning `true` if it was present and removed.
    ///
    /// Returns `false` if the active policy is
    /// [`PeerAuthPolicy::AllowAnyAuthenticated`].
    #[must_use]
    pub fn revoke_peer(&self, peer_id: &PeerId) -> bool {
        self.0.write().is_ok_and(|mut guard| match &mut *guard {
            PeerAuthPolicy::AllowList(set) => set.remove(peer_id),
            PeerAuthPolicy::AllowAnyAuthenticated => false,
        })
    }

    /// Returns a cloned snapshot of the current [`PeerAuthPolicy`].
    ///
    /// Falls back to an empty allow-list (fail-closed) if the lock is
    /// poisoned.
    #[must_use]
    pub fn snapshot(&self) -> PeerAuthPolicy {
        self.0
            .read()
            .map_or_else(|_| PeerAuthPolicy::allow_list([]), |guard| guard.clone())
    }
}

impl From<[u8; PEER_ID_LEN]> for PeerId {
    fn from(bytes: [u8; PEER_ID_LEN]) -> Self {
        Self::from_bytes(bytes)
    }
}

impl FromStr for PeerId {
    type Err = PeerIdParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PeerId({}..)", self.short_hex())
    }
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(LUT[usize::from(b >> 4)]));
        out.push(char::from(LUT[usize::from(b & 0x0f)]));
    }
    out
}

fn decode_nibble(byte: u8, index: usize) -> Result<u8, PeerIdParseError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(PeerIdParseError::InvalidHexChar { index, byte }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_roundtrip_lowercase_and_uppercase() {
        let raw: [u8; 32] = core::array::from_fn(|i| u8::try_from(i).unwrap_or(0));
        let id = PeerId::from_bytes(raw);
        let lower = id.to_hex();
        assert_eq!(lower.len(), 64);
        assert_eq!(id.short_hex(), &lower[..16]);
        assert_eq!(id.to_string(), lower);
        assert_eq!(format!("{id:?}"), format!("PeerId({}..)", id.short_hex()));
        assert_eq!(PeerId::from_hex(&lower), Ok(id));
        assert_eq!(lower.to_ascii_uppercase().parse::<PeerId>(), Ok(id));
        assert_eq!(id.as_bytes(), &raw);
    }

    #[test]
    fn from_hex_rejects_invalid_length() {
        assert_eq!(
            PeerId::from_hex("abcd"),
            Err(PeerIdParseError::InvalidLength {
                expected: 64,
                actual: 4,
            })
        );
    }

    #[test]
    fn from_hex_rejects_invalid_character_with_index() {
        let mut s = "0".repeat(64);
        s.replace_range(13..14, "z");
        assert_eq!(
            PeerId::from_hex(&s),
            Err(PeerIdParseError::InvalidHexChar {
                index: 13,
                byte: b'z',
            })
        );
    }

    #[test]
    fn keypair_generate_sign_verify_and_redact_debug() {
        let kp1 = match Keypair::generate() {
            Ok(kp) => kp,
            Err(err) => panic!("keypair generation failed: {err}"),
        };
        let kp2 = match Keypair::generate() {
            Ok(kp) => kp,
            Err(err) => panic!("keypair generation failed: {err}"),
        };
        assert_ne!(kp1.peer_id(), kp2.peer_id());

        let secret = kp1.to_secret_bytes();
        let secret_hex = encode_hex(&secret);
        let debug_str = format!("{kp1:?}");
        assert!(!debug_str.contains(&secret_hex));
        assert_eq!(debug_str, format!("Keypair({:?})", kp1.peer_id()));

        let restored = Keypair::from_secret_bytes(secret);
        assert_eq!(restored.peer_id(), kp1.peer_id());

        let msg = b"hodion phase 1 identity proof";
        let sig = kp1.sign(msg);
        assert_eq!(kp1.peer_id().verify(msg, &sig), Ok(()));
        assert_eq!(
            kp1.peer_id().verify(b"tampered", &sig),
            Err(IdentityError::InvalidSignature)
        );
        assert_eq!(
            kp2.peer_id().verify(msg, &sig),
            Err(IdentityError::InvalidSignature)
        );

        let mut bad_sig = sig;
        bad_sig[0] ^= 0xff;
        assert_eq!(
            kp1.peer_id().verify(msg, &bad_sig),
            Err(IdentityError::InvalidSignature)
        );
    }

    #[test]
    fn peer_auth_policy_enforces_allow_list() {
        let a = PeerId::from_bytes([1_u8; 32]);
        let b = PeerId::from_bytes([2_u8; 32]);
        let any = PeerAuthPolicy::AllowAnyAuthenticated;
        assert!(any.is_allowed(&a));
        assert!(any.is_allowed(&b));

        let restricted = PeerAuthPolicy::allow_list([a]);
        assert!(restricted.is_allowed(&a));
        assert!(!restricted.is_allowed(&b));
    }

    #[test]
    fn dynamic_auth_policy_supports_live_grant_revoke_and_replace() {
        let a = PeerId::from_bytes([1_u8; 32]);
        let b = PeerId::from_bytes([2_u8; 32]);

        let policy = DynamicAuthPolicy::new(PeerAuthPolicy::allow_list([]));
        let shared = policy.clone();
        assert!(!shared.is_allowed(&a));

        assert!(policy.allow_peer(a));
        assert!(!policy.allow_peer(a));
        assert!(shared.is_allowed(&a));
        assert!(!shared.is_allowed(&b));

        assert!(policy.revoke_peer(&a));
        assert!(!policy.revoke_peer(&a));
        assert!(!shared.is_allowed(&a));

        policy.replace(PeerAuthPolicy::AllowAnyAuthenticated);
        assert!(shared.is_allowed(&a));
        assert!(shared.is_allowed(&b));
        assert!(!policy.allow_peer(a));
        assert!(!policy.revoke_peer(&a));
        assert_eq!(shared.snapshot(), PeerAuthPolicy::AllowAnyAuthenticated);
    }
}
