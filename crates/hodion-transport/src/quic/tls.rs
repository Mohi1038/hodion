//! TLS 1.3 Raw Public Key (RFC 7250) authentication using Ed25519 keys.
//!
//! No X.509 certificates or Certificate Authorities are involved: each peer's
//! [`PeerId`] is encoded directly inside an RFC 8410 Ed25519
//! `SubjectPublicKeyInfo` DER structure and mutually verified inside the
//! TLS 1.3 handshake. 0-RTT early data is strictly disabled.

use std::sync::Arc;

use hodion_core::{DynamicAuthPolicy, Keypair, PeerId};
use rustls::client::AlwaysResolvesClientRawPublicKeys;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, aws_lc_rs, verify_tls13_signature_with_raw_key};
use rustls::server::AlwaysResolvesServerRawPublicKeys;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error as TlsError,
    PeerIncompatible, ServerConfig, SignatureAlgorithm, SignatureScheme, version::TLS13,
};
use rustls_pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};

use crate::error::TransportError;

/// Application-Layer Protocol Negotiation token for HODION v0.1.
pub(crate) const HODION_ALPN: &[u8] = b"hodion/0.1";

/// Placeholder SNI string passed to `quinn::Endpoint::connect`.
/// Identity verification relies exclusively on the pinned Ed25519 [`PeerId`],
/// never on DNS hostnames.
pub(crate) const HODION_SNI: &str = "hodion.invalid";

/// RFC 8410 DER header prefix for an Ed25519 `SubjectPublicKeyInfo` (12 bytes),
/// followed immediately by the 32-byte raw Ed25519 public key.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
const ED25519_SPKI_LEN: usize = ED25519_SPKI_PREFIX.len() + 32;

/// Encodes a [`PeerId`] as an RFC 8410 Ed25519 DER `SubjectPublicKeyInfo`.
pub(crate) fn encode_ed25519_spki(peer_id: &PeerId) -> Vec<u8> {
    let mut der = Vec::with_capacity(ED25519_SPKI_LEN);
    der.extend_from_slice(&ED25519_SPKI_PREFIX);
    der.extend_from_slice(peer_id.as_bytes());
    der
}

/// Decodes an RFC 8410 Ed25519 DER `SubjectPublicKeyInfo` into a [`PeerId`].
pub(crate) fn decode_ed25519_spki(der: &[u8]) -> Result<PeerId, TransportError> {
    if der.len() != ED25519_SPKI_LEN || der[..ED25519_SPKI_PREFIX.len()] != ED25519_SPKI_PREFIX {
        return Err(TransportError::InvalidPeerPublicKey);
    }
    let key_bytes: [u8; 32] = der[ED25519_SPKI_PREFIX.len()..]
        .try_into()
        .map_err(|_| TransportError::InvalidPeerPublicKey)?;
    Ok(PeerId::from_bytes(key_bytes))
}

#[derive(Debug)]
struct HodionSigningKey {
    keypair: Keypair,
    spki_der: Vec<u8>,
}

impl HodionSigningKey {
    fn new(keypair: Keypair) -> Self {
        let spki_der = encode_ed25519_spki(&keypair.peer_id());
        Self { keypair, spki_der }
    }
}

impl SigningKey for HodionSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if offered.contains(&SignatureScheme::ED25519) {
            Some(Box::new(HodionSigner {
                keypair: self.keypair.clone(),
            }))
        } else {
            None
        }
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.spki_der.as_slice()))
    }
}

#[derive(Debug)]
struct HodionSigner {
    keypair: Keypair,
}

impl Signer for HodionSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, TlsError> {
        Ok(self.keypair.sign(message).to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

fn make_certified_key(keypair: &Keypair) -> Arc<CertifiedKey> {
    let spki = encode_ed25519_spki(&keypair.peer_id());
    let signing_key = Arc::new(HodionSigningKey::new(keypair.clone()));
    Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(spki)],
        signing_key,
    ))
}

#[derive(Debug)]
struct HodionServerVerifier {
    expected_peer: PeerId,
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for HodionServerVerifier {
    fn requires_raw_public_keys(&self) -> bool {
        true
    }

    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let actual = decode_ed25519_spki(end_entity.as_ref())
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        if actual == self.expected_peer {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::PeerIncompatible(
            PeerIncompatible::Tls12NotOfferedOrEnabled,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        if dss.scheme != SignatureScheme::ED25519 {
            return Err(TlsError::PeerIncompatible(
                PeerIncompatible::NoSignatureSchemesInCommon,
            ));
        }
        let spki = SubjectPublicKeyInfoDer::from(cert.as_ref());
        verify_tls13_signature_with_raw_key(message, &spki, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

#[derive(Debug)]
struct HodionClientVerifier {
    auth_policy: DynamicAuthPolicy,
    algs: WebPkiSupportedAlgorithms,
}

impl ClientCertVerifier for HodionClientVerifier {
    fn requires_raw_public_keys(&self) -> bool {
        true
    }

    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        let actual = decode_ed25519_spki(end_entity.as_ref())
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        if self.auth_policy.is_allowed(&actual) {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(TlsError::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::PeerIncompatible(
            PeerIncompatible::Tls12NotOfferedOrEnabled,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        if dss.scheme != SignatureScheme::ED25519 {
            return Err(TlsError::PeerIncompatible(
                PeerIncompatible::NoSignatureSchemesInCommon,
            ));
        }
        let spki = SubjectPublicKeyInfoDer::from(cert.as_ref());
        verify_tls13_signature_with_raw_key(message, &spki, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

/// Returns the `aws-lc-rs` rustls crypto provider with post-quantum hybrid
/// key exchange (`X25519MLKEM768`) preferred when available.
fn aws_lc_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

/// Builds a server TLS 1.3 configuration using RFC 7250 Raw Public Keys with
/// mandatory mutual authentication and 0-RTT disabled.
pub(crate) fn build_server_tls_config(
    keypair: &Keypair,
    auth_policy: DynamicAuthPolicy,
) -> Result<ServerConfig, TransportError> {
    let provider = aws_lc_provider();
    let algs = provider.signature_verification_algorithms;
    let verifier = Arc::new(HodionClientVerifier { auth_policy, algs });
    let resolver = Arc::new(AlwaysResolvesServerRawPublicKeys::new(make_certified_key(
        keypair,
    )));

    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(|err| TransportError::TlsConfig(err.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![HODION_ALPN.to_vec()];
    cfg.max_early_data_size = 0;
    Ok(cfg)
}

/// Builds a client TLS 1.3 configuration pinning `expected_peer` via RFC 7250
/// Raw Public Keys with 0-RTT disabled.
pub(crate) fn build_client_tls_config(
    keypair: &Keypair,
    expected_peer: PeerId,
) -> Result<ClientConfig, TransportError> {
    let provider = aws_lc_provider();
    let algs = provider.signature_verification_algorithms;
    let verifier = Arc::new(HodionServerVerifier {
        expected_peer,
        algs,
    });
    let resolver = Arc::new(AlwaysResolvesClientRawPublicKeys::new(make_certified_key(
        keypair,
    )));

    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(|err| TransportError::TlsConfig(err.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_cert_resolver(resolver);
    cfg.alpn_protocols = vec![HODION_ALPN.to_vec()];
    cfg.enable_early_data = false;
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spki_roundtrip() {
        let peer = PeerId::from_bytes([0x5a_u8; 32]);
        let der = encode_ed25519_spki(&peer);
        assert_eq!(der.len(), ED25519_SPKI_LEN);
        let decoded = match decode_ed25519_spki(&der) {
            Ok(id) => id,
            Err(err) => panic!("SPKI decode failed: {err}"),
        };
        assert_eq!(decoded, peer);
    }

    #[test]
    fn spki_rejects_truncated_and_wrong_oid() {
        let peer = PeerId::from_bytes([0x7b_u8; 32]);
        let der = encode_ed25519_spki(&peer);

        assert!(matches!(
            decode_ed25519_spki(&der[..der.len() - 1]),
            Err(TransportError::InvalidPeerPublicKey)
        ));

        let mut wrong_oid = der;
        wrong_oid[8] ^= 0x01;
        assert!(matches!(
            decode_ed25519_spki(&wrong_oid),
            Err(TransportError::InvalidPeerPublicKey)
        ));
    }

    #[test]
    fn crypto_provider_enables_post_quantum_hybrid_kx() {
        let provider = aws_lc_provider();
        assert!(
            provider
                .kx_groups
                .iter()
                .any(|g| g.name() == rustls::NamedGroup::X25519MLKEM768),
            "expected X25519MLKEM768 in aws-lc-rs kx_groups: {:?}",
            provider
                .kx_groups
                .iter()
                .map(|g| g.name())
                .collect::<Vec<_>>()
        );

        let kp = match Keypair::generate() {
            Ok(k) => k,
            Err(err) => panic!("keygen failed: {err}"),
        };
        let server_cfg = match build_server_tls_config(
            &kp,
            DynamicAuthPolicy::new(hodion_core::PeerAuthPolicy::AllowAnyAuthenticated),
        ) {
            Ok(c) => c,
            Err(err) => panic!("server tls config failed: {err}"),
        };
        let client_cfg = match build_client_tls_config(&kp, kp.peer_id()) {
            Ok(c) => c,
            Err(err) => panic!("client tls config failed: {err}"),
        };
        assert_eq!(server_cfg.max_early_data_size, 0);
        assert!(!client_cfg.enable_early_data);
    }
}
