# ADR 0002: Ed25519 Peer Identity and Mutual TLS 1.3 Authentication

- **Status:** Accepted
- **Date:** 2026-12-21
- **Phase:** Phase 0 → Phase 1

## Context

HODION must identify peers independently of IP addresses, DNS names, and network interfaces, and must resist spoofing and session hijacking across network transitions without requiring a centralized Certificate Authority (CA).

## Decision

1. Define `PeerId` as a 32-byte **Ed25519 public key** (implemented in `hodion-core` as `PeerId([u8; 32])`).
2. In Phase 1, perform **mutual peer authentication directly inside the QUIC TLS 1.3 handshake** using pinned self-signed Ed25519 certificates or Raw Public Keys (RFC 7250), verifying directly that the remote peer possesses the private key corresponding to its claimed `PeerId`.
3. Never treat IP addresses, DNS records, or `PeerLocator` hints as proof of identity.
4. Keep 0-RTT disabled by default for non-idempotent application data to preserve strict replay protection.

## Alternatives Considered

- **Layer a separate Noise handshake above the transport:** Adds an extra handshake round trip, duplicates key exchange and AEAD state already provided by TLS 1.3 inside QUIC, and complicates binding transport path-validation keys to peer identity.
- **Standard WebPKI / CA-issued certificates:** Ties device-to-device connectivity to DNS names and external CAs, undermining ad-hoc, LAN, robotics, and offline-capable peer sessions.

## Consequences

- Zero CA dependency and zero extra authentication round trips.
- TLS 1.3 ephemeral ECDHE provides forward secrecy if a static Ed25519 identity key is later compromised.
- Key rotation and revocation protocols are explicitly deferred outside the Phase 1–4 core engine and documented as an open design item in `THREAT_MODEL.md`.
