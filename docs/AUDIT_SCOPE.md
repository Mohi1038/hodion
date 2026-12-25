# Security Audit Scope (`docs/AUDIT_SCOPE.md`)

> **Audit Status:** **Scope prepared — independent third-party cryptographic and security audit has NOT yet been performed.** Do not treat HODION as audit-certified or deploy it in safety-critical / high-value production environments until an external review is completed and findings are resolved.

This document prepares the exact cryptographic inventory, trust boundaries, parser surface, fuzz coverage, and review questions for an independent security auditor examining **HODION**.

---

## 1. Cryptographic Dependencies & Algorithms

HODION implements **zero** custom cryptographic primitives.

| Component | Crate / Version | Algorithm / Standard | Key / Parameter Details |
| :--- | :--- | :--- | :--- |
| Peer identity & signatures | `ed25519-dalek 3` (`fast`, `zeroize`; `curve25519-dalek >= 5.1.0`) | Ed25519 (RFC 8032) | 32-byte seed & public key (`PeerId`); strict verification (`verify_strict`); resolves `RUSTSEC-2026-0620` |
| TLS 1.3 & QUIC crypto provider | `rustls 0.23` (`aws-lc-rs`, `prefer-post-quantum`, `std`) | TLS 1.3 + `aws-lc-rs` | **Post-quantum hybrid KX `X25519MLKEM768` preferred**; TLS 1.2 rejected |
| Mutual peer authentication | RFC 7250 Raw Public Keys | RFC 8410 Ed25519 SPKI DER | 12-byte fixed prefix + 32-byte raw key; no X.509/CA chain; SNI `"hodion.invalid"` |
| Single-path transport | `quinn 0.11` (`rustls-aws-lc-rs`) | QUIC v1 (RFC 9000 / 9001) | 0-RTT disabled (`max_early_data_size = 0`, `enable_early_data = false`) |
| Multipath transport | `noq 1.7` (`aws-lc-rs`, `rustls`) | `draft-ietf-quic-multipath` | Pre-RFC draft; 0-RTT disabled; per-path validation & `PATH_ABANDON` |
| OS CSPRNG | `getrandom 0.3` | Platform CSPRNG | Used for keypair generation, `SessionId`, nonces, STUN tx IDs |
| Secret erasure | `zeroize 1` | Best-effort memory wipe | Seed buffers, hex-encoded seeds, and file/Keychain temporary strings |

---

## 2. Trust Boundaries & Key Security Properties

1. **Untrusted Network Boundary:** All inbound UDP datagrams (QUIC packets, `LAN` beacons, STUN responses, NAT hole-punch probes, `HDR1` relay frames, and `HXR1` redundant frames) originate from untrusted peers/networks.
2. **Identity Pinning & Authorization (`crates/hodion-transport/src/quic/tls.rs`):**
   - `HodionServerVerifier` accepts only the exact pinned `expected_peer: PeerId`.
   - `HodionClientVerifier` enforces `client_auth_mandatory() == true` and queries live `DynamicAuthPolicy::is_allowed(&actual)` on every handshake.
   - `decode_ed25519_spki` requires exact length `44` bytes and exact 12-byte RFC 8410 Ed25519 OID header prefix.
3. **Replay & 0-RTT Resistance:**
   - TLS 1.3 0-RTT early data is unconditionally disabled on both client and server configs.
   - `LanBeacon` and `RelayFrame::Register` include signed Unix timestamps (checked against `max_age_secs` and `max_future_skew_secs`) and 64-bit random nonces.
   - `PunchProbe` binds both `sender` and `target` `PeerId`s under the sender's Ed25519 signature.
4. **Relay Server Hardening (`crates/hodion/src/relay.rs`):**
   - `RelayServer` is opaque/untrusted with plaintext: it never holds session keys and forwards only encrypted payloads up to `MAX_RELAY_PAYLOAD` (`1,400` bytes).
   - Every `Forward` packet must originate from the exact UDP `SocketAddr` previously authenticated by that `src` peer's signed `Register` frame.
   - Enforces registration TTL expiry and per-peer forwarding rate limits.
5. **Key Storage & Zeroization:**
   - `crates/hodion/src/config.rs` (`save_keypair_file` / `load_keypair_file`): owner-only `0o600` permissions on Unix, `sync_all()`, and `zeroize()` on temporary seed and hex buffers.
   - `crates/hodion/src/keystore.rs` (`FileKeyStore` / `MacosKeychainStore`): macOS Keychain invoked via `/usr/bin/security -i` stdin (secrets are **not** passed in process `argv`), with strict input validation/quoting, zero `unsafe` code, and buffer zeroization after decode/save.
6. **Memory Safety:**
   - `#![forbid(unsafe_code)]` in all 4 workspace crates (`hodion-core`, `hodion-net`, `hodion-transport`, `hodion`).
   - `unwrap_used = "deny"` workspace-wide.

---

## 3. Untrusted Parser Surface & `cargo-fuzz` Targets

Every untrusted parser in `hodion-core` has a dedicated `libFuzzer` harness under `fuzz/fuzz_targets/` and runs on a nightly schedule in `.github/workflows/fuzz.yml`:

| Parser / Codec | Source File | Fuzz Target | Invariants Checked |
| :--- | :--- | :--- | :--- |
| `PeerId::from_hex` | `crates/hodion-core/src/identity.rs` | `fuzz/fuzz_targets/peer_id_hex.rs` | No panic; valid parse roundtrips identically |
| `LanBeacon::decode_and_verify` | `crates/hodion-core/src/discovery.rs` | `fuzz/fuzz_targets/lan_beacon.rs` | Length/magic/version/port/timestamp/strict Ed25519 verification |
| `decode_binding_request` / `decode_binding_response` | `crates/hodion-core/src/nat.rs` | `fuzz/fuzz_targets/stun_codec.rs` | RFC 5389 header, cookie, attribute bounds, IPv4/IPv6 XOR decoding |
| `PunchProbe::decode_and_verify` | `crates/hodion-core/src/nat.rs` | `fuzz/fuzz_targets/punch_probe.rs` | Fixed 140-byte framing, peer pinning, strict Ed25519 verification |
| `decode_relay_frame` | `crates/hodion-core/src/relay.rs` | `fuzz/fuzz_targets/relay_frame.rs` | `HDR1` version/kind, `MAX_RELAY_PAYLOAD` cap, timestamp & signature checks |
| `decode_redundant_frame` + `RedundantDeduplicator` | `crates/hodion-core/src/dedup.rs` | `fuzz/fuzz_targets/redundant_frame.rs` | `HXR1` framing, slice bounds, duplicate suppression |

---

## 4. Recommended Focus Areas for External Auditors

1. **RFC 7250 Raw Public Key verification (`crates/hodion-transport/src/quic/tls.rs`):** Confirm `HodionServerVerifier` / `HodionClientVerifier` cannot accept malformed SPKI encodings, wrong signature schemes, or bypass `DynamicAuthPolicy`.
2. **Pre-RFC `noq 1.7` (`draft-ietf-quic-multipath`) interaction:** Confirm multipath path validation, `PATH_ABANDON`, and `open_path` cannot leak traffic or permit spoofing across interfaces.
3. **Relay DoS & amplification resistance (`crates/hodion/src/relay.rs`):** Verify rate limits, TTL eviction, table bounds, and signed registration replay behavior under adversarial UDP floods.
4. **LAN discovery & NAT hole-punching replay surface:** **Implemented & mutation-tested** — bounded fail-closed `ReplayCache` (`crates/hodion-core/src/replay.rs`) is wired into both `RelayServer` (`replay_cache_entries: 65_536`, `replay_rejected` metric) and `LanPeerLocator` (`replay_cache_entries: 16_384`), verified by `crates/hodion/tests/v05_production_hardening.rs`. Auditors should review eviction behavior and capacity sizing under spoofed-flood scenarios.
5. **Keystore secret exposure on macOS:** **Hardened** — `MacosKeychainStore::save` (`crates/hodion/src/keystore.rs`) now pipes secrets through `/usr/bin/security -i` stdin with `format_keychain_add_command` validation/quoting and buffer zeroization rather than passing `-w <secret>` in process `argv`. Auditors should review the command-quoting logic and error paths.
6. **Out-of-scope / known limitations:** Endpoint compromise, global PKI/revocation networks, traffic analysis / packet timing correlation, and side-channel guarantees beyond upstream `ed25519-dalek` / `aws-lc-rs`.

---

## 5. Audit Funding & Onboarding Resources

- **NLnet grant proposal draft:** [`docs/grants/NLNET_GRANT_PROPOSAL.md`](grants/NLNET_GRANT_PROPOSAL.md) (for open-source grant-funded independent security audits at https://nlnet.nl/propose/).
- **OSTIF / Radically Open Security / peer-review email brief:** [`docs/grants/OSTIF_AND_PEER_REVIEW_BRIEF.md`](grants/OSTIF_AND_PEER_REVIEW_BRIEF.md).
- **Google OSS-Fuzz onboarding package:** [`fuzz/oss-fuzz/`](../fuzz/oss-fuzz/README.md) (`project.yaml`, `Dockerfile`, `build.sh`).
