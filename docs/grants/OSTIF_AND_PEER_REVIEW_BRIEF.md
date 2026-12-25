# OSTIF / Radically Open Security / Peer-Review Audit Brief

Ready-to-send scoping email and brief for **OSTIF** (https://ostif.org), **Radically Open Security**, academic security/cryptography labs, or experienced Rust networking peer reviewers.

Replace bracketed fields (`[Recipient]`, `[Your Name]`, `[your-email@example.com]`) before sending.

---

## Email Template

**Subject:** Audit / Security Review Request: HODION `v1.0.0-rc.1` (Rust, `#![forbid(unsafe_code)]`, ~4k LOC scope)

Hello `[Recipient / Team]`,

I am the maintainer of **HODION** (`https://github.com/Mohi1038/hodion`), an open-source (`MIT OR Apache-2.0`) Rust communication layer that decouples logical peer sessions from physical network interfaces using Ed25519 identity-pinned TLS 1.3 (`quinn 0.11` and `noq 1.7` / `draft-ietf-quic-multipath`) with post-quantum hybrid key exchange (`aws-lc-rs v1.20.0`, `X25519MLKEM768`).

We have frozen **`v1.0.0-rc.1`** (commit `e99f61b`, live on crates.io as `hodion 1.0.0-rc.1`) and are seeking `[an OSTIF-facilitated independent security audit / a focused security peer review]` prior to tagging final `v1.0.0`.

### Why the Scope Is Clean and Fast to Review (~1–2 Engineer-Weeks)

- **Zero custom cryptography:** Strictly reuses `ed25519-dalek 3.0` (`curve25519-dalek >= 5.1.0`), `rustls 0.23` (`aws-lc-rs`), RFC 7250 Raw Public Keys, and 0-RTT disabled.
- **Memory safety enforced:** `#![forbid(unsafe_code)]` and `unwrap_used = "deny"` across all 4 workspace crates.
- **Hardened baseline:** `10/10` CI/Security/Release checks green (`ubuntu`, `macos`, `windows`, Linux `netns` + `tc netem`, MSRV `1.89`, `cargo-deny`, `cargo-audit` with zero ignores).
- **Continuous fuzzing ready:** 6 `libFuzzer` targets (`32,182,904` native runs, `0` crashes), nightly GitHub Actions fuzzing, and Google OSS-Fuzz onboarding files under `fuzz/oss-fuzz/`.

### Exact Frozen Target & Documentation

- **Frozen tag / commit:** `https://github.com/Mohi1038/hodion/releases/tag/v1.0.0-rc.1` (`e99f61b`)
- **Audit scope & review questions:** `https://github.com/Mohi1038/hodion/blob/v1.0.0-rc.1/docs/AUDIT_SCOPE.md`
- **Threat model:** `https://github.com/Mohi1038/hodion/blob/v1.0.0-rc.1/THREAT_MODEL.md`
- **Architecture & ADRs:** `https://github.com/Mohi1038/hodion/blob/v1.0.0-rc.1/ARCHITECTURE.md`

### Security-Critical File List (`3,989` LOC Total, incl. Inline Tests/Docs)

| File | LOC | Focus Area |
| :--- | ---: | :--- |
| `crates/hodion-transport/src/quic/tls.rs` | 372 | RFC 7250 RPK verifiers, `DynamicAuthPolicy`, PQ KX, 0-RTT disabled |
| `crates/hodion-core/src/replay.rs` | 202 | Bounded fail-closed `ReplayCache` eviction & sizing |
| `crates/hodion/src/relay.rs` | 706 | Opaque `HDR1` relay DoS, rate caps, idle-tunnel eviction |
| `crates/hodion-core/src/relay.rs` | 426 | `HDR1` framing and strict Ed25519 signature checks |
| `crates/hodion/src/lan_discovery.rs` | 306 | Multicast LAN discovery & replay defense |
| `crates/hodion-core/src/discovery.rs` | 288 | Signed `LanBeacon` decoding |
| `crates/hodion-core/src/nat.rs` | 614 | RFC 5389 STUN codec & signed `PunchProbe` |
| `crates/hodion-core/src/dedup.rs` | 148 | `HXR1` framing & bounded FIFO deduplication |
| `crates/hodion/src/keystore.rs` | 364 | `FileKeyStore` & macOS Keychain `/usr/bin/security -i` stdin quoting |
| `crates/hodion/src/config.rs` | 563 | `NodeConfig` validation, `0o600` keypair files, zeroization |

### Priority Questions

1. Can `HodionServerVerifier` / `HodionClientVerifier` accept malformed RFC 8410 SPKI encodings, wrong signature schemes, or bypass `DynamicAuthPolicy`?
2. Can pre-RFC `noq 1.7` (`draft-ietf-quic-multipath`) path validation or `PATH_ABANDON` leak traffic or permit spoofing across interfaces?
3. Are `RelayServer` rate limits, registration TTLs, table bounds, and `ReplayCache` eviction resilient to spoofed UDP flood / amplification attacks?
4. Are there any injection, quoting, or secret-lifetime leaks in `MacosKeychainStore::save` or `save_keypair_file`?

### Out of Scope

Endpoint compromise, global PKI/revocation networks, traffic analysis / timing correlation, and cryptographic primitives inside upstream `ed25519-dalek` / `aws-lc-rs`.

We welcome either public findings published transparently as a security peer review or a formal audit report (we are also pursuing grant funding via NLnet). Please let me know if this is a good fit and what information would be helpful to proceed.

Best regards,
`[Your Name]`
`[your-email@example.com]`
https://github.com/Mohi1038/hodion
