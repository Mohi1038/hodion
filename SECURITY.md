# Security Policy

[![CI](https://github.com/Mohi1038/hodion/actions/workflows/ci.yml/badge.svg)](https://github.com/Mohi1038/hodion/actions/workflows/ci.yml)
[![Security](https://github.com/Mohi1038/hodion/actions/workflows/security.yml/badge.svg)](https://github.com/Mohi1038/hodion/actions/workflows/security.yml)

## Supported Versions

HODION is pre-`1.0`. Security fixes are targeted only at the latest released minor series:

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes (best-effort; developer preview) |
| `< 0.1.0` | No |

> **Audit Status:** HODION `v0.1.0` has **not** undergone an independent third-party cryptographic or security audit. An auditor-ready scope document is available in [docs/AUDIT_SCOPE.md](docs/AUDIT_SCOPE.md). Only **two non-code external gates** remain before `1.0.0`: independent third-party cryptographic audit sign-off and simultaneous physical dual-NIC field validation. Do not deploy HODION in safety-critical or high-value production environments until both gates are complete.

---

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities.

Instead, report vulnerabilities privately to the project maintainer at `b23cs1038@iitj.ac.in` (or via GitHub Private Security Advisories once enabled on the repository host), including:

1. A concise description of the vulnerability and affected crate/file.
2. Reproduction steps or a minimal proof-of-concept test.
3. Expected vs. observed security impact (reference the relevant class in [THREAT_MODEL.md](THREAT_MODEL.md) if applicable).
4. Any suggested remediation.

You should expect an acknowledgement within 7 days and a coordinated fix/disclosure plan based on severity.

---

## Cryptographic & Security Design Summary

HODION does not implement cryptographic primitives from scratch. Security builds on:

- **`ed25519-dalek 3` (`curve25519-dalek >= 5.1.0`)** — Ed25519 peer identities (`PeerId`) with strict signature verification (`verify_strict`) and `zeroize` on drop (resolves `RUSTSEC-2026-0620`).
- **`rustls 0.23` (`aws-lc-rs`, `prefer-post-quantum`)** — TLS 1.3 mutual authentication via RFC 7250 Raw Public Keys (RFC 8410 Ed25519 SPKI DER), **post-quantum hybrid key exchange (`X25519MLKEM768`) preferred**, and **0-RTT disabled**.
- **`quinn 0.11` & `noq 1.7`** — Standardized QUIC AEAD packet protection, replay protection, `PATH_CHALLENGE` / `PATH_RESPONSE` validation, and anti-amplification limits.
- **`getrandom 0.3`** — OS CSPRNG for key generation and opaque `SessionId`s.
- **Memory safety:** `#![forbid(unsafe_code)]` across all 4 crates and `unwrap_used = "deny"` workspace-wide.
- **Supply-chain checks:** `deny.toml` (`cargo-deny`) and `cargo-audit` run automatically in [`.github/workflows/security.yml`](.github/workflows/security.yml).
- **Fuzzing:** Six `cargo-fuzz` (`libFuzzer`) targets under `fuzz/fuzz_targets/` covering every untrusted `hodion-core` parser, scheduled nightly in `.github/workflows/fuzz.yml`.
- **Replay protection:** Bounded fail-closed `ReplayCache` (`crates/hodion-core/src/replay.rs`) rejects replayed signed `HDR1` `Register` frames in `RelayServer` (with `replay_rejected` stats) and replayed `LanBeacon` frames in `LanPeerLocator`.
- **Keypair storage & rotation:** `FileKeyStore` / `save_keypair_file` create owner-only (`0o600` on Unix) hex seed files, `MacosKeychainStore::save` pipes secrets over `/usr/bin/security -i` stdin (never in process `argv`) with strict validation/quoting, and temporary secret buffers are zeroized. `DynamicAuthPolicy` enables live peer allow-list grants and revocations without restarting a node.
- **Framing & relay defenses:** Redundant frames use the versioned `HXR1` header; `RelayServer` requires Ed25519-signed registrations with timestamp freshness windows and replay checks, validates source-address ownership on every `Forward` packet, enforces per-peer packet rate limits, `RelayClient` evicts idle loopback tunnels (`tunnel_idle_ttl`), and the relay never decrypts QUIC payloads.

For full threat classes, trust boundaries, assumptions, and out-of-scope threats (such as endpoint compromise, traffic analysis, and global PKI/revocation), see [THREAT_MODEL.md](THREAT_MODEL.md).
