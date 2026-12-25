# NLnet Grant Proposal Draft — HODION Independent Security Audit & Dual-NIC Field Validation

> **Note on active funds:** The *NGI Zero Commons Fund* concluded its open calls in mid-2026. Check https://nlnet.nl/propose/ to select the currently open NLnet/NGI internet-infrastructure or security fund before submitting. Copy the sections below into the application form (~2-page equivalent) and replace the bracketed personal fields.

---

## Project Title
**HODION: Independent Security Audit & Real-World Multi-NIC Validation for Memory-Safe Identity-Addressed Multipath Communication**

## Applicant Details *(fill in on form)*
- **Name / Organization:** `[Your Name]` (independent open-source maintainer)
- **Repository:** https://github.com/Mohi1038/hodion
- **Frozen Release Candidate:** [`v1.0.0-rc.1`](https://github.com/Mohi1038/hodion/releases/tag/v1.0.0-rc.1) (commit `e99f61b`)
- **Published Packages:** https://crates.io/crates/hodion (`hodion`, `hodion-core`, `hodion-net`, `hodion-transport` — `1.0.0-rc.1`)
- **License:** Dual `MIT OR Apache-2.0`
- **Contact:** `[your-email@example.com]`
- **Requested Funding:** €25,000 *(adjust within €15,000–€35,000 depending on active call cap & auditor quote)*

---

## 1. Abstract / Project Summary

**HODION** is an open-source, pure-Rust communication layer (`#![forbid(unsafe_code)]`) that decouples logical peer sessions from physical IP addresses and network interfaces. Applications connect to an Ed25519 cryptographic `PeerId` once; HODION autonomously manages Wi-Fi, Ethernet, cellular, NAT traversal, and opaque encrypted relay transitions underneath using QUIC (`quinn 0.11`) and Multipath QUIC (`noq 1.7`, `draft-ietf-quic-multipath`) with post-quantum hybrid key exchange (`aws-lc-rs v1.20.0`, `X25519MLKEM768`).

`v1.0.0-rc.1` is already implemented, published on crates.io, fuzz-tested (`32.18M` executions, `0` crashes), and passing `10/10` CI/Security/Release checks across Linux, macOS, Windows, Linux `netns` + `tc netem`, MSRV `1.89`, `cargo-deny`, and `cargo-audit`. This grant funds the final two non-code gates required for an audit-certified **`v1.0.0`** open-source release:

1. **An independent third-party cryptographic and protocol security audit** (e.g., via Radically Open Security or an equivalent NLnet-designated auditor), followed by remediation and re-verification.
2. **Simultaneous physical dual-NIC field validation** across real Wi-Fi, Ethernet, and cellular hardware on Linux and macOS, publishing reproducible open benchmarks.

---

## 2. Problem Statement & Differentiation

Applications still inherit brittle IP-coupled transport paths. Switching networks drops sessions; running redundant links burns metered cellular data; existing developer libraries either expose raw transport plumbing or lack an integrated, memory-safe, identity-addressed multipath runtime with explicit capability contracts.

**What already works in HODION `v1.0.0-rc.1`:**
- **Zero custom cryptography:** Strictly reuses `ed25519-dalek 3.0` (`curve25519-dalek >= 5.1.0`), `rustls 0.23` (`aws-lc-rs`, `X25519MLKEM768`), RFC 7250 Raw Public Keys, and 0-RTT disabled.
- **Measured failover improvement:** **`779.6 ms`** multipath failover vs. `3,654.1 ms` single-path recovery (**4.7× faster**) on Linux 6.10 `netns` + `ip link down`.
- **JAHR Adaptive Hedged Scheduler (`ADR-0006`):** Cuts `p99` tail latency by **`-66.3%` to `-66.5%`** vs. `MinRtt` across `25,000` calibrated handoff samples (`51.9 ns`/decision) while using **3.4×–4× less metered cellular data** than unconditional redundancy and `0.0%` overhead on calm links.
- **Hardened untrusted edge:** Bounded fail-closed `ReplayCache`, rate-limited opaque `HDR1` relay with idle-tunnel eviction, `0o600` keypair files, and macOS Keychain writes piped via `/usr/bin/security -i` stdin (never `argv`).
- **Continuous fuzzing & supply chain:** 6 nightly `libFuzzer` targets (`32,182,904` native executions, `0` crashes), `cargo-deny`, and `cargo-audit` (`0` vulnerabilities / `0` ignores).

---

## 3. Exact Audit Scope (`3,989` Lines Total, Frozen at `v1.0.0-rc.1` / `e99f61b`)

| File | LOC *(incl. tests/docs)* | Responsibility |
| :--- | ---: | :--- |
| `crates/hodion-transport/src/quic/tls.rs` | 372 | RFC 7250 Raw Public Key verifiers, `aws-lc-rs` PQ KX, 0-RTT disabled |
| `crates/hodion-core/src/replay.rs` | 202 | Bounded fail-closed `ReplayCache` |
| `crates/hodion/src/relay.rs` | 706 | Opaque `HDR1` UDP relay server/client, rate caps, idle-tunnel eviction |
| `crates/hodion-core/src/relay.rs` | 426 | `HDR1` relay wire framing and Ed25519 verification |
| `crates/hodion/src/lan_discovery.rs` | 306 | Multicast LAN discovery runtime and replay cache integration |
| `crates/hodion-core/src/discovery.rs` | 288 | Signed `LanBeacon` framing and strict Ed25519 verification |
| `crates/hodion-core/src/nat.rs` | 614 | RFC 5389 STUN codec and signed `PunchProbe` verification |
| `crates/hodion-core/src/dedup.rs` | 148 | `HXR1` redundant framing and bounded FIFO deduplicator |
| `crates/hodion/src/keystore.rs` | 364 | `FileKeyStore` and macOS Keychain stdin quoting/zeroization |
| `crates/hodion/src/config.rs` | 563 | `NodeConfig` validation, `0o600` keypair persistence, zeroization |
| **Total security-critical surface** | **3,989** | Detailed review questions in `docs/AUDIT_SCOPE.md` |

---

## 4. Milestones & Deliverables

| Milestone | Deliverable | Budget |
| :--- | :--- | ---: |
| **M1 — External Audit** | Independent third-party review of `v1.0.0-rc.1` (`e99f61b`) covering the 10 files above plus pre-RFC `noq 1.7` interactions; public draft report delivered. | €16,000 |
| **M2 — Remediation & Re-verification** | Fix all `Critical`/`High`/`Medium` findings with regression tests; auditor re-verifies fix commits and publishes final signed PDF report in `docs/audits/`. | €4,500 |
| **M3 — Dual-NIC Field Validation** | Simultaneous physical Wi-Fi ↔ Ethernet ↔ cellular (4G/5G) tests across Linux and macOS hardware using `examples/physical_dual_nic.rs`; publish raw traces, outdoor handoff evaluation of JAHR, and updated `docs/BENCHMARKS.md`. | €3,000 |
| **M4 — `v1.0.0` Open-Source Release** | Publish final audited `v1.0.0` to GitHub Releases and crates.io with public audit report and reproducible test artifacts. | €1,500 |
| **Total** | | **€25,000** |

---

## 5. Open-Source & European Digital Commons Impact

HODION strengthens Europe's open internet infrastructure with a permissively licensed (`MIT OR Apache-2.0`), dependency-audited, post-quantum-ready Rust building block for resilient peer-to-peer applications, local-first collaboration, robotics, industrial edge systems, and decentralized services—avoiding proprietary relay lock-in and memory-unsafe C networking stacks. All audit reports, fixes, hardware validation scripts, and raw benchmark data will be published openly under `MIT OR Apache-2.0`.

---

## 6. Five-Minute Submission Checklist

1. Open https://nlnet.nl/propose/ and select an active open call aligned with internet infrastructure / privacy / security.
2. Fill in your legal name, country, email, and link to `https://github.com/Mohi1038/hodion`.
3. Paste Sections 1–5 into the proposal fields (check the active call's requested currency/range).
4. Attach or link `docs/AUDIT_SCOPE.md`, `THREAT_MODEL.md`, and `https://github.com/Mohi1038/hodion/releases/tag/v1.0.0-rc.1`.
5. Note in the form that **Google OSS-Fuzz onboarding** (`fuzz/oss-fuzz/`) and **32.18M clean fuzz runs** are already prepared.
