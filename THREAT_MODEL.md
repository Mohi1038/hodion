# Threat Model

> **Status:** Phase 0 Baseline Security Design. This model must be updated as each phase introduces real cryptographic, network, and transport code.

---

## 1. Security Goals & Assets

HODION protects:
1. **Peer identity integrity** — A peer must cryptographically prove possession of the Ed25519 private key matching its `PeerId`.
2. **Session confidentiality & integrity** — Application streams, datagrams, and HODION control metadata must be encrypted and authenticated end-to-end.
3. **Session continuity safety** — Path additions, migrations, and resumptions must never allow an attacker to divert, hijack, or inject into an existing session.
4. **Availability & resource bounds** — Unauthenticated or malicious peers must not trivially exhaust memory, CPU, sockets, or third-party bandwidth (reflection/amplification).
5. **Policy enforcement** — Metered/privacy constraints (e.g., interface binding rules) must not be violated by unvalidated path suggestions.

---

## 2. Trust Boundaries

| Boundary | Trusted Side | Untrusted Side |
| :--- | :--- | :--- |
| **Network wire** | Local host kernel & HODION process | All networks, Wi-Fi APs, cellular carriers, NATs, routers, middleboxes (active Dolev-Yao attacker model) |
| **Remote peer** | Local cryptographic key material & policy | Any remote `PeerId` until authenticated; even authenticated peers are untrusted regarding resource limits and protocol framing |
| **Peer discovery (`PeerLocator`)** | Local `PeerId` allowlist / expected target | Discovery hints, DNS responses, LAN broadcasts, or future relay announcements (treated strictly as untrusted candidate addresses) |
| **OS interface metadata** | Best-effort local OS signals | External network announcements (e.g., captive portals, spoofed DHCP/RA) |

---

## 3. Threat Analysis (9 Core Classes)

| # | Threat | Attack Vector | Planned / Required Mitigation | Target Phase |
| :- | :--- | :--- | :--- | :--- |
| 1 | **Peer Impersonation** | Attacker presents a spoofed IP, hostname, or self-signed cert claiming a victim's `PeerId`. | Mutual TLS 1.3 authentication inside QUIC using pinned Ed25519 public keys / RFC 7250 Raw Public Keys (`PeerId` IS the 32-byte public key). Reject handshake on any key mismatch; never trust IP or `PeerLocator` data as identity proof. | Phase 1 |
| 2 | **Session Hijacking** | On-path or off-path attacker injects packets with guessed connection IDs or steals session state after IP change. | AEAD packet protection tied to TLS 1.3 session keys, unpredictable Connection IDs, cryptographic validation on every new path, and mandatory signature/PSK-bound verification for session resumption. | Phase 1–3 |
| 3 | **Replay Attacks** | Attacker captures and replays prior handshake packets, path probes, or application messages. | TLS 1.3 ephemeral Diffie-Hellman key exchange (nonces + transcripts), QUIC packet-number replay protection, fresh random 64-bit `PATH_CHALLENGE` tokens per probe. **Default: disable 0-RTT for non-idempotent application data** (or require explicit opt-in with warnings). | Phase 1–3 |
| 4 | **Denial of Service & Amplification** | Attacker spoofs victim's source IP to reflect large handshake/probe replies, or floods connection attempts. | Rely on QUIC's mandatory 3× anti-amplification limit before source address validation, `RETRY` / stateless address validation tokens under load, and strict rate limits + exponential backoff on active path probes. | Phase 1–3 |
| 5 | **Malicious Peers** | An authenticated peer abuses flow control, opens unbounded streams, stalls reading, or advertises bogus candidate paths (SSRF/internal LAN scanning). | Enforce strict per-session/per-peer stream count and receive-window caps, idle timeouts, and candidate-address policy filters (reject invalid/disallowed ranges such as loopback or unauthorized private subnets when policy forbids). | Phase 1–4 |
| 6 | **Resource Exhaustion** | Flood of unauthenticated handshakes, candidate paths, or out-of-order multipath packets exhausts RAM, FDs, or CPU. | Global and per-peer caps on concurrent handshakes, sessions, candidate paths per session, and reorder buffer memory; bounded queues; explicit cleanup on `Closed` state transition (verified in tests). | Phase 1–5 |
| 7 | **Malformed Packets & Frames** | Crafted packets/frames trigger panics, integer overflows, or infinite loops in parsers or FSMs. | `#![forbid(unsafe_code)]` in `hodion-core` and `hodion`, `unwrap_used = "deny"`, explicit error handling, vetted QUIC parsers (`quinn`/`noq`/`tquic`), and **cargo-fuzz** coverage of any HODION control framing and state machines. | Phase 0–5 |
| 8 | **Unauthorized Path Changes** | Attacker induces fake link change, spoofed candidate address, or forces traffic onto a hostile/metered path. | No traffic shifts onto a path until it passes cryptographic `PATH_CHALLENGE`/`PATH_RESPONSE` validation over the live session keys (state machine enforces `Candidate → Validating → Active`). Require explicit policy authorization before using metered or untrusted interfaces. | Phase 2–4 |
| 9 | **Key Compromise** | Local Ed25519 private key is leaked or stolen from disk/memory. | TLS 1.3 ephemeral ECDHE provides **forward secrecy** for past recorded sessions even if the static Ed25519 identity key is later compromised. File-system permissions and OS keyring integration hooks documented in Phase 6; explicit key-rotation/revocation story to be designed before v1.0 (see Assumptions). | Phase 1 / Phase 6 |

---

## 4. Security Assumptions

- **Cryptographic primitives:** HODION relies strictly on established, audited crates (RustCrypto/ring/aws-lc-rs via TLS 1.3 and Ed25519) — never custom cryptography.
- **Entropy:** Secure OS randomness (`getrandom` / OS CSPRNG) is available for key generation, nonces, and path tokens.
- **Host integrity:** The local OS kernel, memory space, and process executing HODION are trusted.
- **Clock monotonicity:** `std::time::Instant` / monotonic clocks are used for RTT, timeouts, and backoff (never wall-clock time).

---

## 5. Out-of-Scope Threats (Phase 0–5)

- **Endpoint compromise / malware** running inside the same OS privilege boundary.
- **Traffic analysis / metadata privacy against global passive observers** (packet sizes, timing, and visible source/destination IP headers are inherently exposed on direct paths; HODION is not an onion-routing anonymity network).
- **Hardware side-channel attacks** on host CPUs.
- **Automatic global PKI / decentralized key revocation** (applications supply their own trust/allowlist policy; formal key rotation protocol is deferred beyond the Phase 1–4 core engine).
- **Post-quantum key agreement** (deferred to underlying TLS 1.3 stack support when standardized and widely deployed in Rust TLS crates).

---

## 6. Verification Plan for Security Controls

- **Phase 1:** Automated tests confirming untrusted/mismatched `PeerId` handshakes are rejected, malformed hex IDs fail cleanly, and closed sessions release tasks/handles.
- **Phase 2–3:** Tests confirming unvalidated candidate paths cannot carry application data, anti-amplification limits hold on unvalidated probes, and `PeerLocator` injection of disallowed addresses is filtered by policy.
- **Phase 5:** Fuzzing (`cargo-fuzz`) of any custom wire framing and FSM event sequences, plus resource-exhaustion stress tests (connection floods, path churn floods, asymmetric slow-reader attacks).
