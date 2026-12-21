# Research & Prior Art Analysis

> **Purpose:** Establish honestly what existing protocols and Rust ecosystems already solve, identify the real engineering gap HODION targets, and prevent reinventing solved mechanisms.

---

## 1. Summary Conclusion

HODION must **not** claim to invent cryptographic peer identity over QUIC or packet-level Multipath QUIC. Both already exist:

- **IETF Multipath QUIC (`draft-ietf-quic-multipath`)** progressed through `-21` into RFC Editor queue processing and specifies simultaneous multi-path framing over a single QUIC connection.
- **Rust implementations** (`noq` from n0-computer, `tquic` from Tencent) already implement Multipath QUIC drafts.
- **Iroh** already pairs Ed25519 peer identities with `noq` for NAT traversal and smooth relay-to-direct handover.

What remains **deliberately out of scope** in the transport standards and underserved in developer-facing Rust infrastructure is the **multi-interface control plane and intent-aware multipath session layer**:

1. Discovering local OS network interfaces dynamically, classifying them (type, metered/cost status, MTU, carrier state), and binding sockets per interface rather than relying on the OS default route.
2. Driving multipath scheduling from **application delivery intent** (`Interactive`, `Bulk`, `Redundant`, `Background`) combined with real transport telemetry and interface cost policy.
3. Enforcing **honest, explicit session continuity and degradation semantics** across heterogeneous transports and real interface failures.

---

## 2. Transport & Networking Prior Art

| Technology | What It Solves Well | Limitations Relative to HODION's Goal |
| :--- | :--- | :--- |
| **QUIC (RFC 9000)** | TLS 1.3 encryption & authentication, multiplexed streams without inter-stream head-of-line (HoL) blocking, unreliable datagrams (RFC 9221), client-initiated single-path connection migration (`PATH_CHALLENGE`/`PATH_RESPONSE`). | Single active path at a time; no simultaneous multi-interface aggregation or redundancy; no OS NIC discovery or per-interface binding; WebPKI/DNS-oriented defaults; blocked on UDP-hostile networks. |
| **Multipath QUIC (`draft-ietf-quic-multipath`, v21 / RFC Editor queue)** | Simultaneous use of multiple 4-tuples within one QUIC connection using explicit path identifiers, CID mappings, and independent per-path packet number spaces, RTT estimators, and congestion controllers. | **Explicitly leaves out of scope:** local interface discovery, address exchange/management policy, metered/cost awareness, path lifecycle policy, and application-intent traffic scheduling. |
| **MPTCP (RFC 8684)** | Kernel-level multipath across TCP subflows with coupled congestion control (e.g., LIA/OLIA). | Single ordered byte stream suffers HoL blocking when multiplexed; middlebox stripping on some networks; no built-in cryptographic peer identity; restricted OS availability (entitlement-gated on Apple platforms, limited general user-space APIs on Windows). |
| **Iroh (`n0`) + `noq`** *(Closest Rust prior art)* | Ed25519 `NodeId` identity, NAT traversal (QUIC-NAT-Traversal), relay fallback, and native Multipath QUIC via `noq` so direct and relay paths can overlap during transition. | Opinionated around P2P internet reachability (direct vs. relay handover tied to n0's discovery/relay architecture). Not focused on programmable multi-NIC aggregation, per-stream intent/redundancy policies across Ethernet + Wi-Fi + 5G + USB, metered-link avoidance, or non-UDP transport fallback. |
| **WireGuard / Tailscale** | Cryptographic peer identity, seamless L3 IP roaming (WireGuard), NAT traversal and DERP relays (Tailscale). | L3 tunnel requiring privileged TUN/UTUN interfaces; single active endpoint at a time (no concurrent multipath scheduling); no per-stream QoS or delivery intent; TCP-over-tunnel interactions. |
| **libp2p** | Self-certified `PeerId`, multi-transport negotiation (QUIC/TCP/WebRTC), Kademlia DHT and mDNS discovery. | Heavy framework coupling; treats connections primarily as independent streams/transports rather than a unified multi-NIC session; no built-in multi-interface health engine or intent-aware multipath scheduler. |
| **WebRTC (ICE/DTLS/SCTP)** | Mature browser interoperability and NAT traversal (STUN/TURN/ICE). | High stack complexity (SDP/ICE/DTLS/SCTP); poor multi-interface bandwidth aggregation; awkward runtime and memory footprint for non-browser Rust systems. |

---

## 3. Rust QUIC Crate Landscape

| Crate | Single-Path Migration | Concurrent Multipath QUIC | Key Engineering Trade-offs |
| :--- | :--- | :--- | :--- |
| **`quinn` (`quinn-rs/quinn`)** | Yes (RFC 9000) | No | Mature, widely audited, ergonomic Tokio integration (`quinn-proto` sans-I/O split). Selected for **Phase 1** behind `hodion-transport` (see [ADR-0001](docs/adr/0001-transport-strategy.md)). |
| **`noq` (`n0-computer/noq`)** | Yes | Yes (active draft implementation) | Quinn fork adding Multipath QUIC, QUIC Address Discovery (QAD), and QNT. Familiar async/sans-I/O architecture; tracks evolving draft specifications and therefore carries API churn risk. **Candidate A for Phase 2/3 spike.** |
| **`tquic` (`Tencent/tquic`)** | Yes | Yes (explicit MP-QUIC support) | High-performance Rust QUIC library with built-in multipath and C/C++ bindings. Heavier build footprint (BoringSSL-oriented ecosystem) and less native Tokio integration than Quinn-lineage crates. **Candidate B for Phase 2/3 spike.** |
| **`s2n-quic` (`aws/s2n-quic`)** | Yes | No | Highly modular provider model, strong testing and pacing; focused on single-path robustness and migration rather than concurrent multipath. |
| **`quiche` (`cloudflare/quiche`)** | Yes | No | Edge-proxy oriented low-level engine with C API; single-path RFC 9000/HTTP/3 focus. |
| **`neqo` (`mozilla/neqo`)** | Yes | No | Firefox-oriented standards compliance; not targeting experimental multipath drafts. |

---

## 4. Multipath Scheduling Prior Art & Caveats

Empirical networking literature consistently demonstrates that **using more paths does not automatically improve performance**:

- **MinRTT (lowest-RTT-first)**: Default baseline in many MP-QUIC/MPTCP stacks. Performs well when path capacities and RTTs are comparable, or under light load, but can still induce out-of-order receive-window stalls when a fast path fills its congestion window and overflows onto a much slower path.
- **Round-Robin / Weighted Round-Robin**: Simple to reason about and useful for testing, but severely degrades throughput and tail latency on asymmetric paths because faster paths wait for slower ones during ordered reassembly.
- **Redundant Scheduling**: Duplicates packets/messages across multiple paths to cut tail latency and survive transient loss. Appropriate only for small, latency-critical/control payloads (`StreamIntent::Redundant`); wasteful for bulk transfers and hostile to metered links.
- **BLEST (Blocking Estimation-Based MPTCP Scheduler)** & **ECF (Earliest Completion First)**: Explicitly avoid sending packets on a slow path if waiting for the fast path to open congestion window space would complete earlier — directly addressing asymmetric HoL blocking and receive-buffer bloat.

**Engineering implication for HODION:**
- Phase 4 must start with simple, inspectable baselines (`PrimaryBackup`, `MinRtt`, `Redundant`).
- More advanced schedulers (BLEST/ECF-style HoL-avoidance) must be **evaluated against single-path QUIC and MinRTT** under symmetric and asymmetric `tc netem` topologies before making any performance claim.

---

## 5. Key Architectural Lesson: Avoid Redundant Reliability Layers

A frequent anti-pattern in custom multipath systems is splitting one ordered application stream across multiple independent TCP or single-path QUIC connections and writing a custom sequence/reassembly/retransmission layer above them. This causes:

1. **Double congestion control** (upper scheduler fights per-connection CC loops).
2. **Double retransmission** (app-layer timers re-send data already in flight in L4 queues).
3. **Severe inter-path HoL blocking** and unbounded receiver reorder buffers under RTT asymmetry.

HODION avoids this by keeping **packet-level reliability, per-path congestion control, and concurrent multipath framing inside Multipath QUIC**, while confining HODION's own engine to the control plane: peer identity, OS interface discovery, path lifecycle and health classification, scheduling policy, failover, and session resumption.

---

## 6. Note on References & Verification

This analysis reflects publicly documented IETF drafts (`draft-ietf-quic-multipath` through `-21`, `draft-huitema-quic-qlog-multipath`, `draft-ietf-quic-receive-ts`) and Rust ecosystem architecture as of 2026. Before locking Phase 4's backend in the Phase 2/3 spike, `noq`, `tquic`, and the final RFC number/status of `draft-ietf-quic-multipath` must be re-verified directly against their current repositories and IETF datatracker entries.
