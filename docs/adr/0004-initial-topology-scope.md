# ADR 0004: Initial Network Topology Scope (Direct / LAN / Reachable Endpoint)

- **Status:** Accepted
- **Date:** 2026-12-21
- **Phase:** Phase 0 → Phase 3

## Context

Full internet-wide P2P connectivity where both peers simultaneously sit behind restrictive symmetric NATs and roam at the same instant requires out-of-band rendezvous servers, holepunching coordination, and relay infrastructure. Building that in Phases 1–2 would divert engineering effort away from HODION's core problem: multi-interface path management, migration, and intent-driven multipath scheduling.

## Decision

1. Scope **Phases 1–3** to **direct IP, LAN, and at-least-one-reachable-endpoint** topologies (which directly cover loopback, local multi-NIC, robot/edge-to-controller, and client-to-server/gateway roaming).
2. Define a pluggable **`PeerLocator`** boundary (Phase 2) that resolves `PeerId -> candidate SocketAddr[]`, treating all locator output as untrusted hints verified solely by cryptographic authentication and active path validation.
3. Defer NAT holepunching and relay signaling to a future, optional locator/transport extension rather than making relay infrastructure mandatory in the core engine.

## Alternatives Considered

- **Build NAT traversal + relay infrastructure in Phases 1–2:** Substantially overlaps with existing systems (Iroh, Tailscale, WebRTC ICE/TURN) and delays validation of multi-NIC path control and scheduling.

## Consequences

- Keeps Phases 1–3 tightly focused on real multi-interface connectivity, failure detection, and migration.
- Explicitly documents the simultaneous-mobility/symmetric-NAT limitation rather than hiding it.
- Leaves a clean extension point (`PeerLocator`) for environments that need rendezvous later.
