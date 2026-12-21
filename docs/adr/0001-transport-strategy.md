# ADR 0001: Staged QUIC / Multipath QUIC Transport Strategy

- **Status:** Accepted
- **Date:** 2026-12-21
- **Phase:** Phase 0 → Phase 4

## Context

HODION requires an encrypted, multiplexed transport with low-overhead framing, datagram support, and (in Phase 4) concurrent multipath transmission across multiple 4-tuples with independent per-path congestion control.

Mainline `quinn` is mature and ergonomic with Tokio, supports RFC 9000 single-path connection migration, but does **not** natively support concurrent Multipath QUIC (`draft-ietf-quic-multipath`). Meanwhile, `noq` (Quinn fork by n0-computer) and `tquic` (Tencent) implement Multipath QUIC, but draft specifications are still settling into final RFC publication and APIs carry churn risk.

## Decision

1. Isolate all third-party transport code behind `hodion-transport` using explicit `TransportCapabilities` contracts (`concurrent_multipath`, `single_path_migration`, `datagrams`, `reconnect_only`).
2. Build **Phase 1** on mainline **`quinn`** to validate peer identity, session FSMs, bidirectional streams, datagrams, tracing, and single-path migration on a stable foundation.
3. Run a time-boxed **Phase 2/3 evaluation spike** comparing **`noq`** vs. **`tquic`** on:
   - Compliance with the current IETF Multipath QUIC specification
   - Per-path congestion/RTT/loss telemetry exposure
   - Custom scheduler hookability (required for `StreamIntent` policies)
   - Tokio runtime ergonomics & sans-I/O testability
   - Build dependencies, cross-platform support, and maintenance activity
4. Commit to a Multipath QUIC backend in a subsequent ADR before starting Phase 4.

## Alternatives Considered

- **Start directly on `noq`:** Avoids a later swap between Quinn-lineage crates, but couples Phases 1–2 to active draft/API churn before HODION's own session and OS-interface layers are proven.
- **Start directly on `tquic`:** Provides MP-QUIC immediately, but introduces heavier C/BoringSSL build complexity and less native Tokio integration before validating Phase 1 fundamentals.
- **Build a custom multipath reliability layer above TCP/multiple QUIC connections:** Rejected because it introduces double congestion control, double retransmission, and severe inter-path HoL blocking under asymmetric RTTs.

## Consequences

- Phase 1 ships faster with lower debugging ambiguity.
- Phase 4 requires integrating a second backend adapter behind `hodion-transport`, keeping our capability boundary genuinely honest and exercised.
