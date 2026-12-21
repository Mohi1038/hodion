# ADR 0005: Select `noq` Over `tquic` for the Phase 4 Multipath QUIC Backend

- **Status:** Accepted (subject to Phase 4 scheduler-hook verification)
- **Date:** 2026-12-21
- **Phase:** Phase 2 evaluation spike → Phase 4 implementation

## Context

Per [ADR 0001](0001-transport-strategy.md), HODION began Phase 1 on mainline `quinn 0.11` (single-path RFC 9000 QUIC with connection migration) and scheduled a Phase 2/3 evaluation comparing the two leading Rust Multipath QUIC crates: **`noq`** (`n0-computer/noq`) and **`tquic`** (`tencent/tquic`).

Facts below were inspected directly from crates.io via `cargo info`:

| Criterion | `noq 1.7.0` | `tquic 1.6.0` |
| :--- | :--- | :--- |
| **License** | `MIT OR Apache-2.0` (matches HODION) | `Apache-2.0` only |
| **MSRV** | Rust `1.89` | Rust `1.70` |
| **TLS / Crypto Stack** | Pure-Rust `rustls` + `ring` (and optional `aws-lc-rs` / `ring-ml-kem`) | `cmake` build dependency + BoringSSL-oriented stack |
| **Async Runtime** | Native Tokio (`runtime-tokio`), plus `smol` / sans-I/O `noq-proto` + `noq-udp` | Poll/callback & C-FFI event-loop orientation |
| **RFC 7250 RPK Auth Reuse** | Direct fit with HODION's existing `rustls` Ed25519 RPK verifier | Requires rewriting mutual RPK auth against BoringSSL/FFI |
| **Platform & Tooling** | `fast-apple-datapath`, `qlog`, `bloom` | `qlog`, `h3`, `ffi`, `winapi` |
| **Scheduling Extension** | Derived from Quinn; requires verifying custom scheduler hookability in `noq-proto` before Phase 4 wire integration | Built-in `MultipathScheduler` trait abstractions |

## Decision

Select **`noq`** as the target Multipath QUIC backend behind `hodion-transport` for **Phase 4**, keeping mainline `quinn` for Phases 1–3 until Phase 4 integration begins.

Conditions attached to this decision:
1. Accept bumping workspace `rust-version` from `1.85` to **`1.89`** when `noq` is introduced in Phase 4 (current dev toolchain is `rustc 1.100.1`).
2. Keep `noq` and `rustls` types strictly private inside `hodion-transport` so upper crates remain insulated from draft API churn.
3. At the start of Phase 4, run a focused check confirming how `noq-proto` exposes per-path congestion/RTT metrics and custom packet/stream scheduler hooks for HODION's `StreamIntent` policies. If `noq-proto` blocks custom scheduling, re-evaluate upstream contribution vs. a `tquic` backend behind the same `hodion-transport` boundary.
4. Re-evaluate switching from `ring` to `aws-lc-rs` at the same milestone to address the `rustls 0.23.49` `ring::default_provider` post-quantum deprecation warning.

## Alternatives Considered

- **Select `tquic 1.6.0`:** Strong built-in multipath scheduler abstraction and lower MSRV, but requires `cmake` + BoringSSL builds, diverges from our native Tokio architecture, drops MIT dual-license compatibility, and forces rewriting our verified pure-Rust RFC 7250 Ed25519 RPK authentication.
- **Implement Multipath QUIC from scratch:** Rejected; duplicates substantial IETF specification work already implemented in `noq`/`tquic` and violates HODION's engineering discipline.

## Consequences

- Clean architectural and cryptographic continuity from `quinn` → `noq`.
- Minimal build toolchain requirements (no `cmake` required on contributor machines).
- MSRV rises from `1.85` to `1.89` in Phase 4.
- Custom scheduler hookability in `noq-proto` remains an explicit Phase 4 entry gate.
