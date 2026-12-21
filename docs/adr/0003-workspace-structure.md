# ADR 0003: Lean Four-Crate Workspace Layout

- **Status:** Accepted
- **Date:** 2026-12-21
- **Phase:** Phase 0

## Context

An initial conceptual proposal listed 7 crates (`hodion-core`, `hodion-identity`, `hodion-transport`, `hodion-path`, `hodion-session`, `hodion-scheduler`, `hodion-runtime`). Creating 7 crates before Phase 1 introduces premature abstraction boundaries, cross-crate type friction, and boilerplate while core behavior is still evolving.

## Decision

Start with **4 crates** aligned to genuine architectural boundaries:

1. **`hodion-core`** — Pure, sans-I/O domain types, explicit FSMs, and (later) deterministic scheduling policies. Zero async runtime, zero OS syscalls, `#![forbid(unsafe_code)]`.
2. **`hodion-net`** — Network interface descriptors and (Phase 2) platform-specific OS interface discovery, link watchers, and per-NIC socket binding. Localizes platform/FFI code.
3. **`hodion-transport`** — Transport capability contracts and (Phase 1/3/4) third-party QUIC / Multipath QUIC adapters. Isolates external transport churn.
4. **`hodion`** — Public developer-facing facade crate re-exporting foundational types and (Phase 1+) hosting Tokio runtime orchestration.

Extract additional crates (such as `hodion-scheduler` or `hodion-sim`) only when module size, compilation time, or independent reuse demonstrates a concrete need.

## Alternatives Considered

- **Single monolithic crate:** Blurs the sans-I/O vs. OS vs. transport boundaries and makes accidental coupling to Tokio/OS APIs too easy.
- **Immediate 7-crate split:** Prematurely freezes internal interfaces before Phase 1–4 behaviors are implemented and tested.

## Consequences

- Clean acyclic dependency graph (`hodion -> {hodion-net, hodion-transport, hodion-core}`, `hodion-transport -> hodion-core`; `hodion-net` remains dependency-free in Phase 0 until Phase 2 needs `hodion-core` types).
- Fast deterministic tests for `hodion-core` without runtime or OS setup.
- Minimal boilerplate during Phases 0–2.
