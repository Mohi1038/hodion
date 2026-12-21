# Contributing to HODION

Thank you for contributing to HODION. Because this repository is built as long-term systems infrastructure, contributions are held to strict engineering standards.

---

## Core Engineering Rules

1. **No fake implementations or stubs.** If a capability or platform path is not implemented, declare it honestly or return an explicit error — never simulate success.
2. **No benchmark theatre.** Benchmarks must compare equivalent workloads, record real hardware/OS/rustc metadata, and document caveats honestly (including cases where multipath is slower than single-path).
3. **No custom cryptography.** Rely strictly on audited crates (`ed25519-dalek`, `rustls`, `quinn`, `noq`, `getrandom`, `zeroize`).
4. **No `unsafe` code.** All 4 crates enforce `#![forbid(unsafe_code)]` and `unwrap_used = "deny"`.
5. **Honest maturity labels.** Keep `README.md`, `ROADMAP.md`, and crate docs synchronized with actual status: `Planned` → `Designed` → `Implemented` → `Tested` → `Benchmarked` → `Production-ready`.

---

## Testing Tiers

Clearly label which environment a test uses:

- **Tier 1 — Deterministic unit & simulation tests** (macOS / Linux / CI): pure sans-I/O FSMs, scheduler policies, and `hodion::sim::ImpairmentProxy` (not `netns`/`tc netem`).
- **Tier 2 — Linux network namespaces:** `scripts/netns_lab.sh` (`ip netns` + dual `veth` + `tc netem`; requires Linux and root privileges).
- **Tier 3 — Physical multi-NIC hardware tests:** real Ethernet, Wi-Fi, and cellular/USB-tether transitions with documented OS, NICs, and measured recovery times.

---

## Required Local Checks

Before submitting a change, run:

```bash
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
bash -n scripts/netns_lab.sh
```

Note: Rust `1.89+` (Edition 2024) is required. See [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md).

---

## Commit Hygiene

- Make small, **atomic commits** per logical change, fix, test, or doc update — do not bundle unrelated work or entire phases into one commit.
- Use clear imperative conventional commit subjects (e.g., `feat(core): ...`, `fix(transport): ...`, `test(hodion): ...`, `docs: ...`).
- Keep commit messages clean and concise with no unnecessary trailers.
