# Project Governance & Code-First Review Policy (`GOVERNANCE.md`)

## Philosophy: Open to Everyone, Rigorous on the Code

`cipher-sentinel` welcomes issues, forks, and pull requests from **anyone**—no personal invitation, affiliation, or contributor vouching list is required to participate. Instead of gating *people*, we enforce automated, mathematical, and supply-chain due diligence on **the code itself**:

1. **Zero `unsafe` Rust (`Cargo.toml`):** `[workspace.lints.rust] unsafe_code = "forbid"` rejects any `unsafe` block at compile time.
2. **Capability-Gated Network I/O (`clippy.toml`):** `std::net::TcpStream`, `UdpSocket`, `TcpListener`, and `std::process::Command` are compiler-banned across all library and binary production crate targets outside `sentinel_scanner::net_shell` (`#![allow(clippy::disallowed_types)]` is permitted strictly inside `tests/` integration harnesses to bind local mock listeners and invoke the compiled CLI binary).
3. **Formal Verification ([Kani](https://github.com/model-checking/kani)):** Every PR runs bounded model checking on `crates/sentinel-verified` to prove connection budgets, rate limits, SSRF exclusions, and parser panic-freedom.
4. **Supply-Chain & License Vetting ([`cargo-vet`](https://github.com/mozilla/cargo-vet) + [`cargo-deny`](https://github.com/EmbarkStudios/cargo-deny)):** Every dependency in `Cargo.lock` is checked against audited registries from Mozilla, Google, ISRG, and the Bytecode Alliance (`supply-chain/`), and verified compatible with **`AGPL-3.0-only`**.
5. **No Opaque Binary Fixtures:** CI rejects binary blobs (`.bin`, `.der`, `.p12`, `.xz`, `.so`, `.exe`) in Git; test certificates and keys must be synthesized transparently in Rust test code.
6. **Protected `main` Branch & `CODEOWNERS`:** All changes merge via Pull Request with passing CI checks and `CODEOWNERS` review on safety-critical paths.
