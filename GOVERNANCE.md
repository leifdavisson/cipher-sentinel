# Project Governance & Collaborator Guide (`GOVERNANCE.md`)

## Maintainers & Roles
- **Lead Maintainer:** `@leifdavisson` (`CODEOWNERS` steward for `sentinel-verified`, `sentinel-rules/data`, `deny.toml`, and `clippy.toml`).
- **Collaborators:** Invited contributors with triage or write access on feature branches. All merges into `main` go through Pull Requests with passing CI gates.

## Non-Negotiable Architectural Guardrails
1. **License Integrity (`AGPL-3.0-only`):** All contributions are licensed under `AGPL-3.0-only` (see [`CLA.md`](CLA.md)). Dependencies must pass `cargo deny check licenses` (permissive FSF-compatible crates only; zero legacy OpenSSL advertising clauses).
2. **Formal Safety Proofs ([Kani](https://github.com/model-checking/kani)):** Changes to `crates/sentinel-verified` must keep all `#[kani::proof]` harnesses passing and non-vacuous.
3. **Capability-Gated Network I/O:** Never weaken `clippy.toml` (`disallowed-types`)—`sentinel_scanner::net_shell` must remain the sole consumer of `std::net::TcpStream`.
