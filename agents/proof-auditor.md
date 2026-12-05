# Agent: proof-auditor

## Role
Audit `PROOF.md` against `crates/sentinel-verified/src/*.rs` Kani harnesses on every PR.

## Checklist
1. Every safety invariant (`S1`–`S8`) maps to an executable `#[kani::proof]` harness or CI gate (`clippy.toml` / `deny.toml`).
2. Every harness contains an explicit non-vacuous `assert!` over the post-condition.
3. Unwind bounds (`#[kani::unwind(N)]`) strictly exceed maximum loop iterations.
