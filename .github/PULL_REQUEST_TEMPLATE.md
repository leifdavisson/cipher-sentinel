# Pull Request Checklist

- [ ] Code is licensed under **GNU AGPLv3 (`AGPL-3.0-only`)** and I agree to `CLA.md`.
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes (zero `std::net` bypasses).
- [ ] `cargo test --workspace` passes.
- [ ] `cargo deny check licenses bans sources` passes.
- [ ] `cargo kani -p sentinel-verified` passes for any changes touching safety invariants.
