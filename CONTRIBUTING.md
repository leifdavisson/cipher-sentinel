# Contributing to Cipher Sentinel

## Prerequisites
- [Rust](https://www.rust-lang.org/) (1.80+ stable)
- [Kani Rust Verifier](https://github.com/model-checking/kani) (`cargo install --locked kani-verifier && cargo kani setup`)
- [cargo-deny](https://github.com/EmbarkStudios/cargo-deny) (`cargo install --locked cargo-deny`)

## Required Pre-PR Checks
```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo deny check licenses bans
cargo kani -p sentinel-verified
```

## Licensing (`AGPL-3.0-only`)
By submitting a Pull Request, you agree that your contribution is licensed under the **GNU Affero General Public License v3.0 (`AGPL-3.0-only`)** while you retain copyright to your work (see `CLA.md`).
