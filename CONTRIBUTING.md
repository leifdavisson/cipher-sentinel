# Contributing to Cipher Sentinel

## Prerequisites
- [Rust](https://www.rust-lang.org/) (1.89+ stable)
- [Kani Rust Verifier](https://github.com/model-checking/kani) (`cargo install --locked kani-verifier && cargo kani setup`)
- [cargo-deny](https://github.com/EmbarkStudios/cargo-deny) (`cargo install --locked cargo-deny`)
- [cargo-vet](https://github.com/mozilla/cargo-vet) (`cargo install --locked cargo-vet`)

## Required Pre-PR Checks
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo test --workspace
cargo deny check licenses bans sources advisories
cargo vet --locked
cargo kani -p sentinel-verified
```

## Licensing (`AGPL-3.0-only`)
By submitting a Pull Request, you agree that your contribution is licensed under the **GNU Affero General Public License v3.0 (`AGPL-3.0-only`)** while you retain copyright to your work (see `CLA.md`).
