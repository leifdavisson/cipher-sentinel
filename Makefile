# Copyright (C) 2026 Cipher Sentinel Contributors
# SPDX-License-Identifier: AGPL-3.0-only

.PHONY: all build release test lint fmt fmt-fix doc kani deny vet bench fuzz clean

all: fmt lint test doc deny vet

fuzz:
	SENTINEL_FUZZ_ITERS=1000000 cargo test --release -p sentinel-core --test parser_chaos_fuzzer -- --nocapture

build:
	cargo build --workspace

release:
	cargo build --release -p sentinel-cli --bin sentinel

test:
	cargo test --workspace

lint:
	cargo clippy --workspace --all-targets -- -D warnings

fmt:
	cargo fmt --all -- --check

fmt-fix:
	cargo fmt --all

doc:
	RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

kani:
	cargo kani -p sentinel-verified

deny:
	cargo deny check licenses bans sources

vet:
	cargo vet --locked

bench:
	cargo bench --workspace

clean:
	cargo clean
