# Copyright (C) 2026 PopsPQC Contributors
# SPDX-License-Identifier: AGPL-3.0-only

.PHONY: all build release test lint fmt fmt-fix doc kani deny vet bench fuzz clean

all: fmt lint test doc deny vet

fuzz:
	POPSPQC_FUZZ_ITERS=1000000 cargo test --release -p popspqc-core --test parser_chaos_fuzzer -- --nocapture

build:
	cargo build --workspace

release:
	cargo build --release -p popspqc-cli --bin popspqc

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
	cargo kani -p popspqc-verified

deny:
	cargo deny check licenses bans sources

vet:
	cargo vet --locked

bench:
	cargo bench --workspace

clean:
	cargo clean
