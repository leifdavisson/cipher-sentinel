#!/usr/bin/env bash
# Copyright (C) 2026 Cipher Sentinel Contributors
# SPDX-License-Identifier: AGPL-3.0-only
#
# Cross-compiles standalone binaries using 100% open-source toolchains (Rust + Zig):
# - Linux x86_64 static musl (x86_64-unknown-linux-musl)
# - Linux ARM64 static musl (aarch64-unknown-linux-musl)
# - Windows x86_64 standalone .exe (x86_64-pc-windows-gnu via Zig MinGW-w64)
# - Verifies Windows ARM64 & macOS Intel/Apple Silicon compilation via `cargo check`
# Packages AGPL-3.0-only §6 compliant release bundles with SHA256SUMS in dist/.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

export PATH="$HOME/.cargo/bin:$HOME/.local/opt/zig:$PATH"

DIST_DIR="$ROOT_DIR/dist"
rm -rf "$DIST_DIR"
mkdir -p "$DIST_DIR"

echo "==> [1/5] Building static Linux x86_64 (x86_64-unknown-linux-musl)..."
cargo zigbuild --release --target x86_64-unknown-linux-musl -p sentinel-cli --bin sentinel

echo "==> [2/5] Building static Linux ARM64 (aarch64-unknown-linux-musl)..."
cargo zigbuild --release --target aarch64-unknown-linux-musl -p sentinel-cli --bin sentinel

echo "==> [3/5] Building standalone Windows x86_64 .exe (x86_64-pc-windows-gnu via Zig)..."
rustup target add x86_64-pc-windows-gnu >/dev/null 2>&1 || true
cargo zigbuild --release --target x86_64-pc-windows-gnu -p sentinel-cli --bin sentinel

echo "==> [4/5] Verifying Windows ARM64 & macOS Intel/Apple Silicon targets (cargo check)..."
cargo check --release --target aarch64-pc-windows-msvc -p sentinel-cli --bin sentinel
cargo check --release --target x86_64-apple-darwin -p sentinel-cli --bin sentinel
cargo check --release --target aarch64-apple-darwin -p sentinel-cli --bin sentinel

echo "==> [5/5] Packaging AGPL-3.0-only §6 release bundles..."
package_unix() {
  local target="$1"
  local name="$2"
  local stage="$DIST_DIR/stage-$name"
  mkdir -p "$stage"
  cp "target/$target/release/sentinel" "$stage/sentinel"
  cp LICENSE SOURCE_OFFER.md THIRD_PARTY_NOTICES.md README.md CHANGELOG.md "$stage/"
  cp "target/$target/release/sentinel" "$DIST_DIR/sentinel-$name"
  tar -C "$stage" -czf "$DIST_DIR/sentinel-$name.tar.gz" .
  rm -rf "$stage"
}

package_win() {
  local target="$1"
  local name="$2"
  local stage="$DIST_DIR/stage-$name"
  mkdir -p "$stage"
  cp "target/$target/release/sentinel.exe" "$stage/sentinel.exe"
  cp LICENSE SOURCE_OFFER.md THIRD_PARTY_NOTICES.md README.md CHANGELOG.md "$stage/"
  cp "target/$target/release/sentinel.exe" "$DIST_DIR/sentinel-$name.exe"
  (cd "$stage" && zip -q -r "$DIST_DIR/sentinel-$name.zip" .)
  rm -rf "$stage"
}

package_unix "x86_64-unknown-linux-musl" "linux-x86_64"
package_unix "aarch64-unknown-linux-musl" "linux-aarch64"
package_win "x86_64-pc-windows-gnu" "windows-x86_64"

(
  cd "$DIST_DIR"
  sha256sum sentinel-*.tar.gz sentinel-*.zip sentinel-linux-* sentinel-windows-*.exe > SHA256SUMS
)

echo "==> Build complete! Artifacts in $DIST_DIR:"
ls -lh "$DIST_DIR"
