# Copyright (C) 2026 Cipher Sentinel Contributors
# SPDX-License-Identifier: AGPL-3.0-only
#
# Multi-stage hardened static build for cipher-sentinel.
# Produces a minimal, non-root container containing ONLY the static musl binary,
# CA certificates (optional metadata), and AGPL-3.0-only license & source notices.

FROM rust:alpine AS builder

RUN apk add --no-cache musl-dev ca-certificates python3 py3-jsonschema && \
    rustup component add clippy

WORKDIR /src
COPY Cargo.toml Cargo.lock clippy.toml deny.toml LICENSE SOURCE_OFFER.md THIRD_PARTY_NOTICES.md ./
COPY schemas ./schemas
COPY scripts ./scripts
COPY crates ./crates

# Enforce clippy disallowed-types gate and compile static musl binary
RUN cargo clippy --workspace --all-targets -- -D warnings && \
    cargo test --workspace && \
    cargo build --release -p sentinel-cli --bin sentinel

FROM scratch

LABEL org.opencontainers.image.title="cipher-sentinel" \
      org.opencontainers.image.description="Provable-safe cryptographic & PQC cipher inventory scanner" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.source="https://github.com/leifdavisson/cipher-sentinel"

# Embed AGPL-3.0-only license & Corresponding Source offer inside the image (§6 compliance)
COPY --from=builder /src/LICENSE /usr/share/licenses/cipher-sentinel/LICENSE
COPY --from=builder /src/SOURCE_OFFER.md /usr/share/licenses/cipher-sentinel/SOURCE_OFFER.md
COPY --from=builder /src/THIRD_PARTY_NOTICES.md /usr/share/licenses/cipher-sentinel/THIRD_PARTY_NOTICES.md
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /src/target/release/sentinel /usr/local/bin/sentinel

# Run strictly as unprivileged non-root UID/GID 65532 (nobody/nonroot)
USER 65532:65532
WORKDIR /scan

ENTRYPOINT ["/usr/local/bin/sentinel"]
CMD ["--help"]
