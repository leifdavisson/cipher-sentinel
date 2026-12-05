# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0-alpha.1] - 2026-12-05

### Added
- **`sentinel-verified` (`#![no_std]` Sans-I/O Core):** Linear capability permits (`SafeSocketAddr`, `ConnectionPermit`, `ProbeSlot`, `TargetBudget`), SSRF/IPv4/IPv6/mapped-v6/CGNAT filter, sliding-window rate limiter, and RFC 8446 / RFC 4253 framers with 10 [Kani](https://github.com/model-checking/kani) proof harnesses.
- **`sentinel-core`:** Pure-Rust [RustCrypto](https://github.com/RustCrypto) TLS 1.3 `X25519MLKEM768` ([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)) & `X25519` handshake `Certificate` decryptor (with graceful Sprint 1 stubs for `HelloRetryRequest` and compressed certs), TLS ≤ 1.2 cleartext X.509 inspector, weak-cipher catalog, and unauthenticated SSH `KEXINIT` auditor.
- **`sentinel-rules`:** Embedded algorithm database separating [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/ipd) (Level 3) from [NSA CNSA 2.0](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/) (Level 5), plus cross-platform remediation breadcrumbs.
- **`sentinel-scanner`:** `--mode fast` (`<= 1` conn), `--mode audit` (`<= 3` conns), `--mode extensive` (`<= 12` conns), and symlink-safe `--local` scanner with `zeroize` private-key protection.
- **`sentinel-output` & `sentinel-cli`:** Valid `camelCase` [OWASP CycloneDX 1.6 CBOM](https://cyclonedx.org/capabilities/cbom/), [OASIS SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html), JSON, and terminal formatters; Linux [Landlock](https://landlock.io/) `--local` sandbox; multi-stage `FROM scratch` `Dockerfile`; cross-platform build & CI pipelines under **`AGPL-3.0-only`**.
