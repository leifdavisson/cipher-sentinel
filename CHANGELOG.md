# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Single-Connection TLS 1.3 `HelloRetryRequest` Decryption Across All PQC & NIST Groups (`#12`, with [`@marcopoveiro`](https://github.com/marcopoveiro)):** Added pure-Rust [`p384`](https://github.com/RustCrypto/elliptic-curves) (`secp384r1`) and lazy `OnceLock` ephemeral key generation so [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) hybrids (`SecP256r1MLKEM768` `0x11EB`, `SecP384r1MLKEM1024` `0x11ED`), standalone [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) [`MLKEM512` / `MLKEM768` / `MLKEM1024`](https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/) (`0x0200..=0x0202`), and `secp384r1` (`0x0018`) complete `ClientHello2` on the **same TCP socket** (`connections_used == 1`) and decrypt the X.509 certificate chain (`CertCollectionStatus::Complete`), keeping `--fail-on` CI gates green instead of returning `StubPending` (exit code `3`).
- **FIPS 204 ML-DSA, FIPS 205 SLH-DSA & FIPS 203 ML-KEM Certificate, PKCS#8 & CBOM Inventory (`#12`, with [`@marcopoveiro`](https://github.com/marcopoveiro)):** Advertised TLS 1.3 [`ML-DSA`](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/) (`0x0904..=0x0906`) and [`SLH-DSA`](https://datatracker.ietf.org/doc/draft-reddy-tls-slhdsa/) (`0x0911..=0x091C`) signature schemes on TLS 1.3 probes while keeping TLS 1.2-only probes classical; mapped all NIST CSOR OIDs (`2.16.840.1.101.3.4.3.17..=31` and `2.16.840.1.101.3.4.4.1..=3`) across X.509 `SubjectPublicKeyInfo`, X.509 `signatureAlgorithm`, and `--local` unencrypted PKCS#8 `PrivateKeyInfo`; and added live [OpenSSL 3.5](https://www.openssl.org/) PQC interop tests.
- **`PqcKexMode` (`Hybrid` vs `PurePqc`) & `TLS-PQC-LEVEL1-MLKEM512` (`LOW`) Policy Rule:** Exposed `pqc_kex_mode` (`none`, `hybrid`, `pure_pqc`) across JSON, terminal, and HTML reports, and added `TLS-PQC-LEVEL1-MLKEM512` (`LOW`) when an endpoint negotiates Category 1 `MLKEM512` (`0x0200`) instead of Category 3/5 ML-KEM hybrids or KEMs.

### Fixed
- **RFC 8446 §4.1.2 `ClientHello2` Parity & Pure ML-KEM CycloneDX 1.6 CBOM Classification (`#12`, [`@marcopoveiro`](https://github.com/marcopoveiro)):** Unified `PRIMARY_SUPPORTED_GROUPS` and `PRIMARY_TLS13_SIG_ALGS` across `ClientHello1` and [RFC 8446 §4.1.2](https://www.rfc-editor.org/rfc/rfc8446#section-4.1.2) `HelloRetryRequest` `ClientHello2`, and mapped IANA unhyphenated `MLKEM512`/`MLKEM768`/`MLKEM1024` plus `ML-DSA-*` and `SLH-DSA-*` certificates to exact `"kem"` / `"signature"` primitives and `nistQuantumSecurityLevel` (`1..=5`) in [OWASP CycloneDX 1.6 CBOM](https://cyclonedx.org/capabilities/cbom/) output.

## [0.1.0-beta.1] - 2026-12-05

### Added
- **Single-Connection TLS 1.3 `HelloRetryRequest` & FIPS `P-256` (`secp256r1`) Certificate Decryption:** Implemented [RFC 8446 §4.1.4](https://www.rfc-editor.org/rfc/rfc8446#section-4.1.4) + [§4.4.1](https://www.rfc-editor.org/rfc/rfc8446#section-4.4.1) synthetic `message_hash` (`[0xFE, 0x00, 0x00, HashLen] || Hash(CH1)`) transcript key derivation, `cookie` (`0x002C`) echo, and pure-Rust [`p256`](https://github.com/RustCrypto/elliptic-curves) ECDHE decryption on the **same TCP socket** (`connections_used == 1`), verified live against [OpenSSL 3](https://www.openssl.org/) `s_server -tls1_3 -curves P-256` over kernel IPv6 (`[3fff:172:20:20::1]`).
- **Kani-Proved Bounded CIDR Expansion (`S9`), `--targets-file` (`-T`), and `--max-hosts`:** Added `#![no_std]` `sentinel_verified::cidr` with the **13th [Kani](https://github.com/model-checking/kani) proof harness** (`prove_cidr_host_count_cap_never_exceeded`), supporting IPv4 (`/20`..`/32`) and IPv6 (`/116`..`/128`) CIDR subnets, `:port` / `ssh://` / `tls://` qualifiers, `#`-commented `--targets-file` inventories, and `--max-hosts <1..=4096>` (default `256`, failing fast with exit code `2` on accidental `/8` or `/64` typos).
- **Zero-Dependency Parser Chaos Fuzzing, Torture Transport & `/24` Scale Suites:** Added deterministic `SplitMix64` structure-aware fuzzing (`crates/sentinel-core/tests/parser_chaos_fuzzer.rs`, `MAX_PEM_BLOCKS_PER_FILE = 512`, `make fuzz`), `-j 16` hostile transport torture tests (`HTTP/1.1 400` on `:443`, TLS slowloris, `endlessh` SSH tarpit, `2 MiB` TLS/SSH garbage floods, mid-header EOF), and `254`-host `/24` scale validation (`cbom`, `sarif`, `html`).

### Fixed
- **RFC 4253 §4.2 Multi-Write SSH Pre-Banner Lines & Tarpit Headroom:** Hardened `exchange_ssh_kexinit` in `crates/sentinel-scanner/src/net_shell.rs` to skip optional pre-banner warning lines across split TCP writes until `"SSH-"` + `\n` + `pkt_len + 4` arrives, and clamped read headroom strictly to `32,768` bytes.

## [0.1.0-alpha.2-rc.4] - 2026-12-05

### Fixed
- **Portless & Bare IPv6 Target Normalization + RFC 9637 Lab Policy:** Supported bare IPv6 literals (`-t 2606:4700:4700::1111`, `-t ssh://3fff:0abc::2`), portless bracketed IPv6 (`-t [2606:4700:4700::1111]`), `tls://` scheme prefixes, and `--ssh` default port `:22` selection; enforced [RFC 3986](https://www.rfc-editor.org/rfc/rfc3986) `[ipv6]` authority bracketing in SARIF output; and blocked [RFC 9637](https://www.rfc-editor.org/rfc/rfc9637.html) (`3fff::/20`) + [RFC 3849](https://www.rfc-editor.org/rfc/rfc3849.html) (`2001:db8::/32`) lab prefixes in `PublicOnly` mode while permitting them under `--allow-private` (verified in [Kani](https://github.com/model-checking/kani) `S3b`).

## [0.1.0-alpha.2-rc.3] - 2026-12-05

### Added
- **Offline CSP-Locked HTML Report Export (`--format html`):** Added zero-dependency single-file HTML report rendering (`crates/sentinel-output/src/html.rs`) with strict HTML entity escaping, `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'`, light/dark responsive styling, summary KPI cards, and collapsible remediation breadcrumbs.

### Removed
- **Non-CLI Container Artifacts:** Removed `Dockerfile`, `docker-compose.yml`, `.dockerignore`, and Docker/GHCR workflow jobs (`ci.yml`, `release.yml`) so `cipher-sentinel` is focused strictly as a standalone zero-daemon CLI tool.

## [0.1.0-alpha.2-rc.2] - 2026-12-05

### Added
- **TLS 1.2 `ServerKeyExchange` Inspection & 12th [Kani](https://github.com/model-checking/kani) Proof:** Zero-heap `parse_tls12_server_key_exchange` in `sentinel-verified` (`prove_tls12_server_key_exchange_parser_no_panic`, `0.53s`) reporting TLS 1.2 ECDHE curves (`X25519`, `secp256r1`, etc.) and flagging `< 2048`-bit finite-field Diffie-Hellman primes (`TLS-WEAK-FFDHE-PARAMS`).
- **Certificate Lifecycle, CA Chain Roles & SAN Hostname Verification:** Extracted X.509 `BasicConstraints` (`CA:TRUE`), `CertChainRole` (`Leaf`, `IntermediateCa`, `RootCa`), and [RFC 6125](https://www.rfc-editor.org/rfc/rfc6125) wildcard SAN matching via [`x509-parser`](https://github.com/rusticata/x509-parser), adding `CERT-EXPIRED`, `CERT-NOT-YET-VALID`, `CERT-EXPIRING-SOON` (`<= 30d`), `CERT-HOSTNAME-MISMATCH`, and `CA-TRUST-WEAK-RSA-1024` while scoping [Certbot](https://github.com/certbot/certbot) renewal rules strictly to subscriber `Leaf` certificates.
- **Bounded Multi-Target Worker Pool (`--concurrency` / `-j`):** `std::thread::scope` worker pool (`1..=32`, default `4`) with shared global `RateLimiter` and per-IP `40ms` burst pacing.
- **Rust Workspace Scaffolding & [AGENTS.md](https://agents.md/):** Added `AGENTS.md`, `rustfmt.toml`, `Makefile`, `rust-version = "1.85"`, CI `cargo fmt --check` & `rustdoc` gates, modularized `sentinel-cli` (`cli`, `config`, `error`, `commands/*`), shared `sentinel-testgen` synthetic fixture crate, runnable `parse_cert_and_sh` example, and zero-dependency `cargo bench` microbenchmarks (`wire_parsers`, `cert_and_key_bench`, `cbom_bench`).

### Fixed
- **Protocol-Specific SSH & SHA-1 Remediation:** Renamed `LEGACY-PROTOCOL-OR-BROKEN-CIPHER` to `TLS-DEPRECATED-PROTOCOL-OR-BROKEN-CIPHER` and split out `SSH-DEPRECATED-DSA-OR-SHA1-KEX` and `CERT-WEAK-SHA1-SIGNATURE` so [OpenSSH](https://www.openssh.com/), [Juniper Junos](https://www.juniper.net/documentation/product/us/en/junos-os/), [Arista EOS](https://www.arista.com/en/products/eos), and [MikroTik RouterOS](https://help.mikrotik.com/docs/spaces/ROS/pages/328068/SSH) endpoints never receive [Nginx](https://nginx.org/) `ssl_protocols` steps.
- **Cycle-Safe `--local` Symlink, Windows Verbatim Path & Multi-Key PEM Handling:** Resolved explicit root `--local` targets and symlinked regular files (such as `/etc/ssl/certs` -> `ca-bundle.crt`) deduplicated by canonical path and Unix `(dev, ino)` while allowing Windows `\\?\C:\...` verbatim paths, blocking directory symlink cycles and raw device namespaces, inspecting all cert and key blocks in combined `.pem` files, and honoring `PermissionDenied` / `OversizedFile` skips under `--fail-on`.
- **CBOM Deduplication & [GitHub Code Scanning](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning) SARIF 2.1.0:** Deduplicated repeated `certificate`, `related-crypto-material`, and `algorithm` components across multi-probe CBOMs, populated SARIF `tool.driver.rules` (`security-severity`), normalized [RFC 3986](https://www.rfc-editor.org/rfc/rfc3986) `tls://`/`ssh://`/`file://` URIs, and emitted structured `Finding.line` into `region.startLine`.

## [0.1.0-alpha.2-rc.1] - 2026-12-05

### Fixed
- **CBOM Schema Validation & SSH Observation Export (`#1`):**
  - Pinned offline [OWASP CycloneDX 1.6](https://github.com/CycloneDX/specification) (`schemas/bom-1.6.schema.json`) and [OASIS SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) (`schemas/sarif-2.1.0.schema.json`) schemas with strict RFC 3339 UTC `date-time` checking in [`python-jsonschema`](https://github.com/python-jsonschema/jsonschema) (`scripts/validate-schemas.py`).
  - Replaced internal `primitive: "kex"` labels with valid CycloneDX 1.6 enums (`key-agree` for X25519/ECDHE, `kem` for ML-KEM, and `combiner` plus constituent `kem` + `key-agree` components for hybrid `X25519MLKEM768` / `mlkem768x25519-sha256`), emitted RFC 3339 UTC `notValidBefore` / `notValidAfter` timestamps via [`chrono`](https://github.com/chronotope/chrono), enforced referential integrity across `signatureAlgorithmRef` / `subjectPublicKeyRef` / `algorithmRef`, and exported SSH `KEXINIT` observations (`ssh://` target prefix supported).
- **Measured PKCS#1 Key Sizing, Legacy CBC Rule, SSH/TLS Remediation & Cert Deduplication (`#2`):**
  - Added pure-Rust ASN.1 DER PKCS#1 `RSAPrivateKey` ([RFC 8017](https://www.rfc-editor.org/rfc/rfc8017)) and unencrypted PKCS#8 `PrivateKeyInfo` ([RFC 5208](https://www.rfc-editor.org/rfc/rfc5208)) modulus bit-length parsing inside [`zeroize`](https://github.com/RustCrypto/utils/tree/master/zeroize) buffers. Encrypted or malformed keys remain `key_size_bits: None` (`UNVERIFIED-KEY-SIZE-UNKNOWN`, `INFO`) with an explicit diagnostic reason instead of inferring `2048` bits.
  - Added `TLS-WEAK-LEGACY-CBC` (`MEDIUM`) with probe/cipher acceptance evidence, separated `RSA-CERT-ECDSA-MIGRATION` from `SSH-RSA-KEY-ED25519-MIGRATION` and `SSH-KNOWN-HOSTS-RSA-ENTRY` (eliminating [Certbot](https://github.com/certbot/certbot) steps on SSH files), and consolidated repeated TLS probe certificate findings per `(target, sha256_fingerprint)`.
- **Transport vs. Protocol Separation, Dual-Stack Fallback & TLS 1.3 Multi-Record Reassembly (`#3`):**
  - Separated TCP `ConnectionRefused`/`Unreachable` (short-circuiting dead `(ip, port)` immediately: measured **3.035s / 18 connects -> 0.009s / 2 connects** across 2 refused ports in `--mode extensive` at `5 rps`) from `ConnectTimedOut` (capped at `2` attempts per target) and post-connect protocol/cipher rejections (continuing remaining probes).
  - Added dual-stack (`AAAA` -> `A`) address fallback within `TargetBudget` while preserving hostname SNI and recording `answered_addr`.
  - Replaced the 3-record TLS 1.3 cutoff with byte- and deadline-bounded handshake reassembly (verified on 5-record [`ml-kem`](https://github.com/RustCrypto/KEMs) `X25519MLKEM768` chains, reporting `CertCollectionStatus::Incomplete` on truncation) and removed plaintext `close_notify` alerts in favor of documented early transport probe exit.
- **Formal Proof Documentation, `Certificate`-List Kani Harness & `--fail-on` Exit Gating (`#4`):**
  - Rewrote `PROOF.md` with exact assertions, symbolic/unwind bounds, and uncovered scope across **11** [Kani Rust Verifier](https://github.com/model-checking/kani) ([CBMC](https://github.com/diffblue/cbmc)) harnesses, adding `prove_certificate_der_list_parser_bounded`.
  - Added opt-in `--fail-on <info|low|medium|high|critical>` with distinct exit codes (`0` clean/report-only, `1` policy threshold violation after flushing output, `2` CLI/config error, `3` operational/incomplete scan error).
- **Release Pipeline, Line-Ending Guards & Native Multi-Arch Container Validation (`#5`):**
  - Added `.gitattributes` (`*.sh text eol=lf`) verified on `windows-latest` CI, moved `linux/arm64` container builds from QEMU emulation to native `ubuntu-24.04-arm` runners with GHCR pull/smoke validation on both `linux/amd64` and `linux/arm64`, and staged verified Draft Release assets (`6` archives + `SHA256SUMS` + `VERIFICATION_SUMMARY.md`).
  - *Known Open Scope:* Multi-target network scans remain sequential under the global `RateLimiter` (bounded worker-pool concurrency tracked separately); `sentinel-macos-x86_64.tar.gz` and `sentinel-windows-aarch64.zip` are cross-compiled and verified (`build-only`) without native target hardware execution in CI.

## [0.1.0-alpha.1] - 2026-12-05

### Added
- **`sentinel-verified` (`#![no_std]` Sans-I/O Core):** Linear capability permits (`SafeSocketAddr`, `ConnectionPermit`, `ProbeSlot`, `TargetBudget`), SSRF/IPv4/IPv6/mapped-v6/CGNAT filter, sliding-window rate limiter, and RFC 8446 / RFC 4253 framers with 10 [Kani](https://github.com/model-checking/kani) proof harnesses.
- **`sentinel-core`:** Pure-Rust [RustCrypto](https://github.com/RustCrypto) TLS 1.3 `X25519MLKEM768` ([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)) & `X25519` handshake `Certificate` decryptor (with graceful Sprint 1 stubs for `HelloRetryRequest` and compressed certs), TLS ≤ 1.2 cleartext X.509 inspector, weak-cipher catalog, and unauthenticated SSH `KEXINIT` auditor.
- **`sentinel-rules`:** Embedded algorithm database separating [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/ipd) (Level 3) from [NSA CNSA 2.0](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/) (Level 5), plus cross-platform remediation breadcrumbs.
- **`sentinel-scanner`:** `--mode fast` (`<= 1` conn), `--mode audit` (`<= 3` conns), `--mode extensive` (`<= 12` conns), and symlink-safe `--local` scanner with `zeroize` private-key protection.
- **`sentinel-output` & `sentinel-cli`:** Valid `camelCase` [OWASP CycloneDX 1.6 CBOM](https://cyclonedx.org/capabilities/cbom/), [OASIS SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html), JSON, and terminal formatters; Linux [Landlock](https://landlock.io/) `--local` sandbox; multi-stage `FROM scratch` `Dockerfile`; cross-platform build & CI pipelines under **`AGPL-3.0-only`**.
