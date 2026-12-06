<!-- Copyright (C) 2026 Cipher Sentinel Contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# Full Post-Quantum TLS 1.3 HRR Decryption, ML-DSA / SLH-DSA Inventory & Policy Rework Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Expand PR #12 (`fix/pqc-coverage-mldsa-hybrid-groups` by `@marcopoveiro`) from metadata-only `StubPending` PQC group detection into full single-connection TLS 1.3 `HelloRetryRequest` certificate decryption (`SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM512/768/1024`, and `secp384r1`), complete FIPS 204 ML-DSA + FIPS 205 SLH-DSA + FIPS 203 ML-KEM X.509/PKCS#8/CBOM support, and add `PqcKexMode` (`Hybrid` vs `PurePqc`) + `TLS-PQC-LEVEL1-MLKEM512` (`LOW`) policy evaluation.

**Architecture:** Keep `ClientHello1` compact (`key_shares` = `[X25519MLKEM768, X25519]`) while advertising all 9 post-quantum and classical NIST groups identically in `ClientHello1` and `ClientHello2` ([RFC 8446 §4.1.2](https://www.rfc-editor.org/rfc/rfc8446#section-4.1.2)). Generate `P-256`, `P-384`, `ML-KEM-512`, and `ML-KEM-1024` ephemeral shares lazily via `OnceLock` inside `EphemeralClientKeys` only when a server requests one via `HelloRetryRequest` on the same TCP socket (`connections_used == 1`), decrypting the X.509 chain to `CertCollectionStatus::Complete` so certificate rules and `--fail-on` gates work end-to-end. Centralize TLS `NamedGroup` and NIST CSOR PQC OID metadata so `cipher_catalog`, `cert_inspector`, `sentinel-rules`, and CycloneDX 1.6 `cbom` share consistent names, primitives (`combiner`, `kem`, `signature`), and NIST quantum security levels (`1..=5`).

**Tech Stack:** Rust 1.85 (`unsafe_code = "forbid"`), [RustCrypto](https://github.com/RustCrypto) (`ml-kem 0.2`, `p256 0.13`, `p384 0.13`), [`x509-parser`](https://github.com/rusticata/x509-parser), [Kani Rust Verifier](https://github.com/model-checking/kani), [OpenSSL 3.5](https://www.openssl.org/) live interop tests.

---

### Task 1: Named Group Registry, `PqcKexMode`, & Full Single-Connection TLS 1.3 HRR Decryption (`p384`, RFC 10024 Hybrids & Pure ML-KEM)

**Files:**
- Modify: `Cargo.toml`
- Modify: `crates/sentinel-core/Cargo.toml`
- Modify: `crates/sentinel-scanner/Cargo.toml`
- Modify: `THIRD_PARTY_NOTICES.md`
- Modify: `crates/sentinel-verified/src/tls_wire.rs`
- Modify: `crates/sentinel-core/src/cipher_catalog.rs`
- Modify: `crates/sentinel-core/src/tls13_decrypt.rs`
- Modify: `crates/sentinel-core/src/tls_prober.rs`
- Test: `crates/sentinel-scanner/tests/transport_and_tls13_regression.rs`

**Step 1: Write failing unit & HRR regression tests**
- Assert `ClientHello1` and `ClientHello2` carry identical `PRIMARY_SUPPORTED_GROUPS` (`[0x11EC, 0x11EB, 0x11ED, 0x0201, 0x0202, 0x0200, 0x001D, 0x0017, 0x0018]`) and TLS 1.3 PQC `signature_algorithms` (`0x0904..=0x0906`, `0x0911..=0x091C`), while TLS 1.2-only probes omit TLS 1.3-only PQC signature schemes.
- Add single-connection HRR decryption tests for `SecP256r1MLKEM768` (`0x11EB`), `SecP384r1MLKEM1024` (`0x11ED`), `MLKEM768` (`0x0201`), and `secp384r1` (`0x0018`) asserting `CertCollectionStatus::Complete` and `PqcKexMode`.

**Step 2: Run tests to verify RED failure**
- Run: `cargo test -p sentinel-core && cargo test -p sentinel-scanner --test transport_and_tls13_regression`

**Step 3: Implement `p384`, `OnceLock` lazy PQC/NIST shares, RFC 10024 concatenation, and RFC 8446 §4.1.2 `ClientHello2` parity**
- Add `p384 = { version = "0.13", default-features = false, features = ["ecdh", "arithmetic", "std"] }` and run `cargo vet regenerate exemptions` if needed.
- Implement `PqcKexMode` (`None`, `Hybrid`, `PurePqc`) and `describe_named_group(u16)` in `cipher_catalog.rs`.
- Implement RFC 10024 `SecP256r1MLKEM768` (`ECDH_65B || MLKEM768`, `ECDH_ss || MLKEM_ss`), `SecP384r1MLKEM1024` (`ECDH_97B || MLKEM1024`, `ECDH_ss || MLKEM_ss`), `MLKEM512/768/1024`, and `secp384r1` in `tls13_decrypt.rs` and `tls_prober.rs::build_hrr_client_hello2`.

**Step 4: Run tests, `cargo deny`, `cargo vet --locked` to verify GREEN**
- Run: `cargo test -p sentinel-core && cargo test -p sentinel-scanner --test transport_and_tls13_regression && cargo deny check licenses bans sources && cargo vet --locked`

**Step 5: Commit**
- `git commit -m "feat(tls13): add single-connection HRR decryption for SecP256r1MLKEM768, SecP384r1MLKEM1024, ML-KEM & P-384"`

---

### Task 2: FIPS 204 ML-DSA, FIPS 205 SLH-DSA & FIPS 203 ML-KEM Certificate, PKCS#8 & CycloneDX 1.6 CBOM Support

**Files:**
- Modify: `crates/sentinel-core/src/cert_inspector.rs`
- Modify: `crates/sentinel-output/src/cbom.rs`
- Test: `crates/sentinel-core/src/cert_inspector.rs` (`#[cfg(test)]`)
- Test: `crates/sentinel-output/src/cbom.rs` (`#[cfg(test)]`)

**Step 1: Write failing tests for ML-DSA / SLH-DSA X.509 `signature_algorithm`, PKCS#8 PQC OIDs, and CBOM `"MLKEM768"` `"kem"` export**
- Test synthetic X.509 DER certs signed with `ML-DSA-65` (`2.16.840.1.101.3.4.3.18`) and `SLH-DSA-SHA2-128s` (`2.16.840.1.101.3.4.3.20`), synthetic unencrypted PKCS#8 headers for `ML-DSA-87`, `SLH-DSA-SHAKE-256f`, and `ML-KEM-1024`, and CBOM rendering of `negotiated_group: Some("MLKEM768")` + `ML-DSA-65` cert (`"primitive": "kem"`, `nistQuantumSecurityLevel: 3`).

**Step 2: Run tests to verify RED failure**
- Run: `cargo test -p sentinel-core cert_inspector && cargo test -p sentinel-output cbom`

**Step 3: Implement unified NIST CSOR OID table & CBOM classifier**
- Map `2.16.840.1.101.3.4.3.17..=31` (`ML-DSA-44/65/87` + all 12 `SLH-DSA-*` parameter sets) and `2.16.840.1.101.3.4.4.1..=3` (`ML-KEM-512/768/1024`) across X.509 `SubjectPublicKeyInfo`, X.509 `signatureAlgorithm`, and PKCS#8 `PrivateKeyInfo` (`Zeroizing` buffer).
- Update `cbom.rs` (`classify_kex_or_group`, `classify_public_key_primitive`, and `classify_signature_algorithm`) so unhyphenated `"MLKEM512/768/1024"`, `"X448MLKEM1024"`, `"ML-DSA-*"`, and `"SLH-DSA-*"` emit exact CycloneDX 1.6 primitives and NIST quantum security levels (`1..=5`).

**Step 4: Run tests to verify GREEN**
- Run: `cargo test -p sentinel-core && cargo test -p sentinel-output`

**Step 5: Commit**
- `git commit -m "feat(core,cbom): add full FIPS 204 ML-DSA, FIPS 205 SLH-DSA, and FIPS 203 ML-KEM OID & CBOM support"`

---

### Task 3: `TLS-PQC-LEVEL1-MLKEM512` (`LOW`) Policy Rule & Terminal/HTML `PqcKexMode` Display

**Files:**
- Modify: `crates/sentinel-rules/data/algorithms.json`
- Modify: `crates/sentinel-rules/data/compliance.json`
- Modify: `crates/sentinel-rules/data/breadcrumbs.json`
- Modify: `crates/sentinel-rules/src/lib.rs`
- Modify: `crates/sentinel-output/src/terminal.rs`
- Modify: `crates/sentinel-output/src/html.rs`

**Step 1: Write failing rule test in `crates/sentinel-rules/src/lib.rs`**
- Verify `MLKEM768`, `MLKEM1024`, `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024` emit zero PQC KEX findings, while `MLKEM512` (`0x0200`) emits `TLS-PQC-LEVEL1-MLKEM512` (`Severity::Low`, `qlevel == 1`) and NOT `MISSING-PQC-HYBRID-KEX-TLS`, and `ML-DSA-65` / `SLH-DSA-SHA2-128s` certificates emit zero RSA/SHA-1 false positives.

**Step 2: Run test to verify RED failure**
- Run: `cargo test -p sentinel-rules`

**Step 3: Add `TLS-PQC-LEVEL1-MLKEM512` to rule databases & evaluator**
- Add `ML-KEM-512`, `ML-DSA-44`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, and `SLH-DSA` entries in `algorithms.json`, plus `TLS-PQC-LEVEL1-MLKEM512` in `compliance.json` and `breadcrumbs.json`.
- Update `evaluate_target_tls_probes` in `crates/sentinel-rules/src/lib.rs` and `PqcKexMode` rendering in `terminal.rs` / `html.rs`.

**Step 4: Run `sentinel-rules` & `rules-validate` tests to verify GREEN**
- Run: `cargo test -p sentinel-rules && cargo run -p sentinel-cli -- rules-validate`

**Step 5: Commit**
- `git commit -m "feat(rules,output): add TLS-PQC-LEVEL1-MLKEM512 low-severity rule and PqcKexMode display"`

---

### Task 4: Live OpenSSL 3.5 PQC Matrix Suite, Documentation, Full Gate Verification & PR #12 Update

**Files:**
- Modify: `crates/sentinel-cli/tests/live_openssl_ipv6_and_scale.rs`
- Modify: `CHANGELOG.md`
- Modify: `README.md`
- Modify: `AGENTS.md`
- Modify: `docs/OPERATIONS.md`

**Step 1: Add live OpenSSL 3.5 PQC server & local PKCS#8 integration test**
- In `live_openssl_ipv6_and_scale.rs`, spin up real `openssl s_server -tls1_3` endpoints (when OpenSSL >= 3.5 is present on the runner/host) testing:
  1. `ML-DSA-65` cert + `SecP256r1MLKEM768` (`Complete`, `connections_used == 1`, `--fail-on high` exits `0`)
  2. `SLH-DSA-SHA2-128s` cert + `SecP384r1MLKEM1024` (`Complete`, `connections_used == 1`)
  3. `ML-DSA-87` cert + `MLKEM768` (`Complete`, `PurePqc`, CBOM schema validated with `"primitive": "kem"` & `qlevel: 3`)
  4. `ML-DSA-44` cert + `MLKEM512` (`Complete`, `TLS-PQC-LEVEL1-MLKEM512` `LOW`)
  5. Local `--local` directory containing OpenSSL-generated `ML-DSA-65`, `SLH-DSA-SHA2-128s`, and `ML-KEM-768` PKCS#8 keys.

**Step 2: Update docs & `CHANGELOG.md` (with official standard backlinks & `@marcopoveiro` credit)**
- Update `CHANGELOG.md`, `README.md`, `AGENTS.md`, and `docs/OPERATIONS.md`.

**Step 3: Run full repository verification gates**
- Run: `make all && make kani`

**Step 4: Commit, push to `fix/pqc-coverage-mldsa-hybrid-groups` on PR #12, watch CI, and post review comment for Marco**
- Push commits on top of Marco's commit `94a62ae`, verify `6/6` GitHub Actions checks pass, and comment on PR #12 thanking `@marcopoveiro` and asking him to check the `AGPL-3.0-only` / `CLA.md` box before merge.
