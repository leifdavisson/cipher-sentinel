<!-- Copyright (C) 2026 Cipher Sentinel Contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# Beta Readiness (`v0.1.0-beta.1-rc.1`) Five-Milestone Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Close all five pre-Beta engineering, security, interoperability, and network-operator scale milestones so `cipher-sentinel` (`sentinel`) is ready for a frozen `v0.1.0-beta.1` standalone CLI release under GNU AGPLv3 (`AGPL-3.0-only`).

**Architecture:** Preserve the 7-crate Sans-I/O Verified Core + Capability-Gated Imperative Shell architecture (`unsafe_code = "forbid"`, zero listening sockets, zero unaudited third-party fuzz/bench dependencies). Add a deterministic SplitMix64 structure-aware fuzzing harness (`1,000,000+` mutated inputs via `make fuzz`), a `-j 32` hostile transport torture suite, single-connection RFC 8446 §4.1.4 TLS 1.3 `HelloRetryRequest` + FIPS `P-256` (`secp256r1`) certificate decryption, Kani-verified bounded CIDR/`--targets-file` expansion (`<= 4096` hosts), and live IPv6 (`3fff:172:20:20::1`) [OpenSSL](https://www.openssl.org/) interop + `/24` (`254`-host) scale verification.

**Tech Stack:** [Rust](https://www.rust-lang.org/) (`1.85+`), [Kani Rust Verifier](https://github.com/model-checking/kani) ([CBMC](https://github.com/diffblue/cbmc)), [RustCrypto](https://github.com/RustCrypto) ([`p256`](https://github.com/RustCrypto/elliptic-curves/tree/master/p256), [`ml-kem`](https://github.com/RustCrypto/KEMs), [`aes-gcm`](https://github.com/RustCrypto/AEADs), [`hkdf`](https://github.com/RustCrypto/KDFs), [`sha2`](https://github.com/RustCrypto/hashes), [`zeroize`](https://github.com/RustCrypto/utils)), [`x509-parser`](https://github.com/rusticata/x509-parser), [`cargo-deny`](https://github.com/EmbarkStudios/cargo-deny), and [`cargo-vet`](https://github.com/mozilla/cargo-vet).

---

### Task 1: Deterministic Zero-Dependency Parser Fuzzing Suite (Milestone 1)

**Files:**
- Create: `crates/sentinel-core/tests/parser_chaos_fuzzer.rs`
- Modify: `Makefile`

**Step 1: Write the failing test**

Create `crates/sentinel-core/tests/parser_chaos_fuzzer.rs` driving deterministic SplitMix64 + structure-aware ASN.1/TLS/SSH/PEM mutations (`SENTINEL_FUZZ_ITERS` env override, default `25_000` in `cargo test`, `1_000_000` in `make fuzz`) across `TlsRecordDeframer`, `parse_server_hello_body`, `parse_certificate_message_der_list`, `parse_tls12_server_key_exchange`, `validate_ssh_kexinit_slices`, `parse_ssh_probe_response`, `inspect_der_certificate_in_chain`, `inspect_pem_certificates`, `inspect_private_keys_zeroized`, and `inspect_openssh_public_key_line_with_context`, asserting a new helper `sentinel_core::cert_inspector::is_bounded_pem_scan` (or bounded line/block cap on adversarial 100,000-block PEMs).

```rust
#[test]
fn million_mutation_chaos_fuzzer_never_panics_or_stalls() {
    // Asserts bounded execution time and zero panics across mutated wire/ASN.1/PEM/SSH inputs,
    // including a 65,536-block degenerate PEM bomb (`MAX_PEM_BLOCKS_PER_FILE = 256`).
}
```

**Step 2: Run test to verify it fails**

Run: `cargo test -p sentinel-core --test parser_chaos_fuzzer`
Expected: FAIL on unbounded degenerate PEM block count (`> 256` blocks in a 1 MiB file).

**Step 3: Write minimal implementation**

Cap PEM certificate and private-key block iteration in `crates/sentinel-core/src/cert_inspector.rs` (`MAX_PEM_BLOCKS_PER_FILE = 512`, sufficient for full OS CA trust bundles like `/etc/ssl/certs/ca-bundle.crt` with ~140 CAs while preventing quadratic CPU amplification on crafted 50,000-header files) and wire `make fuzz` (`SENTINEL_FUZZ_ITERS=1000000 cargo test --release -p sentinel-core --test parser_chaos_fuzzer -- --nocapture`) in `Makefile`.

**Step 4: Run test and 1,000,000-iteration fuzz campaign**

Run: `make fuzz`
Expected: PASS (`1,000,000+` mutated inputs across 10 parsers with `0` panics and `< 5s` runtime).

**Step 5: Commit**

```bash
git add Makefile crates/sentinel-core/src/cert_inspector.rs crates/sentinel-core/tests/parser_chaos_fuzzer.rs
git commit -m "test(fuzz): add zero-dep deterministic SplitMix64 parser fuzzing suite and PEM block cap"
```

---

### Task 2: Hostile "Torture Server" Concurrency & Memory-Bound Suite (Milestone 2)

**Files:**
- Create: `crates/sentinel-scanner/tests/torture_transport_suite.rs`
- Modify: `crates/sentinel-scanner/src/net_shell.rs`

**Step 1: Write the failing test**

Create `crates/sentinel-scanner/tests/torture_transport_suite.rs` spawning 5 hostile TCP listeners simultaneously under `-j 16`:
1. Plaintext HTTP-on-443 (`HTTP/1.1 400 Bad Request\r\n\r\n`)
2. Slowloris trickle server (1 byte every `90ms` vs `250ms` timeout)
3. `2 MiB` infinite garbage stream on TLS port (`> 128 KiB` `MAX_HANDSHAKE_BYTES`)
4. `2 MiB` infinite banner/garbage flood on SSH port (`:22`) without `\n` or valid packet length
5. Mid-record TCP `RST` / immediate `EOF` after 3 bytes of TLS record header

**Step 2: Run test to verify failure or unbounded SSH read**

Run: `cargo test -p sentinel-scanner --test torture_transport_suite`
Expected: Check `exchange_ssh_kexinit` deadline/byte cap behavior on slowloris + garbage flood; fail if SSH read loop lacks per-iteration remaining-deadline clamping identical to `exchange_tls_probe_bounded`.

**Step 3: Write minimal implementation**

Harden `exchange_ssh_kexinit` in `crates/sentinel-scanner/src/net_shell.rs` with strict `Instant` deadline clamping on every read iteration (`MAX_SSH_READ_BYTES = 65_536`) so slow-drip SSH tarpits (`endlessh` class!) terminate promptly at `--timeout-ms`.

**Step 4: Run test to verify it passes**

Run: `cargo test -p sentinel-scanner --test torture_transport_suite`
Expected: PASS under `-j 16` in `< 1.5s` with deterministic target order and zero hung threads.

**Step 5: Commit**

```bash
git add crates/sentinel-scanner/src/net_shell.rs crates/sentinel-scanner/tests/torture_transport_suite.rs
git commit -m "fix(scanner): harden SSH tarpit deadline clamping and add -j 16 torture-server suite"
```

---

### Task 3: Single-Connection TLS 1.3 `HelloRetryRequest` & FIPS `P-256` Interop (Milestone 3)

**Files:**
- Modify: `Cargo.toml`, `crates/sentinel-core/Cargo.toml`, `crates/sentinel-scanner/Cargo.toml`, `supply-chain/config.toml`, `THIRD_PARTY_NOTICES.md`
- Modify: `crates/sentinel-verified/src/tls_wire.rs`
- Modify: `crates/sentinel-core/src/tls13_decrypt.rs`
- Modify: `crates/sentinel-core/src/tls_prober.rs`
- Modify: `crates/sentinel-scanner/src/net_shell.rs`
- Test: `crates/sentinel-scanner/tests/transport_and_tls13_regression.rs`

**Step 1: Write the failing test**

Add `tls13_hello_retry_request_p256_completes_on_single_connection_and_decrypts_cert` in `crates/sentinel-scanner/tests/transport_and_tls13_regression.rs`:
- Mock FIPS TLS 1.3 server rejects `X25519MLKEM768` + `X25519` in `ClientHello1`, replies with RFC 8446 `HelloRetryRequest` (`HELLO_RETRY_REQUEST_RANDOM`, `selected_group = 0x0017` `secp256r1` + `cookie` extension `0x002C`), reads `ClientHello2` on the **same TCP stream**, verifies echoed `cookie` + 65-byte `P-256` share, computes RFC 8446 §4.4.1 `message_hash` (`0xFE 0x00 0x00 0x20 || SHA256(CH1)`), and sends `ServerHello2` + encrypted `Certificate`.
- Assert `outcome.connections_used == 1`, `cert_status == CertCollectionStatus::Complete`, and `negotiated_group == Some("secp256r1")`.

**Step 2: Run test to verify it fails**

Run: `cargo test -p sentinel-scanner --test transport_and_tls13_regression tls13_hello_retry_request_p256`
Expected: FAIL (`StubPending { reason: "TODO(sprint-2): Server issued HelloRetryRequest..." }`).

**Step 3: Write minimal implementation**

1. Extract optional HRR `cookie` (`0x002C`) in `ParsedServerHello` (`crates/sentinel-verified/src/tls_wire.rs`) and allow optional `cookie: Option<&'a [u8]>` in `ClientHelloSpec<'a>` (keeping existing Kani harnesses green!).
2. Add RustCrypto `p256` (`ecdh`) to `sentinel-core` (`EphemeralClientKeys`), generating a fresh `p256::ecdh::EphemeralSecret` (65-byte SEC1 uncompressed public point) and computing `P-256` ECDH shared secrets alongside `X25519` and `X25519MLKEM768`.
3. Add `PreparedTlsProbe::build_hrr_retry_client_hello` and RFC 8446 §4.4.1 `TranscriptInput` (`Direct` vs `HrrMessageHash { ch1_bytes, hrr_hs_bytes, ch2_hs_bytes }`) in `tls13_decrypt.rs` + `tls_prober.rs`.
4. In `net_shell::exchange_tls_probe_bounded`, when the initial `ServerHello` is a `HelloRetryRequest` requesting a supported retry group (`secp256r1` or `X25519`), transmit `ClientHello2` on the **already-open `TcpStream`** (consuming zero extra `ProbeSlot`s!) and continue reading `ServerHello2` + encrypted `Certificate` within the same `deadline` and `MAX_HANDSHAKE_BYTES` budget.
5. Update `supply-chain/config.toml` (`cargo vet`) and `THIRD_PARTY_NOTICES.md`.

**Step 4: Run test, Kani, `cargo deny`, and `cargo vet`**

Run: `cargo test -p sentinel-scanner --test transport_and_tls13_regression && cargo deny check licenses bans sources && cargo vet --locked`
Expected: PASS.

**Step 5: Commit**

```bash
git add Cargo.toml Cargo.lock THIRD_PARTY_NOTICES.md supply-chain/config.toml crates/sentinel-verified/src/tls_wire.rs crates/sentinel-core/ crates/sentinel-scanner/
git commit -m "feat(tls13): implement single-connection HelloRetryRequest and FIPS P-256 cert decryption"
```

---

### Task 4: Kani-Proved Bounded CIDR & `--targets-file` Expansion (Milestone 5a)

**Files:**
- Create: `crates/sentinel-verified/src/cidr.rs`
- Modify: `crates/sentinel-verified/src/lib.rs`, `PROOF.md`
- Modify: `crates/sentinel-cli/src/cli.rs`, `crates/sentinel-cli/src/config.rs`
- Test: `crates/sentinel-cli/tests/cli_targets_and_cidr.rs`

**Step 1: Write the failing test**

Create `crates/sentinel-cli/tests/cli_targets_and_cidr.rs` testing:
1. `--targets-file <FILE>` (`-T`) parsing comments (`#`), inline comments, blank lines, `ssh://` prefixes, and CIDR blocks (`198.51.100.0/30:8443` -> `.1` & `.2`, `[3fff:0abc::]/126` -> `::0..::3`).
2. Oversized CIDR (`10.0.0.0/8` or `3fff:0abc::/64`) rejected with exit code `2` (`UsageError`) when host count exceeds `--max-hosts` (default `256`, hard ceiling `4096`).

**Step 2: Run test to verify it fails**

Run: `cargo test -p sentinel-cli --test cli_targets_and_cidr`
Expected: FAIL (`--targets-file` / `--max-hosts` unrecognized).

**Step 3: Write minimal implementation**

1. Implement `#![no_std]` `crates/sentinel-verified/src/cidr.rs` (`HARD_MAX_EXPANDED_HOSTS = 4096`, `expand_ipv4_cidr_bounded`, `expand_ipv6_cidr_bounded`) + **13th Kani harness** `prove_cidr_host_count_cap_never_exceeded` (`PROOF.md` `S9`).
2. Add `--targets-file` (`-T`) and `--max-hosts` (default `256`, `1..=4096`) to `ScanArgs` (`cli.rs`) and `FileConfig` (`config.rs`), expanding CIDRs deterministically before launching `execute_scan`.

**Step 4: Run tests and 13th Kani harness**

Run: `cargo test -p sentinel-cli --test cli_targets_and_cidr && cargo kani -p sentinel-verified --harness prove_cidr_host_count_cap_never_exceeded`
Expected: PASS.

**Step 5: Commit**

```bash
git add PROOF.md crates/sentinel-verified/ crates/sentinel-cli/
git commit -m "feat(cli,verified): add Kani-proved bounded CIDR and --targets-file expansion"
```

---

### Task 5: Live IPv6 `openssl s_server` HRR Interop, `/24` Scale Benchmark & Beta Gate (Milestones 4 & 5b)

**Files:**
- Create: `crates/sentinel-cli/tests/live_openssl_ipv6_and_scale.rs`
- Modify: `README.md`, `AGENTS.md`, `docs/OPERATIONS.md`, `CHANGELOG.md`, `docs/VERIFICATION_SUMMARY_RC1.md`

**Step 1: Write and run live interop + `/24` (`254`-host) scale regression test**

Create `crates/sentinel-cli/tests/live_openssl_ipv6_and_scale.rs`:
1. Spawns a real `openssl s_server -tls1_3 -curves P-256` subprocess bound to an available local RFC 9637 IPv6 (`[3fff:...]`) or RFC 1918 IPv4 interface (when `openssl` binary is available on `Linux`), runs `sentinel scan` in `fast` mode (`1` connection), and verifies live OpenSSL 3 TLS 1.3 `HelloRetryRequest` + `P-256` certificate decryption over the wire!
2. Generates a `254`-host `/24`-equivalent `--targets-file` mixing live TLS 1.3 PQC, TLS 1.2 Static-RSA, OpenSSH `KEXINIT`, and closed/refused ports under `-j 16 --max-rps 100`, asserting `< 6s` completion and valid `cbom`, `sarif`, and `html` output!

**Step 2: Run full verification matrix (`make all`, `make fuzz`, `make kani`, `make bench`)**

Run: `make all && make fuzz && make kani && make bench`
Expected: 100% PASS across all 13 Kani harnesses, `1,000,000` fuzz inputs, all unit/integration/torture/scale tests, `cargo-deny`, and `cargo-vet`.

**Step 3: Open PR #9 and verify GitHub Actions CI + Draft Release**

Push `rc/v0.1.0-beta.1-rc.1`, open PR #9, verify all cross-platform CI & CLI Release jobs pass without creating any Git tag until user sign-off.
