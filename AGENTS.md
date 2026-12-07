<!-- Copyright (C) 2026 Cipher Sentinel Contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# AGENTS.md — Cipher Sentinel (`sentinel`)

Instructions for AI agents that **run `sentinel` to audit systems** (Part 1) or **modify this repository** (Part 2). Follows the open [AGENTS.md](https://agents.md/) specification.

- **Repository:** <https://github.com/leifdavisson/cipher-sentinel>
- **License:** [GNU AGPLv3 (`AGPL-3.0-only`)](https://www.gnu.org/licenses/agpl-3.0.html) — every new source file, script, and doc must carry `SPDX-License-Identifier: AGPL-3.0-only`, and every Pull Request requires human contributor confirmation of [`CLA.md`](CLA.md) (`AGPL-3.0-only`) before merge.
- **Companion Agent Files:** [`CLAUDE.md`](CLAUDE.md) (for [Claude Code](https://docs.anthropic.com/en/docs/claude-code/overview)) · [`SKILLS.md`](SKILLS.md) · [`agents/README.md`](agents/README.md)

---

## Part 1: Running `sentinel` as an Auditing / Operations Agent

### 1. Safe Invocation Defaults
Prefer machine-readable `--format json` (or `cbom` / `sarif` / `html`) written to `-o <file>` with `--mode fast` first, escalating to `audit` or `extensive` only when the user asks for legacy cipher sweeps.

```bash
# Single-connection TLS 1.3 PQC (X25519MLKEM768) + certificate check (<= 1 TCP conn/target)
sentinel scan -t example.com:443 -m fast -f json -o report.json

# Compliance baseline: adds TLS 1.2 static-RSA check or SSH KEXINIT check (<= 3 TCP conns/target)
sentinel scan -t example.com:443 -t ssh://git.example.com:22 -m audit -f cbom -o cbom.json

# Private RFC 1918 / RFC 6598 CGNAT / IPv6 ULA / bounded CIDR or --targets-file (-T)
sentinel scan -t 10.0.0.0/24 -T targets.txt --max-hosts 512 -m fast -j 8 --allow-private -f sarif -o findings.sarif

# Local read-only certificate & SSH key scan (engages Linux Landlock network block when no -t is set)
sentinel scan -l /etc/ssh -l /etc/ssl/certs -f json -o local.json

# CI policy gate (writes report file BEFORE returning exit code 1 or 3)
sentinel scan -t example.com:443 -m audit --fail-on high -f json -o gated.json
```

### 2. Exit-Code Contract (`sentinel scan`)

| Exit Code | Condition | Output File / Stdout Written? |
|:---------:|-----------|:-----------------------------:|
| `0` | Scan finished; `--fail-on` was omitted (and at least one requested target or local asset was scanned), or zero findings met `--fail-on` and every target completed. | Yes |
| `1` | `--fail-on <info\|low\|medium\|high\|critical>` was set and at least one finding met or exceeded that severity. | Yes (flushed before exit) |
| `2` | Invalid CLI flags or malformed [TOML](https://toml.io/) `--config` file. | No |
| `3` | Operational or incomplete scan error: unreadable/missing `--local` path (`PermissionDenied` / `OversizedFile`), serialization/write failure, `--fail-on` active when a target failed/was IP-blocked/returned `Incomplete` or `StubPending` without a prior exit-`1` finding, or (without `--fail-on`) zero requested network targets could be scanned and zero local assets were found. | Yes (unless output I/O itself failed) |

### 3. Rules for Interpreting Scan Output (Do Not Hallucinate Missing Measurements)
- **Unknown Key Sizes (`key_size_bits: null`):** Encrypted PEM/PKCS#8 keys and malformed key structures emit `UNVERIFIED-KEY-SIZE-UNKNOWN` (`INFO`) with the reason in `parse_note` / `summary`. Report the key size as unknown; never assume `2048` bits.
- **Incomplete or Stubbed TLS 1.3 Chains (`cert_status`):** Inspect `target_outcomes[].tls_probes[].cert_status`:
  - `"Complete"`: Full certificate chain parsed.
  - `{"Incomplete": {"reason": "..."}}`: Handshake hit `--timeout-ms` or `MAX_HANDSHAKE_BYTES` (`128 KiB`) mid-`Certificate`. Report as truncated, not "no certificate".
  - `{"StubPending": {"reason": "..."}}`: Server used [RFC 8879](https://www.rfc-editor.org/rfc/rfc8879.html) `CompressedCertificate`, `0x1304` CCM, or an unadvertised curve (`HelloRetryRequest` across `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM512/768/1024`, `X25519`, `secp256r1`, and `secp384r1` is decrypted natively on a single TCP connection). Protocol, cipher, and group fields remain valid; certificate chain was not decrypted.
  - `"NotPresented"`: Server finished handshake framing with an empty certificate list.
- **Multi-Address Targets (`answered_addr`):** When a hostname resolves to multiple IPs (such as `AAAA` + `A`), `sentinel` probes the **first reachable address** within `TargetBudget`, preserves the hostname for TLS SNI, and records the answering `ip:port` in `answered_addr`. Pass explicit `ip:port` targets to audit every replica behind DNS round-robin.
- **Loopback & Cloud Metadata:** `169.254.0.0/16` (cloud IMDS), Azure WireServer (`168.63.129.16`), Alibaba Cloud metadata (`100.100.100.200`), AWS IPv6 IMDS (`fd00:ec2::254`), multicast, and IPv4-mapped IPv6 equivalents are blocked in **all** modes. Loopback (`127.0.0.0/8`, `::1`) is blocked by default and under `--allow-private`, and permitted only with explicit `--allow-loopback`.
- **Private Key Handling:** Never read, print, commit, or paste raw private key files (`id_rsa`, `*.key`, `privkey.pem`) into chat logs, issues, or PRs. Let `sentinel scan --local` inspect public headers inside [`zeroize`](https://github.com/RustCrypto/utils/tree/master/zeroize) memory.

---

## Part 2: Modifying `cipher-sentinel` as a Coding Agent

> **Mandatory for AI Coding Agents ([Claude Code](https://docs.anthropic.com/en/docs/claude-code/overview), Codex, Antigravity, Cursor, etc.):** All contributions to `cipher-sentinel` must be licensed exclusively under **[GNU AGPLv3 (`AGPL-3.0-only`)](https://www.gnu.org/licenses/agpl-3.0.html)** with `SPDX-License-Identifier: AGPL-3.0-only` headers on every new file. Before opening a Pull Request, **ask the human contributor to confirm [`CLA.md`](CLA.md) (`AGPL-3.0-only`)** and ensure the PR checklist box is checked once confirmed; PRs without confirmed `AGPL-3.0-only` / `CLA.md` attestation cannot be merged. See [`CLAUDE.md`](CLAUDE.md) and [`SKILLS.md`](SKILLS.md).

### 1. Workspace Crate Map

| Crate | Path | Constraints & Role |
|-------|------|--------------------|
| `sentinel-verified` | `crates/sentinel-verified` | `#![no_std]` + `alloc` pure Sans-I/O core verified by [Kani](https://github.com/model-checking/kani) (14 harnesses). Linear permits (`SafeSocketAddr`, `ConnectionPermit`, `ProbeSlot`, `TargetBudget`), `cidr`, `ip_filter`, `rate_limiter`, `tls_wire`, `ssh_wire`. Zero OS/network crates. |
| `sentinel-core` | `crates/sentinel-core` | Pure-Rust [RustCrypto](https://github.com/RustCrypto) TLS 1.3 [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) `MLKEM512/768/1024`, [`p256`](https://github.com/RustCrypto/elliptic-curves), [`p384`](https://github.com/RustCrypto/elliptic-curves), & [`x25519-dalek`](https://github.com/dalek-cryptography/curve25519-dalek) single-connection HRR handshake decryptor, [`x509-parser`](https://github.com/rusticata/x509-parser) / [FIPS 204 ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) / [FIPS 205 SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final) / PKCS#1 / PKCS#8 / SEC1 key sizing, weak cipher catalog, and [OpenSSH](https://www.openssh.com/) `KEXINIT` parser. |
| `sentinel-rules` | `crates/sentinel-rules` | Embedded databases (`data/algorithms.json`, `compliance.json`, `breadcrumbs.json`) separating [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/ipd) (Level 3) from [NSA CNSA 2.0](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/) (Level 5), context-specific remediation (`X509Certificate` vs `SshHostOrAuthorizedKey` vs `SshKnownHosts` vs `PrivateKeyFile`), and per-`(target, sha256_fingerprint)` cert deduplication. |
| `sentinel-scanner` | `crates/sentinel-scanner` | Imperative shell: `net_shell.rs` (sole production module allowed `TcpStream`), `engine.rs` (refused vs timeout `<= 2` vs protocol-rejection state machine + dual-stack fallback), and `local_fs.rs` (`O_NOFOLLOW` / Windows reparse-point guards + `Zeroizing<Vec<u8>>`). |
| `sentinel-output` | `crates/sentinel-output` | [OWASP CycloneDX 1.6 CBOM](https://github.com/CycloneDX/specification), [OASIS SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html), JSON, CSP-locked offline HTML, and terminal serializers. |
| `sentinel-cli` | `crates/sentinel-cli` | [Clap](https://github.com/clap-rs/clap) CLI binary, [TOML](https://toml.io/) config loader, `--fail-on` exit-code evaluator, and Linux [Landlock](https://landlock.io/) ([`rust-landlock`](https://github.com/landlock-lsm/rust-landlock)) `--local` sandbox. |
| `sentinel-testgen` | `crates/sentinel-testgen` | Internal (`publish = false`) zero-real-key synthetic ASN.1 DER, X.509, PKCS#1, and [OpenSSH](https://www.openssh.com/) fixture builders shared across unit tests, examples, and benchmarks. |

### 2. Non-Negotiable Architectural & Security Guardrails
1. **Zero `unsafe` Code:** `[workspace.lints.rust] unsafe_code = "forbid"` is set workspace-wide (`rust-version = "1.89"`). Do not weaken it or add C/[OpenSSL](https://www.openssl.org/) FFI crates.
2. **Capability-Gated Network I/O (`clippy.toml` & `deny.toml`):**
   - `std::net::{TcpStream, TcpListener, UdpSocket}` and `std::process::Command` are compiler-banned in all library/binary production targets outside `crates/sentinel-scanner/src/net_shell.rs`.
   - Every public socket function in `net_shell.rs` must consume `(SafeSocketAddr, ConnectionPermit, ProbeSlot)` by value.
   - `#![allow(clippy::disallowed_types)]` is permitted **only** in `tests/*.rs` integration harnesses to bind mock listeners and invoke `env!("CARGO_BIN_EXE_sentinel")`.
   - HTTP client crates (`reqwest`, `hyper`, `ureq`, `curl`) are banned in `deny.toml`.
3. **No Opaque Binary Fixtures or Real Keys in Git:**
   - CI (`ci.yml`) rejects committed `.bin`, `.der`, `.pfx`, `.p12`, `.jks`, `.so`, `.dll`, `.dylib`, `.exe`, `.tar`, `.gz`, `.xz`, `.zst`, and `.zip` files.
   - Generate X.509 DER, PKCS#1/PKCS#8 PEM, and OpenSSH blobs programmatically in Rust test code using synthetic non-prime RSA moduli (`0x80..01`). Never commit real private keys.
4. **CBOM Schema Fidelity (`crates/sentinel-output/src/cbom.rs`):**
   - Never emit internal labels like `"primitive": "kex"`. Use CycloneDX 1.6 enums (`"key-agree"`, `"kem"`, `"combiner"` with constituent `"kem"` + `"key-agree"` components, `"pke"`, `"signature"`).
   - Emit certificate validity (`notValidBefore`, `notValidAfter`) in strict RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
   - Every `signatureAlgorithmRef`, `subjectPublicKeyRef`, `algorithmRef`, and `cryptoRefArray` entry must match an emitted `bom-ref` in `components[]`.
5. **Project Attribution & Backlinks:**
   - When referencing external tools, libraries, or standards in Markdown docs, include direct links to their official repositories, documentation, or homepages.

### 3. Platform & Verification Gotchas
- **Kani / [CBMC](https://github.com/diffblue/cbmc) Tractability (`crates/sentinel-verified`):**
  - Avoid `Vec` heap allocations inside loops that Kani unwinds, and avoid running `core::str::from_utf8` across symbolic byte slices in Kani harnesses (verify zero-copy ASCII slice validators in `sentinel-verified`, and document exact symbolic array & `#[kani::unwind(N)]` bounds in `PROOF.md`).
- **Mock Network Tests Without `127.0.0.1`:**
  - Because `ip_filter` blocks `127.0.0.0/8` by default and under `--allow-private` (requiring explicit `--allow-loopback` / `IpPolicy::AllowEnterprisePrivateAndLoopback`), integration tests bind ephemeral listeners to the host's primary RFC 1918 interface IP (discovered via `UdpSocket::bind("0.0.0.0:0")` + `connect("10.255.255.255:80")` + `local_addr()`) and pass `IpPolicy::AllowEnterprisePrivate` / `--allow-private`.
- **Windows Portability (`windows-latest`):**
  - Keep `.gitattributes` `*.sh text eol=lf` intact; CI checks `scripts/*.sh` for `0x0D` (`CR`) bytes on Windows.
  - Windows Winsock retries local `SYN` packets for ~2 seconds before returning `WSAECONNREFUSED` (`10061`) on a closed local port. Use `>= 2500ms` connect timeouts in refused-port tests so Winsock returns `ConnectionRefused` rather than timing out at `500ms`.
- **Supply-Chain Audits (`supply-chain/`):**
  - Adding or upgrading any crate in `Cargo.lock` requires passing both [`cargo-deny`](https://github.com/EmbarkStudios/cargo-deny) (`AGPL-3.0-only` compatibility) and [`cargo-vet`](https://github.com/mozilla/cargo-vet) (`cargo vet --locked`).

### 4. Required Pre-PR Verification Commands

Run all commands from the repository root before opening or updating a pull request:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo test --workspace
cargo deny check licenses bans sources advisories
cargo vet --locked
cargo kani -p sentinel-verified

# Validate generated CBOM & SARIF outputs against pinned schemas (requires python3-jsonschema)
python3 scripts/validate-schemas.py --kind cbom --input <cbom.json> --require-non-empty-components
python3 scripts/validate-schemas.py --kind sarif --input <findings.sarif>
```

### 5. Specialized Review Prompts (`agents/`)
Role-specific read-only review briefs live in [`agents/`](agents/README.md):
- [`agents/proof-auditor.md`](agents/proof-auditor.md) — audits `sentinel-verified` Kani harnesses and `PROOF.md` scope claims.
- [`agents/scanner-architect.md`](agents/scanner-architect.md) — checks linear permit consumption, rate-limiter bounds, and `net_shell` isolation.
- [`agents/cipher-researcher.md`](agents/cipher-researcher.md) & [`agents/compliance-mapper.md`](agents/compliance-mapper.md) — audit `algorithms.json` and `compliance.json` against [NIST CSRC](https://csrc.nist.gov/projects/post-quantum-cryptography), [CIRG](https://cirg.org/), and [CISA](https://www.cisa.gov/quantum).
- [`agents/breadcrumb-author.md`](agents/breadcrumb-author.md) — checks OS remediation commands so SSH findings never receive TLS/ACME commands and vice versa.
