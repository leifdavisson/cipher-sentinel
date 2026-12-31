# PopsPQC (`popspqc`)

![PopsPQC — Retiring grandpa ciphers for the post-quantum era](docs/brand/popspqc-og-card.jpg)

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](https://www.gnu.org/licenses/agpl-3.0.html)
[![Verified with Kani](https://img.shields.io/badge/Formal_Verification-Kani-success)](https://model-checking.github.io/kani/)
[![Project Page](https://img.shields.io/badge/Technolust_Docs-GitHub_Pages-10b981)](https://leifdavisson.github.io/popspqc/)
[![LLMs.txt](https://img.shields.io/badge/AI_Context-llms.txt-a855f7)](https://leifdavisson.github.io/popspqc/llms.txt)
[![Ko-fi](https://img.shields.io/badge/Ko--fi-Fuel_the_Lab-FF5E5B?logo=ko-fi&logoColor=white)](https://ko-fi.com/leifdavisson)

**Retiring grandpa ciphers for the post-quantum era.**  
*Provably-Safe Operations & Protocol Scanner for Post-Quantum Cryptography (`PopsPQC`)*  
*Repository: <https://github.com/leifdavisson/popspqc> | License: [GNU AGPLv3 (`AGPL-3.0-only`)](https://www.gnu.org/licenses/agpl-3.0.html)*

> **Status: Public Beta (`v0.1.0-beta.3`, 2027-Q1 Rules Baseline)** — Pure standalone CLI with zero daemons, zero listening sockets, and zero C/[OpenSSL](https://www.openssl.org/) or container dependencies. Formerly *Cipher Sentinel*, renamed to **PopsPQC** (`popspqc`) to avoid commercial namespace collisions. See [`docs/CRYPTO_BASELINES_2027_Q1.md`](docs/CRYPTO_BASELINES_2027_Q1.md), [`docs/BRAND_POPSPQC.md`](docs/BRAND_POPSPQC.md), [`CONTRIBUTING.md`](CONTRIBUTING.md), [`AGENTS.md`](AGENTS.md), and [`GOVERNANCE.md`](GOVERNANCE.md).

**PopsPQC** (`popspqc`) is a single-binary command-line scanner built for network and infrastructure engineers. It inventories TLS and SSH endpoints across switches, routers, wireless controllers, firewalls, BMCs, and servers, detects `< 2048`-bit RSA/FFDHE keys, flags `TLS 1.2` static-RSA sessions (`TLS_RSA_WITH_*`) and expired/mismatched X.509 certificates, verifies `SSH` `Ed25519` + `mlkem768x25519-sha256` and `TLS 1.3` post-quantum key exchange (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, and pure `ML-KEM` per [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) / [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) plus [FIPS 204 ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) and [FIPS 205 SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final) certificates/keys, and exports **Terminal**, **JSON**, **[OWASP CycloneDX 1.6 CBOM](https://cyclonedx.org/capabilities/cbom/)**, **[OASIS SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)**, and **self-contained offline HTML** reports.

---

## Why PopsPQC?

1. **Formally Verified Core & Capability-Gated I/O ([Kani Rust Verifier](https://github.com/model-checking/kani)):**
   - Pure `#![no_std]` Sans-I/O protocol framers, bounded CIDR subnet expanders, sliding-window rate limiters, SSRF/IP filters, and linear capability permits (`SafeSocketAddr`, `ConnectionPermit`, `ProbeSlot`) in `crates/popspqc-verified` are formally verified across **14** [Kani](https://model-checking.github.io/kani/) ([CBMC](https://github.com/diffblue/cbmc)) proof harnesses within documented unwind bounds (see [`PROOF.md`](PROOF.md)); OS socket and filesystem adapters in `popspqc-scanner` are covered by integration and torture tests.
   - Workspace-wide `clippy.toml` (`disallowed-types`) and [`cargo-deny`](https://github.com/EmbarkStudios/cargo-deny) rules forbid `std::net::TcpListener`, `UdpSocket`, `Command`, HTTP client crates, and raw `TcpStream` outside one capability-gated network adapter (`popspqc-scanner::net_shell`).
2. **Three Bounded Network Scan Modes & Multi-Target Worker Pool:**
   - `--mode fast` (**`<= 1` TCP connection per target entry**): Sends one RFC 8446 / TLS 1.2 `ClientHello` offering `X25519MLKEM768` + `X25519` (seamlessly completing single-connection [RFC 8446 §4.1.4](https://www.rfc-editor.org/rfc/rfc8446#section-4.1.4) `HelloRetryRequest` retries across `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM512/768/1024`, `secp256r1`, and `secp384r1`), inspects `ServerHello` and TLS 1.2 `ServerKeyExchange`, and decrypts multi-record TLS 1.3 `Certificate` chains via pure-Rust [RustCrypto](https://github.com/RustCrypto) or parses cleartext TLS ≤ 1.2 chains via [`x509-parser`](https://github.com/rusticata/x509-parser).
   - `--mode audit` (**`<= 3` TCP connections per target entry**): Adds a dedicated TLS 1.2 `TLS_RSA_WITH_*` static-RSA acceptance probe and an unauthenticated [OpenSSH](https://www.openssh.com/) `SSH_MSG_KEXINIT` algorithm audit (`ssh://host[:port]` or port `22`).
   - `--mode extensive` (**`<= 12` TCP connections per target entry**): Sweeps legacy protocol versions (`SSLv3`, `TLS 1.0`, `TLS 1.1`, `TLS 1.2`) and weak cipher/FFDHE groups (`NULL`, `EXPORT`, `RC4`, `3DES`, `CBC`, `DHE`, `STATIC_RSA`) across a bounded `--concurrency` (`-j`) worker pool with per-IP concurrency of `1`, `40ms` spacing, and optional job-wide `--max-connections-per-ip <N>` capping.
3. **Diagnostic Certificate, SSH & Local Key Intelligence:**
   - Distinguishes subscriber `Leaf` certificates from `IntermediateCa` and `RootCa` trust anchors (`CERT-EXPIRED`, `CERT-NOT-YET-VALID`, `CERT-EXPIRING-SOON`, [RFC 6125](https://www.rfc-editor.org/rfc/rfc6125) `CERT-HOSTNAME-MISMATCH`, `CA-TRUST-WEAK-RSA-1024`), separates TLS/[Nginx](https://nginx.org/)/[Certbot](https://github.com/certbot/certbot) remediation from [OpenSSH](https://www.openssh.com/)/[Juniper Junos](https://www.juniper.net/documentation/product/us/en/junos-os/)/[Arista EOS](https://www.arista.com/en/products/eos)/[MikroTik RouterOS](https://help.mikrotik.com/docs/spaces/ROS/pages/328068/SSH) steps, and inspects `--local` PEM/DER/OpenSSH keys inside [`zeroize`](https://github.com/RustCrypto/utils/tree/master/zeroize) buffers with Linux [Landlock LSM](https://landlock.io/) ABI v4+ network-block and read-only filesystem sandboxing on `--local`-only scans.
4. **Pure Standalone CLI + Offline Report Formats (`terminal`, `json`, `cbom`, `sarif`, `html`):**
   - Zero web servers, zero daemons, and zero runtime dependencies—ships as standalone static Linux (`musl`), Windows (`.exe`), and macOS binaries. Need a browser-viewable deliverable for a change ticket or audit? Pass `--format html -o report.html` to generate a single-file, CSP-locked offline HTML report.

---

## Companion Open-Source Ecosystem & Credits

`popspqc` works alongside established open-source cryptographic discovery and network auditing tools:

| Project | Focus Area | Links |
|---------|------------|-------|
| **PQCA CBOMkit** | Source-code AST cryptography discovery (`sonar-cryptography`) & CycloneDX CBOM tooling | [Repository](https://github.com/PQCA/cbomkit) · [PQCA Homepage](https://pqca.org/) |
| **Open Quantum Safe (`liboqs`)** | Post-quantum algorithm prototyping & OpenSSL 3 `oqs-provider` | [Repository](https://github.com/open-quantum-safe/liboqs) · [oqs-provider](https://github.com/open-quantum-safe/oqs-provider) · [Homepage](https://openquantumsafe.org/) |
| **testssl.sh** | Comprehensive Bash/OpenSSL interactive TLS endpoint auditing | [Repository](https://github.com/testssl/testssl.sh) · [Homepage](https://testssl.sh/) |
| **SSLyze** | Scriptable Python TLS scanner & group enumeration | [Repository](https://github.com/nabla-c0d3/sslyze) · [Documentation](https://nabla-c0d3.github.io/sslyze/documentation/) |
| **ssh-audit** | Deep SSH server & client banner/algorithm/CVE analysis | [Repository](https://github.com/jtesta/ssh-audit) · [Homepage](https://www.sshaudit.com/) |
| **Zeek** & **Suricata** | Passive wire-speed network detection of live TLS 1.2 static-RSA sessions | [Zeek Repo](https://github.com/zeek/zeek) ([Docs](https://docs.zeek.org/)) · [Suricata Repo](https://github.com/OISF/suricata) ([Docs](https://docs.suricata.io/)) |

Built with **[Rust](https://www.rust-lang.org/)**, **[RustCrypto](https://github.com/RustCrypto)** ([`ml-kem`](https://github.com/RustCrypto/KEMs), [`p256`](https://github.com/RustCrypto/elliptic-curves), [`p384`](https://github.com/RustCrypto/elliptic-curves), [`aes-gcm`](https://github.com/RustCrypto/AEADs), [`chacha20poly1305`](https://github.com/RustCrypto/AEADs), [`hkdf`](https://github.com/RustCrypto/KDFs), [`sha2`](https://github.com/RustCrypto/hashes), [`zeroize`](https://github.com/RustCrypto/utils)), **[dalek-cryptography `x25519-dalek`](https://github.com/dalek-cryptography/curve25519-dalek)** ([dalek.rs](https://dalek.rs/)), **[Rusticata `x509-parser`](https://github.com/rusticata/x509-parser)**, **[rust-landlock](https://github.com/landlock-lsm/rust-landlock)** ([landlock.io](https://landlock.io/)), **[Serde](https://github.com/serde-rs/serde)** ([serde.rs](https://serde.rs/)), **[Clap](https://github.com/clap-rs/clap)** ([Docs](https://docs.rs/clap/)), **[Kani](https://github.com/model-checking/kani)** ([Docs](https://model-checking.github.io/kani/)), **[cargo-deny](https://github.com/EmbarkStudios/cargo-deny)** ([Docs](https://embarkstudios.github.io/cargo-deny/)), **[cargo-vet](https://github.com/mozilla/cargo-vet)**, and **[cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild)** / **[Zig](https://ziglang.org/)**. Full license notices are in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

---

## Quick Start

### 1. Precompiled Standalone Binaries & Source Build
Download a standalone archive for Linux, Windows, or macOS from [GitHub Releases](https://github.com/leifdavisson/popspqc/releases), or build from source (`Rust 1.89+`):
```bash
git clone https://github.com/leifdavisson/popspqc.git
cd popspqc
make release
./target/release/popspqc --help
```

### 2. Network & Local CLI Scans
```bash
# Fast mode: <= 1 TCP connection per target entry (checks TLS 1.3 X25519MLKEM768 + decrypts cert chain)
popspqc scan --target pq.cloudflareresearch.com:443 --mode fast

# Audit mode: <= 3 connections (adds TLS 1.2 static-RSA check + exports validated CycloneDX 1.6 CBOM)
popspqc scan --target example.com:443 --mode audit --format cbom -o cbom.json

# Extensive multi-host or bounded CIDR / targets-file sweep (-j 8) -> offline HTML report
popspqc scan \
  --target 10.20.30.0/24 \
  --targets-file oob-inventory.txt \
  --mode fast --concurrency 8 --allow-private \
  --format html -o network-audit.html

# CI / change-window policy gate (flushes SARIF 2.1.0 output before returning exit code 1 on >= HIGH findings)
popspqc scan --target api.example.com:443 --mode audit --fail-on high --format sarif -o findings.sarif

# Local read-only certificate & SSH key inventory (engages Landlock network block on Linux)
popspqc scan --local /etc/ssh --local /etc/ssl/certs --format terminal
```

---

## Contributing & Open Roadmap

Read [`CONTRIBUTING.md`](CONTRIBUTING.md), [`CLA.md`](CLA.md), [`AGENTS.md`](AGENTS.md), [`CLAUDE.md`](CLAUDE.md), [`SKILLS.md`](SKILLS.md), [`PROOF.md`](PROOF.md), [`docs/OPERATIONS.md`](docs/OPERATIONS.md), and [`docs/SAFETY.md`](docs/SAFETY.md) before opening a pull request.

> **Using AI Coding Agents (including [Claude Code](https://docs.anthropic.com/en/docs/claude-code/overview), Codex, Antigravity, or Cursor)?**
> All human and AI-assisted contributions **must** be licensed exclusively under **[GNU AGPLv3 (`AGPL-3.0-only`)](https://www.gnu.org/licenses/agpl-3.0.html)**, carry `SPDX-License-Identifier: AGPL-3.0-only` on every new file, and have the human contributor confirm [`CLA.md`](CLA.md) (`AGPL-3.0-only`) in the Pull Request checklist before merge. Start by loading [`CLAUDE.md`](CLAUDE.md), [`AGENTS.md`](AGENTS.md), and [`SKILLS.md`](SKILLS.md).

Open roadmap items:
- **TLS 1.3 Optional Extensions (`crates/popspqc-core/src/tls13_decrypt.rs`):** [RFC 8879](https://www.rfc-editor.org/rfc/rfc8879.html) `compress_certificate` decoding and `TLS_AES_128_CCM_SHA256` (`0x1304`) AEAD support.
- **STARTTLS Protocol Adapters:** Non-intrusive pre-TLS negotiation for SMTP (`587`), PostgreSQL (`5432`), and LDAP (`389`).
- **Expanded Verification:** Optional unbounded deductive specifications with [Verus](https://github.com/verus-lang/verus).

---

## Sponsorship & Lab Fuel

If `popspqc` helps your team audit post-quantum readiness, detect weak TLS/SSH cryptography, or generate [OWASP CycloneDX 1.6 CBOM](https://cyclonedx.org/capabilities/cbom/) compliance artifacts, you can support formal verification compute and protocol testbeds on **[Ko-fi (`https://ko-fi.com/leifdavisson`)](https://ko-fi.com/leifdavisson)** — see [`FUNDING.md`](FUNDING.md) for sponsorship details and guardrails.

---

## License

Copyright (C) 2026 PopsPQC Contributors.  
Licensed exclusively under the **GNU Affero General Public License v3.0 (`AGPL-3.0-only`)** — see [`LICENSE`](LICENSE) and [`SOURCE_OFFER.md`](SOURCE_OFFER.md).
