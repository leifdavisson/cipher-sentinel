# Cipher Sentinel (`sentinel`) — `v0.1.0-alpha.1`

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](https://www.gnu.org/licenses/agpl-3.0.html)
[![Verified with Kani](https://img.shields.io/badge/Formal_Verification-Kani-success)](https://model-checking.github.io/kani/)

**Provable-Safe, Cross-Platform Cryptographic & Post-Quantum Cipher Inventory Scanner**  
*Repository: <https://github.com/leifdavisson/cipher-sentinel> | License: [GNU AGPLv3 (`AGPL-3.0-only`)](https://www.gnu.org/licenses/agpl-3.0.html)*

> **Status: Alpha (`v0.1.0-alpha.1`)** — Actively welcoming contributors, security reviewers, and protocol engineers! See [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`GOVERNANCE.md`](GOVERNANCE.md).

`cipher-sentinel` helps administrators inventory cryptographic keys and certificates, retire `RSA-1024`, detect legacy `TLS 1.2` static-RSA sessions (`TLS_RSA_WITH_*`), audit `SSH` `Ed25519` + `mlkem768x25519-sha256` readiness, verify `TLS 1.3` hybrid `X25519MLKEM768` ([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) / [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)), and export valid [OWASP CycloneDX 1.6 CBOM](https://cyclonedx.org/capabilities/cbom/) and [OASIS SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) reports with step-by-step remediation breadcrumbs.

---

## Why Cipher Sentinel?

1. **Mathematically Bounded Non-Intrusiveness ([Kani Rust Verifier](https://github.com/model-checking/kani)):**
   - Pure `#![no_std]` Sans-I/O protocol framers, sliding-window rate limiters, SSRF/IP filters, and unforgeable linear capability permits (`SafeSocketAddr`, `ConnectionPermit`, `ProbeSlot`) in `crates/sentinel-verified` are formally verified with [Kani](https://model-checking.github.io/kani/) ([CBMC](https://github.com/diffblue/cbmc)).
   - Workspace-wide `clippy.toml` (`disallowed-types`) and [`cargo-deny`](https://github.com/EmbarkStudios/cargo-deny) rules forbid `std::net::TcpStream`, `UdpSocket`, `Command`, and HTTP client crates everywhere outside one capability-gated 180-line network adapter (`sentinel-scanner::net_shell`).
2. **Three Provably Bounded Network Scan Modes:**
   - `--mode fast` (**`<= 1` TCP connection/target**): Sends one RFC 8446 / TLS 1.2 `ClientHello` offering `X25519MLKEM768` + `X25519`, inspects `ServerHello`, and decrypts TLS 1.3 `Certificate` chains via pure-Rust [RustCrypto](https://github.com/RustCrypto) (falling back cleanly to documented Sprint 2 stubs on uncommon extensions like `HelloRetryRequest` or RFC 8879 compressed certs) or parses cleartext TLS ≤ 1.2 certificates via [`x509-parser`](https://github.com/rusticata/x509-parser).
   - `--mode audit` (**`<= 3` TCP connections/target**): Adds a dedicated TLS 1.2 `TLS_RSA_WITH_*` static-RSA acceptance probe and an unauthenticated SSH `SSH_MSG_KEXINIT` algorithm audit.
   - `--mode extensive` (**`<= 12` TCP connections/target**): Sweeps legacy protocol versions (`SSLv3`, `TLS 1.0`, `TLS 1.1`, `TLS 1.2`) and weak cipher groups (`NULL`, `EXPORT`, `RC4`, `3DES`, `CBC`, `STATIC_RSA`) to verify legacy ciphers are disabled.
3. **Read-Only Cross-Platform Local Inventory (`--local <PATH>`):**
   - Scans X.509 PEM/DER certificates and OpenSSH keys across **Linux, Windows, and macOS** with `O_NOFOLLOW`/reparse-point symlink guards, `1 MiB` file bounds, [`zeroize`](https://github.com/RustCrypto/utils)-protected private-key header inspection, and Linux [Landlock LSM](https://landlock.io/) (`rust-landlock`) kernel network blocking.
4. **Zero C/OpenSSL Dependencies & `FROM scratch` Container:**
   - 100% pure Rust—produces standalone static Linux (`musl`), Windows (`.exe`), macOS, and unprivileged `FROM scratch` Docker binaries.

---

## Companion Open-Source Ecosystem & Credits

`cipher-sentinel` is designed to work alongside established open-source cryptographic discovery and auditing projects:

| Project | Focus Area | Links |
|---------|------------|-------|
| **PQCA CBOMkit** | Source-code AST cryptography discovery (`sonar-cryptography`) & CycloneDX CBOM tooling | [Repository](https://github.com/PQCA/cbomkit) · [PQCA Homepage](https://pqca.org/) |
| **Open Quantum Safe (`liboqs`)** | Post-quantum algorithm prototyping & OpenSSL 3 `oqs-provider` | [Repository](https://github.com/open-quantum-safe/liboqs) · [oqs-provider](https://github.com/open-quantum-safe/oqs-provider) · [Homepage](https://openquantumsafe.org/) |
| **testssl.sh** | Comprehensive Bash/OpenSSL interactive TLS endpoint auditing | [Repository](https://github.com/testssl/testssl.sh) · [Homepage](https://testssl.sh/) |
| **SSLyze** | Scriptable Python TLS scanner & group enumeration | [Repository](https://github.com/nabla-c0d3/sslyze) · [Documentation](https://nabla-c0d3.github.io/sslyze/documentation/) |
| **ssh-audit** | Deep SSH server & client banner/algorithm/CVE analysis | [Repository](https://github.com/jtesta/ssh-audit) · [Homepage](https://www.sshaudit.com/) |
| **Zeek** & **Suricata** | Passive wire-speed network detection of live TLS 1.2 static-RSA sessions | [Zeek Repo](https://github.com/zeek/zeek) ([Docs](https://docs.zeek.org/)) · [Suricata Repo](https://github.com/OISF/suricata) ([Docs](https://docs.suricata.io/)) |

Built with **[Rust](https://www.rust-lang.org/)**, **[RustCrypto](https://github.com/RustCrypto)** ([`ml-kem`](https://github.com/RustCrypto/KEMs), [`aes-gcm`](https://github.com/RustCrypto/AEADs), [`chacha20poly1305`](https://github.com/RustCrypto/AEADs), [`hkdf`](https://github.com/RustCrypto/KDFs), [`sha2`](https://github.com/RustCrypto/hashes), [`zeroize`](https://github.com/RustCrypto/utils)), **[dalek-cryptography `x25519-dalek`](https://github.com/dalek-cryptography/curve25519-dalek)** ([dalek.rs](https://dalek.rs/)), **[Rusticata `x509-parser`](https://github.com/rusticata/x509-parser)**, **[rust-landlock](https://github.com/landlock-lsm/rust-landlock)** ([landlock.io](https://landlock.io/)), **[Serde](https://github.com/serde-rs/serde)** ([serde.rs](https://serde.rs/)), **[Clap](https://github.com/clap-rs/clap)** ([Docs](https://docs.rs/clap/)), **[Kani](https://github.com/model-checking/kani)** ([Docs](https://model-checking.github.io/kani/)), **[cargo-deny](https://github.com/EmbarkStudios/cargo-deny)** ([Docs](https://embarkstudios.github.io/cargo-deny/)), and **[cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild)** / **[Zig](https://ziglang.org/)**. Full license notices are in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

---

## Quick Start

### 1. Precompiled Binaries & Source Build
Download a standalone archive for Linux or Windows from [GitHub Releases](https://github.com/leifdavisson/cipher-sentinel/releases), or build from source:
```bash
git clone https://github.com/leifdavisson/cipher-sentinel.git
cd cipher-sentinel
cargo build --release -p sentinel-cli
./target/release/sentinel --help
```

### 2. Network & Local Scans
```bash
# Fast mode: provably <= 1 TCP connection per target (checks TLS 1.3 X25519MLKEM768 + decrypts cert chain)
sentinel scan --target pq.cloudflareresearch.com:443 --mode fast

# Audit mode: <= 3 connections (adds TLS 1.2 static-RSA acceptance probe + emits CycloneDX 1.6 CBOM)
sentinel scan --target example.com:443 --mode audit --format cbom -o cbom.json

# Extensive mode: <= 12 connections (sweeps SSLv3/TLS1.0/1.1, 3DES, RC4, NULL/EXPORT, CBC, static-RSA)
sentinel scan --target legacy.internal.example:443 --mode extensive --allow-private

# SSH audit (port 22 or --ssh): checks mlkem768x25519-sha256 & ssh-ed25519 vs legacy ssh-rsa
sentinel scan --target git.example.com:22 --mode audit

# Local read-only certificate & SSH key inventory (engages Landlock network block on Linux)
sentinel scan --local /etc/ssh --format terminal
```

### 3. Docker Container (`FROM scratch`, Non-Root `65532:65532`)
```bash
docker build -t cipher-sentinel:latest .

# Air-gapped local scan (--network=none guarantees zero network packets at container runtime)
docker run --rm --network=none --read-only --cap-drop=ALL \
  -v /etc/ssh:/scan:ro cipher-sentinel:latest scan --local /scan
```

---

## Contributing & Open Roadmap (Sprint 2+)

We welcome contributors! Good first areas for collaborators:
- **TLS 1.3 Edge-Case Stubs (`crates/sentinel-core/src/tls13_decrypt.rs`):** Completing 2-step `HelloRetryRequest` negotiation, [RFC 8879](https://www.rfc-editor.org/rfc/rfc8879.html) `compress_certificate` decoding, and multi-batch large PQC (`SLH-DSA`) certificate reads.
- **STARTTLS Protocol Adapters:** Non-intrusive pre-TLS negotiation for SMTP (`587`), PostgreSQL (`5432`), and LDAP (`389`).
- **Expanded Verification:** Optional unbounded deductive specifications with [Verus](https://github.com/verus-lang/verus).

Read [`CONTRIBUTING.md`](CONTRIBUTING.md), [`PROOF.md`](PROOF.md), and [`docs/SAFETY.md`](docs/SAFETY.md) before opening a pull request.

---

## License

Copyright (C) 2026 Cipher Sentinel Contributors.  
Licensed exclusively under the **GNU Affero General Public License v3.0 (`AGPL-3.0-only`)** — see [`LICENSE`](LICENSE) and [`SOURCE_OFFER.md`](SOURCE_OFFER.md).
