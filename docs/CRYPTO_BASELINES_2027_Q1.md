<!-- Copyright (C) 2026 PopsPQC Contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# Cryptographic Baselines & Quarterly Update Runbook — Q1 2027 (January 2027)

**Effective Baseline:** `2027-01-01` (embedded in [`crates/popspqc-rules/data/algorithms.json`](../crates/popspqc-rules/data/algorithms.json), [`compliance.json`](../crates/popspqc-rules/data/compliance.json), and [`breadcrumbs.json`](../crates/popspqc-rules/data/breadcrumbs.json))  
**Cadence:** Quarterly (`Q1 Jan` · `Q2 Apr` · `Q3 Jul` · `Q4 Oct`)

---

## 1. Executive Summary: What Changed in December 2026 / January 2027

Following responsible disclosures from frontier AI ("superintelligence") labs demonstrating novel mathematical shortcuts impacting classical public-key cryptography, U.S. national security and standards agencies (**ONCD**, **NSA**, **CISA**, **NIST**, and **ODNI**) issued coordinated guidance on **December 2, 2026** and a detailed **Follow-Up Joint Statement on December 30, 2026** alongside an overhauled **NIST Cryptographic Algorithm Transitions** schedule and the **January 1, 2027 NSA CNSA 2.0 NSS procurement gate**:

1. **Three Cryptographic Systems Flagged for Immediate Mitigation (Tier 1 — Disallowed / Urgent):**
   - **DSA (Digital Signature Algorithm)** — all sizes (`ssh-dss`, legacy X.509/PKCS DSA keys; previously removed from generation in FIPS 186-5).
   - **Deprecated Finite-Field Diffie-Hellman (DH) Groups** — explicitly calling out **IKE groups 22, 23, and 24** and legacy `< 2048`-bit FFDHE (`diffie-hellman-group1-sha1`, `group14-sha1`, Logjam-class TLS DHE).
   - **Elliptic-Curve Pairing-Based Cryptography** — pairing-friendly curves (e.g., **BN254 / alt_bn128**, **BLS12-381**) used in specialized authentication, zero-knowledge proofs, and validator signatures.
2. **Accelerated Phase-Out of `< 384`-Bit Elliptic Curves (Tier 2 — Deprecated Immediately, Disallowed After Dec 31, 2027):**
   - **NIST** immediately **deprecated** all elliptic curves smaller than 384 bits — explicitly including **P-256** (`ECDH`/`ECDSA`), **Ed25519**, **P-224**, **K-233**, **B-233**, **K-283**, and **B-283** — superseding earlier timelines in SP 800-131A and NIST IR 8547.
   - **After December 31, 2027**, `< 384`-bit curves are **disallowed** for *new* digital signatures and *new* key establishment (legacy verification of existing signatures and recomputing keys for previously protected data remains permitted as a legacy exception).
   - Reflecting this shift, **[OpenSSH](https://www.openssh.com/)** changed the default `ssh-keygen` key type from `ed25519` to **ECDSA NIST P-384 (`ecdsa-sha2-nistp384`)** and added support for composite post-quantum host/user signatures (**`ssh-mldsa87-p384`** / `ssh-mldsa44-ed25519`).
3. **Compressed Deadlines for Larger Classical Public-Key Cryptography (Tier 3 — Deprecated Dec 31, 2028; Disallowed Dec 31, 2032):**
   - **RSA (`>= 2048` bits)** and **`>= 384`-bit elliptic curves** (**P-384**, **P-521**, **Ed448**) now serve as the approved classical interim bridge, moving to **deprecated after December 31, 2028** and **generally disallowed after December 31, 2032** (compressed from the prior 2030/2035 IR 8547 schedule).
4. **NSA CNSA 2.0 Procurement Gate Takes Effect January 1, 2027:**
   - Under **[CNSSP 15 / NSA CNSA 2.0](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/)**, new acquisitions for U.S. National Security Systems (NSS) delivered on or after **January 1, 2027** must natively support CNSA 2.0 algorithms (**ML-KEM-1024**, **ML-DSA-87**, **AES-256**, **SHA-384 / SHA-512**, and **LMS / XMSS** for firmware/software signing), ahead of legacy phase-out by **December 31, 2030** and full mandate by **December 31, 2031**.

---

## 2. January 2027 Safe vs. Transitional vs. Unsafe Cipher Matrix

### 2.1 TLS 1.3 & TLS 1.2 Key Exchange (`NamedGroup` / `CipherSuite` KEX)

| Classification | Algorithm / Wire Name | NIST Status (Jan 2027) | CNSA 2.0 (NSS) | Scanner Rule / Notes |
|---|---|---|---|---|
| **SAFE (Target PQC)** | `MLKEM1024` (`0x0202`) | Approved (FIPS 203 Cat. 5) | **Approved** | Pure PQC Level 5; satisfies Jan 1, 2027 NSS gate |
| **SAFE (Target Hybrid)** | `SecP384r1MLKEM1024` (`0x11ED`) | Approved Hybrid (Cat. 5 + P-384) | Hybrid bridge | Pairs `>=384`-bit classical P-384 with ML-KEM-1024 |
| **SAFE (Commercial Hybrid)** | `X25519MLKEM768` (`0x11EC`), `SecP256r1MLKEM768` (`0x11EB`) | Approved Hybrid (RFC 10024, Cat. 3) | Below Cat. 5 | ML-KEM-768 preserves Cat. 3 PQC confidentiality even as standalone 256-bit curves deprecate |
| **SAFE (Pure PQC Cat. 3)** | `MLKEM768` (`0x0201`) | Approved (FIPS 203 Cat. 3) | Below Cat. 5 | Meets commercial NIST Cat. 3 baseline |
| **PARTIAL (Low PQC Margin)** | `MLKEM512` (`0x0200`) | Approved (FIPS 203 Cat. 1) | Not approved | Emits `TLS-PQC-LEVEL1-MLKEM512` (`LOW`); upgrade to Cat. 3/5 |
| **TRANSITIONAL (Non-PQC)** | `secp384r1`, `secp521r1`, `ffdhe3072`, `ffdhe4096` | Deprecated `2028-12-31`, Disallowed `2032-12-31` | Not approved | Emits `MISSING-PQC-HYBRID-KEX-TLS` (`MEDIUM`); acceptable classical fallback only |
| **DEPRECATED (<384-bit ECC)** | Standalone `X25519`, `secp256r1` (`P-256`), `secp224r1` | **Deprecated Now**, Disallowed `2027-12-31` | Not approved | Emits `MISSING-PQC-HYBRID-KEX-TLS` (`MEDIUM`); prioritize ML-KEM hybrid or P-384 |
| **UNSAFE / IMMEDIATE** | Static RSA (`TLS_RSA_WITH_*`) | **Disallowed** (SP 800-52r2) | Prohibited | Emits `STATIC-RSA-TLS12` (`HIGH`); zero Forward Secrecy (HNDL exposed) |
| **UNSAFE / IMMEDIATE** | FFDHE `< 2048` bits, IKE Groups `22/23/24`, `EXPORT` / `ANON` DH | **Immediate Mitigation** (Dec 2026 USG Statement) | Prohibited | Emits `TLS-WEAK-FFDHE-PARAMS` (`HIGH`) or `TLS-DEPRECATED-PROTOCOL-OR-BROKEN-CIPHER` (`CRITICAL`) |

### 2.2 Symmetric Ciphers & Cryptographic Hashes

| Classification | Algorithm | NIST Commercial | CNSA 2.0 (NSS) | Notes |
|---|---|---|---|---|
| **SAFE (Gold Standard)** | `AES-256-GCM`, `SHA-384`, `SHA-512` | Approved | **Required** | 128+ bit post-quantum symmetric/hash margin (Grover-resistant) |
| **SAFE (Commercial)** | `ChaCha20-Poly1305`, `SHA-256`, `SHA-3-256/384` | Approved | Not general CNSA 2.0 | Strong commercial TLS 1.3/1.2 AEAD & hashing (`SHA-256` allowed in SP 800-208 LMS/XMSS) |
| **PARTIAL (Commercial Only)** | `AES-128-GCM`, `AES-128-CCM` | Approved (Cat. 1) | **Not approved** | Prefer `AES-256-GCM` for CNSA 2.0 and long-lived confidentiality |
| **DEPRECATED (Legacy Mode)** | `TLS 1.2 ECDHE/DHE + AES-CBC-SHA*` | Deprecated (prefer AEAD) | Prohibited | Emits `TLS-WEAK-LEGACY-CBC` (`MEDIUM`) |
| **UNSAFE / BROKEN** | `3DES`, `RC4`, `NULL`, `EXPORT`, `DES`, `SHA-1`, `MD5`, `SSL 3.0`, `TLS 1.0`, `TLS 1.1` | **Disallowed** (RFC 8996 / SP 800-52r2) | Prohibited | Emits `TLS-DEPRECATED-PROTOCOL-OR-BROKEN-CIPHER` (`CRITICAL`) / `CERT-WEAK-SHA1-SIGNATURE` (`HIGH`) |

### 2.3 Digital Signatures, X.509 Certificates & SSH Keys

| Classification | Algorithm | NIST Status (Jan 2027) | CNSA 2.0 (NSS) | Scanner Rule / Remediation |
|---|---|---|---|---|
| **SAFE (Target PQC)** | `ML-DSA-87` (FIPS 204), `LMS` / `XMSS` (SP 800-208 firmware/code) | Approved (Cat. 5) | **Approved** | Zero findings; CNSA 2.0 target signature suite |
| **SAFE (Commercial PQC)** | `ML-DSA-65`, `ML-DSA-44`, `SLH-DSA-128/192/256` (FIPS 205), `ssh-mldsa87-p384`, `ssh-mldsa44-ed25519` | Approved (FIPS 204/205) | Cat. 5 (`ML-DSA-87`) for NSS | Zero findings; composite SSH signatures supported in OpenSSH Dec 2026+ |
| **TRANSITIONAL (Interim Bridge)** | `ECDSA-P384` (`secp384r1` / `ecdsa-sha2-nistp384`), `ECDSA-P521`, `Ed448` | Deprecated `2028-12-31`, Disallowed `2032-12-31` | Transitional only | Zero sub-384 findings; OpenSSH Dec 2026 default key type (`-t ecdsa -b 384`) |
| **TRANSITIONAL (RSA >= 2048)** | `RSA-2048`, `RSA-3072`, `RSA-4096` | Deprecated `2028-12-31`, Disallowed `2032-12-31` | Not approved | Emits `LOW` migration finding (`RSA-CERT-ECDSA-MIGRATION`, `SSH-RSA-KEY-ED25519-MIGRATION`, `LOCAL-RSA-PRIVATE-KEY-MIGRATION`) recommending P-384 interim -> ML-DSA |
| **DEPRECATED (<384-bit ECC)** | `ECDSA-P256`, `ECDSA-P224`, `Ed25519`, `K-233/B-233`, `K-283/B-283` | **Deprecated Now**, Disallowed `2027-12-31` (new sigs/KEX) | Prohibited | Emits `TLS-ECC-SUB384-DEPRECATED-2027` / `SSH-ECC-SUB384-DEPRECATED-2027` / `LOCAL-ECC-SUB384-DEPRECATED-2027` (`LOW`) |
| **UNSAFE / IMMEDIATE** | **All DSA** (`ssh-dss`, `DSA-1024/2048`), **RSA `< 2048`**, **SHA-1 signatures**, **Pairing-Based ECC** (`BN254`, `BLS12-381`) | **Immediate Mitigation / Disallowed** | Prohibited | Emits `CRITICAL` (`RSA-1024-KEY-OR-CERT`, `SSH-DEPRECATED-DSA-OR-SHA1-KEX`) or `HIGH` (`CERT-WEAK-SHA1-SIGNATURE`) |

### 2.4 SSH Key Exchange (`SSH_MSG_KEXINIT`)

| Classification | KEX Algorithm | Status (Jan 2027) |
|---|---|---|
| **SAFE (PQC Hybrid)** | `mlkem768x25519-sha256` | OpenSSH 10+ default PQC hybrid KEX |
| **SAFE (Legacy PQC Hybrid)** | `sntrup761x25519-sha512` / `sntrup761x25519-sha512@openssh.com` | Pre-FIPS-203 PQC hybrid fallback; prefer `mlkem768x25519-sha256` |
| **TRANSITIONAL** | `ecdh-sha2-nistp384`, `ecdh-sha2-nistp521` | `>=384`-bit classical fallback when peer lacks ML-KEM |
| **DEPRECATED** | `curve25519-sha256`, `ecdh-sha2-nistp256` | Standalone `<384`-bit ECC KEX; enable `mlkem768x25519-sha256` |
| **UNSAFE / IMMEDIATE** | `diffie-hellman-group1-sha1`, `diffie-hellman-group14-sha1`, `diffie-hellman-group-exchange-sha1` | **CRITICAL** (`SSH-DEPRECATED-DSA-OR-SHA1-KEX`) |

---

## 3. Primary Authoritative Sources (Direct Backlinks)

- **USG Follow-Up Joint Statement on Post-Quantum Cryptography (Dec 30, 2026):**
  - [NSA Press Release](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4388401/usg-follow-up-joint-statement-on-post-quantum-cryptography/)
  - [CISA Statement](https://www.cisa.gov/news-events/news/usg-follow-up-joint-statement-post-quantum-cryptography)
  - [NIST CSRC News](https://csrc.nist.gov/News/2026/usg-follow-up-joint-statement-on-pqc)
- **USG Initial Joint Statement on Recent Advances in Cryptographic & Cybersecurity Capabilities (Dec 2, 2026):**
  - [NSA Press Release](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4379201/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/)
  - [CISA Statement](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities)
- **NIST Post-Quantum Standards & Algorithm Transitions:**
  - [NIST Post-Quantum Cryptography Project](https://csrc.nist.gov/projects/post-quantum-cryptography)
  - [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) · [NIST FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final) · [NIST FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final)
  - [NIST SP 800-227 (Recommendations for Key-Encapsulation Mechanisms)](https://csrc.nist.gov/pubs/sp/800/227/final)
  - [NIST SP 800-52 Rev. 2 (TLS Guidelines)](https://csrc.nist.gov/pubs/sp/800/52/r2/final) · [NIST SP 800-131A Rev. 3](https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd)
- **NSA, CISA & IETF Specifications:**
  - [NSA CNSA 2.0 / Post-Quantum Cybersecurity Resources](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/)
  - [CISA Post-Quantum Cryptography Initiative](https://www.cisa.gov/quantum)
  - [IETF RFC 10024 (PQ/T Hybrid Key Exchange in TLS 1.3)](https://www.rfc-editor.org/rfc/rfc10024.html) · [IANA TLS Parameters](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml) · [IANA SSH Protocol Parameters](https://www.iana.org/assignments/ssh-parameters/ssh-parameters.xhtml)
- **International & Open-Source Baselines:**
  - [OpenSSH](https://www.openssh.com/) · [Cryptography Incident Review Group (CIRG)](https://cirg.org/) · [German BSI TR-02102](https://www.bsi.bund.de/EN/Home/home_node.html) · [CA/Browser Forum Baseline Requirements](https://cabforum.org/working-groups/server/baseline-requirements/documents/)

---

## 4. Quarterly Cryptographic Update Runbook (`Q1 / Q2 / Q3 / Q4`)

Run this workflow during the **first week of January (Q1), April (Q2), July (Q3), and October (Q4)** (or out-of-band on an emergency NIST/NSA/CISA/CIRG advisory):

### Step 1: Pull Primary Authoritative Feeds
Check each primary source for newly finalized standards, revised transition dates, newly registered IANA codepoints, or deprecated algorithms:
1. **[NIST CSRC Algorithm Transitions & PQC Project](https://csrc.nist.gov/projects/post-quantum-cryptography)** — track FIPS 206 (`FN-DSA`), `HQC` draft/final standard (targeted 2027), and any changes to the `2027-12-31` / `2028-12-31` / `2032-12-31` milestones.
2. **[NSA CNSA 2.0](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/)** & **[CISA Quantum](https://www.cisa.gov/quantum)** — track CNSSP 15 milestones, PQC Product Categories, and joint advisories.
3. **[IANA TLS Parameters](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml)** & **[IANA SSH Parameters](https://www.iana.org/assignments/ssh-parameters/ssh-parameters.xhtml)** — check for newly assigned `NamedGroup`, `SignatureScheme` (ML-DSA / composite X.509 & TLS 1.3), and SSH `KEX` / host-key identifiers.
4. **[OpenSSH Releases](https://www.openssh.com/)** & **[OpenSSL](https://www.openssl.org/)** — verify default key types, composite PQC host key names, and deprecated legacy algorithms.
5. **[CIRG](https://cirg.org/)**, **[BSI](https://www.bsi.bund.de/EN/Home/home_node.html)**, and **[CA/B Forum](https://cabforum.org/)** — cross-verify international alignment and certificate lifetime/algorithm rules.

### Step 2: Update Embedded Data & Protocol Parsers
Update the repository in lockstep so every rule ID, compliance citation, breadcrumb command, and CBOM mapping stays synchronized:
1. **`crates/popspqc-rules/data/algorithms.json`** — bump `"version": "YYYY-MM-DD"`, refresh `"sources"`, and update `risk`, `deprecated`, `disallowed`, and `replacement` entries.
2. **`crates/popspqc-rules/data/compliance.json`** — update deadlines, framework statuses, and primary citations. Every rule ID in `breadcrumbs.json` **must** have a non-empty compliance mapping.
3. **`crates/popspqc-rules/data/breadcrumbs.json`** — update OS-specific remediation commands (`linux/macos`, `windows`, `network-os`), verifying that SSH rules never emit TLS/Certbot commands and TLS rules never emit SSH commands.
4. **Rust parsers & rule engine (when new wire codepoints or rules are added):**
   - `crates/popspqc-core/src/cipher_catalog.rs` (TLS cipher suites & `NamedGroup` PQC levels)
   - `crates/popspqc-core/src/cert_inspector.rs` (X.509 / PKCS#8 OIDs & OpenSSH public key algorithms)
   - `crates/popspqc-core/src/ssh_prober.rs` (SSH KEX & host key parsing)
   - `crates/popspqc-rules/src/lib.rs` (rule evaluation & deterministic unit tests)
   - `crates/popspqc-output/src/cbom.rs` (CycloneDX 1.6 primitive & NIST quantum level mappings)
5. **Baseline snapshot doc** — archive or add `docs/CRYPTO_BASELINES_<YYYY>_Q<N>.md` summarizing the quarter's delta.

### Step 3: Mandatory Verification Gate Before Merge
Run all repository checks from the workspace root before opening the quarterly update PR:
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo test --workspace
cargo deny check licenses bans sources advisories
cargo vet --locked
cargo kani -p popspqc-verified
```
