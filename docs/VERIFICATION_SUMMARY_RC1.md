# Release Candidate Verification Summary (`v0.1.0-alpha.2-rc.1`)

- **Audited Baseline Commit:** `bd4da5287a6feed758b81c9f7499adbf953257c6` (`main`)
- **Release State:** **Draft Release Candidate ONLY** (`draft: true`, **no `v0.1.0-alpha.2` tag created or published**)
- **License:** GNU Affero General Public License v3.0 only (`AGPL-3.0-only`)

---

## 1. What Failed Before (`bd4da52`) vs. What Passed After (`0.1.0-alpha.2-rc.1`)

| Area | Reproduced Failure on `bd4da52` | Verified Fix in `0.1.0-alpha.2-rc.1` | PR |
|------|---------------------------------|--------------------------------------|:--:|
| **CBOM Validation & SSH Export** | `--format cbom` emitted `"primitive": "kex"` and RFC 2822 `notValidAfter` (failing [CycloneDX 1.6](https://github.com/CycloneDX/specification) + [`python-jsonschema`](https://github.com/python-jsonschema/jsonschema) `FormatChecker()`), and [OpenSSH](https://www.openssh.com/)-only scans produced `"components": []`. *(Nuance: `signatureAlgorithmRef` passed raw JSON Schema `refType` string syntax on `bd4da52`, so referential `bom-ref` integrity is now enforced explicitly too.)* | Pinned offline CycloneDX 1.6 & [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) schemas + RFC 3339 UTC `date-time` validator (`scripts/validate-schemas.py`); emits `key-agree`, `kem`, `combiner` + constituent algorithms, RFC 3339 UTC cert validity, and full SSH `protocol`/KEX/host-key components (`cli_cbom_sarif_e2e`). | [#1](https://github.com/leifdavisson/cipher-sentinel/pull/1) |
| **RSA Key Sizing, CBC Rule, Remediation & Dedup** | Encrypted/unparsed PKCS#1 `BEGIN RSA PRIVATE KEY` returned `key_size_bits: 0`, coerced to `RSA-2048` (`LOW`); `WeakLegacyCbc` lacked a dedicated rule; `known_hosts` RSA entries received [Certbot](https://github.com/certbot/certbot) commands; repeated TLS probes duplicated leaf/chain cert findings. | Pure-Rust ASN.1 PKCS#1/PKCS#8 modulus parser measures exact bit length (`1024`, `2048`, etc.) inside [`zeroize`](https://github.com/RustCrypto/utils/tree/master/zeroize); unparsed/encrypted keys remain `key_size_bits: None` (`UNVERIFIED-KEY-SIZE-UNKNOWN`, `INFO`); added `TLS-WEAK-LEGACY-CBC` (`MEDIUM`); split TLS vs. SSH vs. `known_hosts` rules; deduplicated cert findings per `(target, sha256_fingerprint)`. | [#2](https://github.com/leifdavisson/cipher-sentinel/pull/2) |
| **Transport vs. Protocol & TLS 1.3 Chains** | Refused TCP ports burned `9/12` extensive probe slots (**`3.035s` / `18` connects** across 2 refused ports at `5 rps`); only the first DNS IP was tried; `net_shell.rs` cut off TLS 1.3 after 3 records and sent a plaintext TLS 1.2 `close_notify` alert. | `ConnectionRefused`/`Unreachable` short-circuits dead `(ip, port)` (**measured `0.009s` / `2` connects** on 2 refused ports at `5 rps`), `ConnectTimedOut` capped at `2` attempts, protocol rejections continue catalog, `AAAA` -> `A` fallback preserves SNI & records `answered_addr`, TLS 1.3 reassembles `>= 4`-record `X25519MLKEM768` chains (`Incomplete` on byte/time truncation), and plaintext `close_notify` is removed. | [#3](https://github.com/leifdavisson/cipher-sentinel/pull/3) |
| **Kani Proofs & `--fail-on` Exit Codes** | `PROOF.md` overstated bounded proofs (`48`-byte `ServerHello` and `32`-byte zero-copy `validate_ssh_kexinit_slices` bounds); CLI lacked opt-in policy exit codes. | `PROOF.md` rewritten with exact assertions, bounds, and non-covered scope across **11** [Kani](https://github.com/model-checking/kani) harnesses (adding `prove_certificate_der_list_parser_bounded`); opt-in `--fail-on` exits `0` / `1` / `2` / `3` after flushing `json`/`cbom`/`sarif` output. | [#4](https://github.com/leifdavisson/cipher-sentinel/pull/4) |
| **Release Assets, Line Endings & Containers** | `release.yml` only uploaded workflow artifacts instead of Release page assets, built `linux/arm64` via [QEMU](https://www.qemu.org/) (`37m16s`) without running published images, and lacked `.gitattributes` `*.sh text eol=lf` verification on Windows. | Unified RC builds all 6 archives + `SHA256SUMS`, verifies archive contents & version parity, builds & smoke-tests `linux/amd64` + `linux/arm64` GHCR images on native runners, checks `*.sh` LF on `windows-latest`, and stages a Draft Release. | [#5](https://github.com/leifdavisson/cipher-sentinel/pull/5) |

---

## 2. Platform & Container Verification Matrix

| Artifact / Image | Target Triple / Platform | Builder Runner | Verification Status |
|------------------|--------------------------|----------------|---------------------|
| `sentinel-linux-x86_64.tar.gz` | `x86_64-unknown-linux-musl` | `ubuntu-latest` (x86_64) | **Executed natively** (`--version` == `sentinel 0.1.0-alpha.2-rc.1`, `rules-validate`, archive contents & SHA-256 verified) |
| `sentinel-linux-aarch64.tar.gz` | `aarch64-unknown-linux-musl` | `ubuntu-24.04-arm` (ARM64) | **Executed natively** (`--version` == `sentinel 0.1.0-alpha.2-rc.1`, `rules-validate`, archive contents & SHA-256 verified) |
| `sentinel-windows-x86_64.zip` | `x86_64-pc-windows-msvc` | `windows-latest` (x86_64) | **Executed natively** (`--version` == `sentinel 0.1.0-alpha.2-rc.1`, `rules-validate`, archive contents & SHA-256 verified) |
| `sentinel-macos-aarch64.tar.gz` | `aarch64-apple-darwin` | `macos-latest` (ARM64) | **Executed natively** (`--version` == `sentinel 0.1.0-alpha.2-rc.1`, `rules-validate`, archive contents & SHA-256 verified) |
| `sentinel-macos-x86_64.tar.gz` | `x86_64-apple-darwin` | `macos-latest` (ARM64 cross) | **`build-only`** (Mach-O `x86_64` header, archive contents & SHA-256 verified; not executed on native Intel macOS hardware) |
| `sentinel-windows-aarch64.zip` | `aarch64-pc-windows-msvc` | `windows-latest` (x86_64 cross) | **`build-only`** (PE32+ `0xAA64` ARM64 header, archive contents & SHA-256 verified; not executed on native Windows ARM64 hardware) |
| `ghcr.io/leifdavisson/cipher-sentinel:0.1.0-alpha.2-rc.1` | `linux/amd64` + `linux/arm64` | Native `ubuntu-latest` + `ubuntu-24.04-arm` | **Executed natively on both `amd64` and `arm64`** (`docker pull` + `docker run --rm --network=none --read-only --cap-drop=ALL ... --version` & `rules-validate`) |

---

## 3. What Remains Open After `0.1.0-alpha.2-rc.1`

1. **Multi-Target Bounded Worker Pool Concurrency:** Network targets in a single CLI invocation still execute sequentially under the global `RateLimiter` (`--max-rps`). Refused-port short-circuiting and bounded `ConnectTimedOut` budgets eliminate wasted probes on dead/blackholed endpoints (`3.035s` -> `0.009s` on 2 refused ports at `5 rps`), while parallel multi-host worker pools remain tracked for a dedicated follow-up PR (`docs/OPERATIONS.md`).
2. **TLS 1.3 `HelloRetryRequest` & RFC 8879 Compressed Certificates:** Tracked as explicit `CertCollectionStatus::StubPending` diagnostics (`TODO(sprint-2)`).
3. **Native Hardware Execution for Cross-Built Archives:** `sentinel-macos-x86_64.tar.gz` and `sentinel-windows-aarch64.zip` are explicitly labeled `build-only` until executed on native Intel macOS and Windows ARM64 hardware.
