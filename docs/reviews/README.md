<!-- Copyright (C) 2026 Cipher Sentinel Contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# External reviews

| Date | Version reviewed | Document | Scope |
| --- | --- | --- | --- |
| 2026-12-06 | `v0.1.0-beta.1` (commit `afb7b57`) | [Sandbox review (PDF)](2026-12-06-sandbox-review-v0.1.0-beta.1.pdf) | Build, tests and [Kani](https://github.com/model-checking/kani) proofs; connection budgets and rate limits measured at the target; detection accuracy against a lab of [OpenSSL](https://www.openssl.org/) 3.5.10 and [OpenSSH](https://www.openssh.com/) 10.0 servers; output formats; local key scan |

## 2026-12-06 sandbox review: findings and follow-up

The review ran every scan mode against 24 lab targets in rootless [Podman](https://podman.io/) containers and counted real TCP connections with a proxy in front of each port. Headline results:

- Builds on current stable Rust; all tests and all 13 Kani harnesses pass; connection budgets held in 72 of 72 runs.
- Defects found, most important first:

| # | Finding | Follow-up |
| --- | --- | --- |
| 1 | A self-signed certificate with `CA:TRUE` presented as the server's own certificate is classified `RootCa`, which skips the expiry, SHA-1 and hostname checks and downgrades RSA-1024 from critical to medium (`cert_inspector.rs`) | Open |
| 2 | Servers with ML-DSA certificates, or that accept only `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` or pure ML-KEM, fail with alert 40 and are not inventoried | [#12](https://github.com/leifdavisson/cipher-sentinel/pull/12) |
| 3 | `rust-version = "1.85"` does not build: the lockfile pins `time` 0.3.55 (needs 1.88) and `uuid` 1.29.3 (needs 1.89); CI tests only `stable` | Open |
| 4 | `cargo audit` reports RUSTSEC-2026-0387 (`crypto-bigint` 0.5.5) and RUSTSEC-2026-0620 (`curve25519-dalek` 4.1.3); CI does not run `cargo deny check advisories` | Open |
| 5 | A blocked, unresolved or unreachable target prints "No cryptographic policy findings detected." and exits 0 unless `--fail-on` is set | Open |
| 6 | Terminal output passes ANSI escape sequences from certificate subjects through to the terminal (JSON, CBOM, SARIF and HTML are safe) | Open |
| 7 | The connection budget is per target entry, not per device: duplicates and overlapping CIDRs are not merged | Open |

The PDF has the full list of 13 findings, the measurements behind each one and 15 suggested improvements.
