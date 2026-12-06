<!-- Copyright (C) 2026 Cipher Sentinel Contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# Cipher Sentinel — Sandbox Case Study (`v0.1.0-beta.1`)

*Date:* 2026-12-06 · *Reviewer:* `level200` ([`@marcopoveiro`](https://github.com/marcopoveiro)) · *Target Commit:* `afb7b57` (`v0.1.0-beta.1` + 1 commit)

Cipher Sentinel is a day-old [Rust](https://www.rust-lang.org/) command-line scanner that inventories TLS and SSH endpoints and local key files for weak and quantum-vulnerable cryptography. In a container lab it built on current Rust, passed all 45 tests and 13 formal proofs, and stayed inside its connection budget in 72 of 72 runs. It also misjudges self-signed certificates, fails outright on the most post-quantum-ready servers, and does not build on the Rust version it advertises.

---

## What It Is and What It Is For

Cipher Sentinel (`sentinel`) tells network and infrastructure engineers which endpoints and key files still rely on cryptography that is weak today or breakable by a quantum computer. It ships as one 2 MB binary with no daemon, no listening socket, and no [OpenSSL](https://www.openssl.org/) dependency.

It does three things:

- **Network scan:** Connects to TLS and SSH services and records the protocol version, cipher, key-exchange group, and certificate chain. It offers the hybrid post-quantum group `X25519MLKEM768` ([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)) and reports whether the server takes it.
- **Local scan:** Reads certificates, private keys, and SSH key files under a directory and reports algorithm and key size without printing key material.
- **Report:** Each weakness becomes a finding with a severity, a standards reference, and remediation commands, in terminal, JSON, [CycloneDX 1.6 CBOM](https://cyclonedx.org/capabilities/cbom/), [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html), or single-file HTML form.

| Mode | Connections per target | What it checks |
|---|---|---|
| `fast` | `1` | One TLS 1.3/1.2 handshake: version, cipher, post-quantum group, certificate chain |
| `audit` | up to `3` | Adds one probe for static-RSA key exchange; 2 connections in practice |
| `extensive` | up to `12` | Adds eight more probes: TLS 1.0, TLS 1.1, SSL 3.0, NULL/EXPORT, RC4, 3DES, CBC, and weak DHE; 10 connections in practice |

An SSH target gets one connection in every mode, which reads the server banner and its algorithm lists.

Its pitch against [testssl.sh](https://github.com/testssl/testssl.sh), [SSLyze](https://github.com/nabla-c0d3/sslyze), and [ssh-audit](https://github.com/jtesta/ssh-audit) is restraint. A hard connection cap per target, a global rate limit, and formal proofs of both are meant to make it safe to point at fragile switch, firewall, and BMC management interfaces. The price is depth: it reports what a handful of handshakes negotiated, not every cipher a server supports.

The project is 7 crates and about 12,400 lines of Rust under `AGPL-3.0-only`, at version `0.1.0-beta.1`. All 33 commits landed within about 13 hours on 5 December 2026. An `AGENTS.md`, a folder of agent review prompts, and a commit message about "vibe-code sanity findings" suggest it was written largely with AI coding agents.

---

## How It Works

A scan is a pipeline with one guarded exit to the network. The engine can reach a target only through `net_shell`, which demands an address that passed the filter, a rate-limit permit, and a budget slot.

```mermaid
flowchart LR
    CLI["sentinel-cli (CLI & TOML Config)"] --> Engine["sentinel-scanner::engine"]
    Engine --> Filter["sentinel-verified::ip_filter (SafeSocketAddr)"]
    Engine --> Limiter["sentinel-verified::rate_limiter (ConnectionPermit)"]
    Engine --> Budget["sentinel-verified::permits (ProbeSlot)"]
    Filter --> NetShell["sentinel-scanner::net_shell (sole TCP gate)"]
    Limiter --> NetShell
    Budget --> NetShell
    NetShell --> Wire["sentinel-verified (TLS/SSH Wire Framing)"]
    Wire --> Core["sentinel-core (TLS 1.3 Decryptor & Cert/Key Inspector)"]
    Engine --> LocalFS["sentinel-scanner::local_fs (Read-Only + Landlock)"]
    LocalFS --> Core
    Core --> Rules["sentinel-rules (Policy & Breadcrumbs)"]
    Rules --> Output["sentinel-output (Terminal / JSON / CBOM / SARIF / HTML)"]
```

The local file scan feeds the same parsers and rules without touching the network. Seven crates implement the boxes: `sentinel-cli`, `sentinel-scanner` (engine, gate, file reader), `sentinel-verified` (proved core and wire framing), `sentinel-core` (TLS 1.3 key exchange, certificates), `sentinel-rules`, `sentinel-output`, and `sentinel-testgen`.

---

## The Sandbox

Everything ran in two rootless [Podman](https://podman.io/) containers on a private network; nothing was installed on the host. One container builds and runs the scanner. The other hosts the targets:

- **13 TLS servers ([OpenSSL](https://www.openssl.org/) 3.5.10)**, each with one deliberate property: hybrid post-quantum key exchange, classic TLS 1.3, a TLS 1.0–1.2 "legacy appliance" with an expired 1024-bit SHA-1 certificate, 1024-bit DHE, an ML-DSA-65 certificate, and servers that accept only one other post-quantum group.
- **2 SSH servers ([OpenSSH](https://www.openssh.com/) 10.0):** the default configuration, and one restricted to SHA-1 key exchange with a 1024-bit RSA host key.
- **5 hostile listeners:** plain HTTP, a tarpit that never answers, an endless stream of junk records, random bytes, and a one-byte-per-second drip.
- **A counting proxy in front of every port:** logs each real TCP connection with a millisecond timestamp, and that log is the source for every connection figure in this document, not the scanner's own counter.
- **14 extra IP addresses** on the target container, for subnet sweeps.

The base matrix was 24 targets in each of the 3 modes (72 runs), followed by about 40 targeted runs for rate limits, address filtering, exit codes, report formats, and local files. The scanner also ran once, in `fast` mode, against the README's own quick-start host, `pq.cloudflareresearch.com`.

*Not tested:* SSL 3.0, 3DES, and RC4 acceptance. Debian's OpenSSL 3.5 has them compiled out, so no lab server could offer them.

---

## Claims Versus Measurements

Nine of the fourteen checked claims hold as written, three hold with a caveat, and two fail. Claims are paraphrased from `README.md`, `PROOF.md`, `GOVERNANCE.md`, and `docs/`.

| Claim | Measured in the lab | Verdict |
|---|---|---|
| Builds from source on Rust 1.85+ | `make release` fails on Rust 1.85.1: the committed lockfile pins `time` 0.3.55 (needs 1.88) and `uuid` 1.29.3 (needs 1.89). Builds on 1.100.1. | **Fails** |
| Tests, formatter, linter, and docs are clean | 45 of 45 tests pass; `fmt`, `clippy -D warnings`, and `doc -D warnings` are clean on Rust 1.100.1. | **Holds** |
| 13 formal proofs verify | All 13 verified in 261 s with [Kani](https://github.com/model-checking/kani) 0.68.0. Three injected bugs (budget never decrements, link-local check removed, rate window shortened) each made a proof fail. | **Holds** |
| At most 1 / 3 / 12 connections per target | TLS targets took 1 / 2 / 10 real connections, SSH targets 1, and a closed port 0, across all 72 runs. | **Holds** |
| Fragile management planes are never flooded | The cap applies per target entry, not per device. One device listed 6 times took 60 connections; 8 hostnames on one IP took 80, at up to 25 per second. | **Caveat** |
| Unbudgeted connections are a compile-time error | An injected engine bug made `fast` mode open 2 connections. It compiled, passed the linter, sits outside the proved crate, and the tool still reported `1/1`. One integration test failed. | **Caveat** |
| Global rate limit, default 10 per second, ceiling 100 | At most 10 connections in any 1 s window by default. At the ceiling, 100 to 101, also when 1000 was requested; the extra one falls on the window edge as timed by the target. Same-IP spacing was 38–40 ms. | **Holds** |
| Loopback and cloud metadata blocked in every mode | `127.0.0.0/8`, `::1`, `169.254.169.254`, and decimal/hex/octal/IPv4-mapped spellings were blocked. With `--allow-private`, connections were attempted to `fd00:ec2::254`, `100.100.100.200`, and `168.63.129.16`. | **Caveat** |
| Oversized subnets are rejected before scanning | Exit code 2 for `10.0.0.0/8`, `fd00::/64`, and `--max-hosts 5000`. | **Holds** |
| TLS 1.3 certificates are extracted; `HelloRetryRequest` on one connection | Chains decrypted from OpenSSL 3.5 and from Cloudflare's public test host (3 certificates). A P-256-only server was completed on one connection. | **Holds** |
| CBOM and SARIF output is schema-valid | Both passed the repository's pinned CycloneDX 1.6 and SARIF 2.1.0 validators. | **Holds** |
| HTML reports cannot run injected script | `<img onerror>` and `<script>` in certificate subjects were entity-escaped; a restrictive CSP is present; no external references. | **Holds** |
| Private key material never reaches a report | 13 private key files scanned; none of their content appeared in JSON or terminal output. | **Holds** |
| Every dependency is checked against audited registries | 137 of 168 locked packages are `cargo-vet` exemptions, trusted without an audit. [`cargo audit`](https://rustsec.org/) reports 2 advisories: [`RUSTSEC-2026-0387`](https://rustsec.org/advisories/RUSTSEC-2026-0387) (`crypto-bigint` 0.5.5) and [`RUSTSEC-2026-0620`](https://rustsec.org/advisories/RUSTSEC-2026-0620) (`curve25519-dalek` 4.1.3). CI checks advisories only for dependencies a pull request changes, not for the lockfile as it stands. | **Fails** |

Exit codes behaved as documented: `1` on a finding at or above `--fail-on`, `2` on bad arguments, `3` on an incomplete scan when `--fail-on` is set, `0` otherwise.

---

## Detection Accuracy

The scanner judged classic and legacy configurations correctly and missed in two places: self-signed certificates carrying the CA flag, and servers whose post-quantum setup differs from the one it offers.

| Lab target (what it really is) | What the scanner reported | Result |
|---|---|---|
| TLS 1.3, `X25519MLKEM768`, ECDSA P-256 certificate | TLS 1.3, hybrid post-quantum key exchange, certificate parsed, no findings | **Correct** |
| TLS 1.3 and 1.2, `X25519` only, RSA-2048 certificate | No post-quantum key exchange (medium), static RSA accepted (high), CBC accepted (medium) | **Correct** |
| Legacy appliance: TLS 1.0–1.2, NULL cipher, 1024-bit DHE | TLS 1.0, TLS 1.1, and NULL cipher (critical ×3), static RSA (high), weak DHE (high) | **Correct** |
| Its certificate: RSA-1024, SHA-1, expired January 2025, self-signed with the CA flag | Only "weak CA key" (medium). Expiry and SHA-1 not reported | **Missed** |
| The same certificate with the CA flag off | RSA-1024 (critical), expired (high), SHA-1 signature (high) | **Correct** |
| Wrong hostname against a self-signed certificate with the CA flag | No finding | **Missed** |
| Wrong hostname against a CA-issued or CA-flag-off certificate | Hostname mismatch (high) | **Correct** |
| Wildcard `*.apps.lab.test` against one label and against two labels | Match, then mismatch (high) | **Correct** |
| CA-issued leaf expiring in 10 days under a 1024-bit root | Expiring soon (low), weak CA key (medium), leaf and root roles right | **Correct** |
| TLS 1.3 accepting only P-256 (forces a `HelloRetryRequest`) | Completed on one connection, certificate parsed | **Correct** |
| TLS 1.3 accepting only P-384 | Group named, certificate not retrieved (documented limit) | **Partial** |
| TLS 1.2 with 1024-bit DHE parameters | Weak DHE (high) | **Correct** |
| TLS 1.3 with an `ML-DSA-65` certificate and `X25519MLKEM768` | Handshake failure, nothing inventoried | **Missed** |
| TLS 1.3 accepting only `SecP384r1MLKEM1024`, only `SecP256r1MLKEM768`, or only `MLKEM768` | Handshake failure on all three | **Missed** |
| OpenSSH 10.0, default configuration | ML-KEM key exchange and Ed25519 host key present, no findings | **Correct** |
| OpenSSH limited to SHA-1 key exchange and an RSA host key | SHA-1 key exchange (critical), legacy RSA without ML-KEM (medium) | **Correct** |
| Plain HTTP, random bytes, endless junk, tarpit, slow drip | Reported as errors; no crash; the 128 KiB and timeout limits held | **Correct** |
| Local folder of 24 keys and certificates, with symlink loops, a FIFO, and a 20 MB file | RSA-1024 ×7 (critical), SHA-1 certificate (high), encrypted keys reported as size unknown; traps skipped | **Correct** |
| Local `ML-DSA`, `ML-KEM`, `SLH-DSA`, and `Ed448` private keys; a PKCS#12 bundle | Keys reported as size unknown (info); the bundle ignored without a note | **Gap** |

An `ML-DSA-65` certificate file is recognised by the local scan (15,616-bit public key), so the network miss comes from the handshake, not the parser.

---

## Defects and Gaps

The first two change scan results for the tool's stated audience and matter most.

1. **Self-signed certificates with the CA flag are treated as trust anchors.** `cert_inspector.rs:205` classifies any certificate with `CA:TRUE` as a CA, even when the server presents it as its own certificate. The rules then skip expiry, SHA-1, and hostname checks and downgrade a 1024-bit key from critical to medium. `openssl req -x509` sets `CA:TRUE` by default, so this covers many switch, firewall, and BMC certificates. *(Follow-up: [#14](https://github.com/leifdavisson/cipher-sentinel/pull/14))*
2. **The most post-quantum-ready servers are reported as failures.** The `ClientHello` offers no ML-DSA signature schemes and only one of the three hybrid groups in [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html). Servers with ML-DSA certificates, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, or pure ML-KEM answer `handshake_failure`, and under `--fail-on` the scan exits `3`. *(Follow-up: [#12](https://github.com/leifdavisson/cipher-sentinel/pull/12))*
3. **The advertised minimum Rust version does not build.** CI tests only `stable`, so the Rust 1.85 claim in `README.md` and `Cargo.toml` is unchecked. *(Follow-up: [#15](https://github.com/leifdavisson/cipher-sentinel/pull/15))*
4. **Known-vulnerable dependencies pass CI.** The `cargo-deny` step runs `licenses bans sources` and omits `advisories`, and the dependency-review step looks only at packages a pull request changes. The two open advisories concern timing and an AVX-512 arithmetic bug; the effect on a scanner using throwaway keys is probably small, and was not tested. *(Follow-up: [#18](https://github.com/leifdavisson/cipher-sentinel/pull/18))*
5. **A failed scan reads like a clean one.** A blocked, unresolved, or unreachable target prints `"No cryptographic policy findings detected"` and exits `0` unless `--fail-on` is set. *(Follow-up: [#16](https://github.com/leifdavisson/cipher-sentinel/pull/16))*
6. **Terminal output passes escape sequences through.** A certificate subject containing terminal control codes reached the terminal unfiltered, so a hostile endpoint can clear the screen or draw fake report lines. JSON, CBOM, SARIF, and HTML encode them safely. *(Follow-up: [#17](https://github.com/leifdavisson/cipher-sentinel/pull/17))*
7. **The connection cap is per list entry, not per device.** Duplicate targets are not merged, a subnet overlapping an explicit target is scanned twice, and nothing limits simultaneous connections to one IP. *(Follow-up: [#19](https://github.com/leifdavisson/cipher-sentinel/pull/19))*
8. **The proofs cover less than the wording suggests.** They prove a counter, an address filter, a rate window, and parser safety inside one crate. `RateLimiter::new` and `TargetBudget::new` are public, so any code can mint fresh permits; the per-target cap lives in unproved engine code and is protected by tests.
9. **A silent target costs the whole budget.** A server that accepts and never answers took 10 connections and 30 s in `extensive` mode, and the message calls the timeout a "rejection". *(Follow-up: [#20](https://github.com/leifdavisson/cipher-sentinel/pull/20))*
10. **The local scan has blind spots.** It does not recognise `ML-DSA`, `ML-KEM`, `SLH-DSA`, or `Ed448` private keys, ignores PKCS#12 and Java keystores, and skips FIFOs and device files without recording them. *(Follow-up: [#12](https://github.com/leifdavisson/cipher-sentinel/pull/12), [#21](https://github.com/leifdavisson/cipher-sentinel/pull/21))*
11. **The Landlock sandbox is unverified at run time.** `scan.rs:62` discards its status, so a kernel without [Landlock](https://landlock.io/) runs unsandboxed without notice. It restricts TCP only; the filesystem stays writable. *(Follow-up: [#21](https://github.com/leifdavisson/cipher-sentinel/pull/21))*
12. **Loopback can never be scanned.** A server cannot audit its own localhost services, and the error suggests `--allow-private` even when that flag is set. *(Follow-up: [#21](https://github.com/leifdavisson/cipher-sentinel/pull/21))*
13. **Compliance labels need expert review.** [NIST SP 800-131A Rev. 3](https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd) is cited as in force but is still a 2024 draft. Static RSA is labelled `"NON-COMPLIANT"` with EU NIS2 Article 21(2)(h), which requires a cryptography policy and names no cipher suites. The 2030 and 2035 dates do match the final [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/ipd) tables.

---

## Improvements

Six changes of a few hours each would remove the worst results; one of them is already prototyped and tested in the lab.

| # | Improvement | Addresses | Effort | Follow-up |
|---|---|---|---|---|
| 1 | Treat the certificate a server presents first as its end-entity certificate, whatever its CA flag. Add an explicit "presented by server" field so `is_ca` stays factual. | Defect 1 | Hours | [#14](https://github.com/leifdavisson/cipher-sentinel/pull/14) |
| 2 | Offer ML-DSA signature schemes and advertise the other RFC 10024 and ML-KEM groups. | Defect 2 | Done as prototype | [#12](https://github.com/leifdavisson/cipher-sentinel/pull/12) |
| 3 | Pin `time` and `uuid` to versions that build on 1.85, or raise `rust-version`; add a minimum-version job to CI. | Defect 3 | Hours | [#15](https://github.com/leifdavisson/cipher-sentinel/pull/15) |
| 4 | Add `cargo deny check advisories` to CI and update `crypto-bigint` and `curve25519-dalek`. | Defect 4 | Hours | [#18](https://github.com/leifdavisson/cipher-sentinel/pull/18) |
| 5 | Separate "scanned clean" from "could not scan" in the summary, and exit non-zero by default when any target was not scanned. | Defect 5 | Hours | [#16](https://github.com/leifdavisson/cipher-sentinel/pull/16) |
| 6 | Strip control characters from every server-supplied string in terminal output. | Defect 6 | Hours | [#17](https://github.com/leifdavisson/cipher-sentinel/pull/17) |
| 7 | Merge duplicate targets after resolution; add an optional per-IP budget and a per-IP concurrency of 1. | Defect 7 | Days | [#19](https://github.com/leifdavisson/cipher-sentinel/pull/19) |
| 8 | Add one test per mode that counts accepted connections on a mock listener. Make permit constructors crate-private, or bind each slot to its target address. | Defect 8 | Days | Open |
| 9 | Stop probing a target after the first probe gets no reply; word timeouts as timeouts. | Defect 9 | Hours | [#20](https://github.com/leifdavisson/cipher-sentinel/pull/20) |
| 10 | Recognise post-quantum and Ed448 key OIDs; read PKCS#12 and JKS containers; record every skipped file. | Defect 10 | Days | [#12](https://github.com/leifdavisson/cipher-sentinel/pull/12), [#21](https://github.com/leifdavisson/cipher-sentinel/pull/21) |
| 11 | Report the Landlock status and add read-only filesystem rules for `--local`. | Defect 11 | Days | [#21](https://github.com/leifdavisson/cipher-sentinel/pull/21) |
| 12 | Add `--allow-loopback`; add the IPv6 and non-link-local cloud metadata addresses to the always-blocked list. | Defect 12 | Hours | [#21](https://github.com/leifdavisson/cipher-sentinel/pull/21) |
| 13 | Have someone with a compliance background review `compliance.json`; replace legal verdicts such as `"NON-COMPLIANT"` with the control the finding relates to. | Defect 13 | Days | Open |
| 14 | Implement P-384 and the remaining hybrid key shares so certificates can be read from those servers; add STARTTLS. | Roadmap | Weeks | [#12](https://github.com/leifdavisson/cipher-sentinel/pull/12) (P-384 & hybrids) |
| 15 | Reword `README.md` so each guarantee names its scope: cap per target entry, proofs over limiter, filter, and parsers. | Trust | Hours | Open |

### Prototype for Improvement 2

The prototype patch adds 20 lines in `tls_prober.rs` and `cipher_catalog.rs`. It passes the formatter, the linter, and all 45 tests. In the lab it turned four handshake failures into results. The other 9 TLS and 2 SSH lab targets returned identical findings in `audit` mode, and the Cloudflare host was unchanged.

| Lab server | Before | After |
|---|---|---|
| `ML-DSA-65` certificate | Handshake failure | TLS 1.3, `X25519MLKEM768`, `ML-DSA-65` certificate inventoried |
| `SecP384r1MLKEM1024` only | Handshake failure | Group named, marked post-quantum |
| `SecP256r1MLKEM768` only | Handshake failure | Group named, marked post-quantum |
| `MLKEM768` only | Handshake failure | Group named, marked post-quantum |

*(Note: PR [#12](https://github.com/leifdavisson/cipher-sentinel/pull/12) subsequently expanded this prototype to also implement Improvement 14's single-connection `HelloRetryRequest` certificate decryption for `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM512`/`768`/`1024`, and `P-384`.)*

---

## Reproducing This

The lab needs only [Podman](https://podman.io/) and about 1.2 GB of images. Its scripts (target container, counting proxy, scan matrix) and the raw scan outputs are available from the reviewer on request.

Steps:

1. Build the target image from `lab/targets/` and start it on a private Podman network with a fixed address.
2. Start a `rust:slim` container on the same network, copy the repository in, and run `cargo build --release --locked -p sentinel-cli`.
3. Map the `*.lab.test` names to the target address in the scanner container's hosts file.
4. Run `lab/run-matrix.sh`, then `python3 lab/tools/summarize.py results/scans extensive`.
5. For the proofs, run `cargo install --locked kani-verifier`, `cargo kani setup`, and `cargo kani -p sentinel-verified`.

Every scan needs `--allow-private`, because the lab uses private addresses.

---

## Sources

- [`leifdavisson/cipher-sentinel`](https://github.com/leifdavisson/cipher-sentinel), commit `afb7b57`, one commit after tag `v0.1.0-beta.1`: source, `README.md`, `PROOF.md`, `GOVERNANCE.md`, `docs/`.
- [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html), "Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3", August 2026: defines `X25519MLKEM768`, `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024`.
- [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/ipd), "Transition to Post-Quantum Cryptography Standards", final, October 2026: Tables 2 and 4 give the 2030 and 2035 dates.
- [NIST SP 800-131A Rev. 3](https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd): initial public draft of October 2024; no final version was published on the NIST site on the as-of date.
- [`draft-ietf-tls-mldsa`](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/), "Use of ML-DSA in TLS 1.3", draft 06: signature scheme codes `0x0904`, `0x0905`, and `0x0906`.
- [RustSec Advisory Database](https://rustsec.org/) as read by `cargo audit` on the as-of date.

All measurements come from the lab runs described above.
