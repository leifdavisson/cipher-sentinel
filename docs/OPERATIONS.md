# Operations Guide (`docs/OPERATIONS.md`)

## Choosing a Scan Mode

| Mode | Max Connections / Target | What It Checks | Recommended Use |
|------|--------------------------|----------------|-----------------|
| `fast` | `1` | Sends one dual TLS 1.3/1.2 `ClientHello` (`X25519MLKEM768` + `X25519`, automatically completing single-connection [RFC 8446 §4.1.4](https://www.rfc-editor.org/rfc/rfc8446#section-4.1.4) `HelloRetryRequest` retries across `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM512/768/1024`, `secp256r1`, and `secp384r1`), inspects `ServerHello` cipher/PQC KEX, and extracts X.509 cert chain. | Production sweeps across sensitive load balancers, `/24` subnets, and appliances. |
| `audit` | `3` | Everything in `fast` + dedicated TLS 1.2 `TLS_RSA_WITH_*` static-RSA acceptance probe + unauthenticated [OpenSSH](https://www.openssh.com/) `KEXINIT` probe (on port 22, `--ssh`, or `ssh://host[:port]` targets). | Routine compliance & post-quantum readiness baselines. |
| `extensive` | `<= 12` | Everything in `audit` + per-category weak cipher sweeps (`SSLv3`, `TLS 1.0`, `TLS 1.1`, `NULL`, `EXPORT`, `RC4`, `3DES`, `DHE`, `CBC`, `STATIC_RSA`). | Deep decommissioning audits to verify legacy ciphers are disabled. |

---

## Multi-Address Resolution, Transport Failures & Early Probe Exit

1. **First-Reachable-Address Default (`answered_addr`):**
   - When a hostname resolves to multiple DNS/hosts addresses (e.g., dual-stack `AAAA` + `A`), `popspqc` tries candidate addresses in OS resolver order within the target's `TargetBudget` (`<= 1` in `fast`, `<= 3` in `audit`, `<= 12` in `extensive`) and scans the **first reachable address** that accepts TCP—recording the exact `ip:port` in `answered_addr` while preserving the original hostname in the TLS `server_name` (SNI) extension.
   - To audit every individual replica behind a round-robin or dual-stack hostname separately, pass explicit `ip:port` targets (or separate host entries).
2. **Transport Refusal vs. Timeout vs. Protocol Rejection:**
   - **`ConnectionRefused` / `Unreachable`:** Immediately marks that `(ip, port)` closed without firing remaining `--mode extensive` cipher probes against it, advancing to the next resolved address if budget remains.
   - **`ConnectTimedOut`:** Capped at `MAX_CONNECT_TIMEOUT_ATTEMPTS_PER_TARGET = 2` attempts per target so unresponsive/firewalled targets do not exhaust the full 12-slot extensive budget.
   - **`NoReplyTimeout` (Silent Server / Tarpit):** If a server accepts the TCP connection on the primary probe but sends zero response bytes before `--timeout-ms`, `popspqc` stops probing that target immediately (1 connection, 1 timeout) instead of burning the remaining `audit`/`extensive` budget.
   - **Protocol / Cipher Rejection (TLS Alert or Post-Connect EOF):** Treated as an active service rejecting a specific protocol/cipher offer; subsequent `audit` and `extensive` probes continue normally.
3. **TLS 1.3 Handshake Reassembly & Early Transport Exit:**
   - TLS 1.3 encrypted handshake records are reassembled across multiple records up to `MAX_HANDSHAKE_BYTES` (`128 KiB`) and `--timeout-ms` until the complete `Certificate` message arrives. If a chain exceeds the byte or time bound before completion, `cert_status` explicitly reports `Incomplete` rather than silently reporting zero certificates.
   - Once `Certificate` is collected, `popspqc` closes the TCP socket (`Shutdown::Both`) as an **intentional early probe exit** prior to `ClientFinished`, never transmitting an unencrypted TLS 1.2 `close_notify` alert into an active TLS 1.3 cipher state.
4. **Bounded Multi-Target Concurrency (`--concurrency` / `-j`), Per-IP Pacing & IP Policy:**
   - Multiple network targets—including newline/comment-aware `--targets-file <path>` (`-T`) inventories and IPv4/IPv6 CIDR blocks (`10.0.0.0/24`, `[3fff:0abc::]/120:8443`)—are expanded under a [Kani](https://github.com/model-checking/kani)-proved host ceiling (`--max-hosts <1..=4096>`, default `256`, rejecting accidental `/8` or `/64` typos with exit code `2` before allocating). Exact duplicate normalized targets (`host`, `HOST:443`, `tls://host:443`) are merged automatically so each endpoint is scanned once.
   - Targets are scanned across a bounded `std::thread::scope` worker pool (`--concurrency <1..=32>`, default `4`, preserving input target order) coordinated by a shared global `RateLimiter` (`--max-rps`), a per-IP concurrency limit of `1` in-flight connection plus a `40ms` per-IP burst spacer, and an optional job-wide `--max-connections-per-ip <N>` cap. When scanning multiple targets (`> 1`), `popspqc` prints periodic progress lines to `stderr` (keeping `stdout` strictly clean for JSON/CBOM/SARIF pipes); pass `--quiet` (`-q`) to silence `stderr` progress or `-j 1` for strictly sequential execution.
   - **IP Policy (`--allow-private` / `--allow-loopback`):** Public routable IPs are scanned by default; `--allow-private` permits RFC 1918 / RFC 6598 CGNAT / IPv6 ULA / lab ranges; `--allow-loopback` (implies `--allow-private`) permits `127.0.0.0/8` and `::1`. Cloud metadata endpoints (`169.254.0.0/16`, `168.63.129.16`, `100.100.100.200`, `fd00:ec2::254`, and IPv4-mapped IPv6 equivalents) are blocked under every policy.

---

## CLI Exit Codes & Opt-In CI Gating (`--fail-on`)

By default (when `--fail-on` is omitted), `popspqc scan` operates in **report-only mode** and exits `0` when output is written and at least one requested target or local asset was scanned (exiting `3` if zero requested network targets could be scanned and zero local assets were found). Pass `--fail-on <info|low|medium|high|critical>` to enforce strict CI/CD policy gates:

| Exit Code | Meaning | Output Written? |
|:---------:|---------|:---------------:|
| `0` | Scan completed; `--fail-on` omitted (and at least one target or local asset was scanned) OR zero findings `>=` threshold and all targets completed. | Yes |
| `1` | Policy threshold violation (`>= 1` finding met or exceeded `--fail-on` severity). | **Yes** (flushed before exit) |
| `2` | CLI argument or TOML configuration file error. | No |
| `3` | Operational / incomplete scan error (I/O error, `--fail-on` active when `>= 1` target failed/blocked/truncated without a prior exit-`1` finding, or without `--fail-on` when zero requested network targets could be scanned and zero local assets were found). | **Yes** (unless write itself failed) |

---

## Authoritative Monitoring Sources & Quarterly Cadence
Avoid emergency key rotations driven by unverified social media rumors. Cross-check cryptographic advisories quarterly (first week of January, April, July, and October — see [`docs/CRYPTO_BASELINES_2027_Q1.md`](CRYPTO_BASELINES_2027_Q1.md)) against primary bodies:
- **[Cryptography Incident Review Group (CIRG)](https://cirg.org/)**
- **[NIST Post-Quantum Cryptography Project](https://csrc.nist.gov/projects/post-quantum-cryptography)** ([Dec 2026 USG Joint Statement](https://csrc.nist.gov/News/2026/usg-follow-up-joint-statement-on-pqc) · [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final))
- **[NSA Post-Quantum Cybersecurity Resources (CNSA 2.0)](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/)** ([Dec 30, 2026 USG Joint Statement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4388401/usg-follow-up-joint-statement-on-post-quantum-cryptography/))
- **[CISA Quantum-Readiness Initiative](https://www.cisa.gov/quantum)** ([Dec 30, 2026 USG Joint Statement](https://www.cisa.gov/news-events/news/usg-follow-up-joint-statement-post-quantum-cryptography))
- **[German BSI (Federal Office for Information Security)](https://www.bsi.bund.de/EN/Home/home_node.html)**
