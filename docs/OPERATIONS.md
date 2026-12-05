# Operations Guide (`docs/OPERATIONS.md`)

## Choosing a Scan Mode

| Mode | Max Connections / Target | What It Checks | Recommended Use |
|------|--------------------------|----------------|-----------------|
| `fast` | `1` | Sends one dual TLS 1.3/1.2 `ClientHello` (`X25519MLKEM768` + `X25519`), inspects `ServerHello` cipher/PQC KEX, and extracts X.509 cert chain (decrypting TLS 1.3 `Certificate` or reading cleartext TLS ≤ 1.2 cert). | Production sweeps across sensitive load balancers and appliances. |
| `audit` | `3` | Everything in `fast` + dedicated TLS 1.2 `TLS_RSA_WITH_*` static-RSA acceptance probe + unauthenticated SSH `KEXINIT` probe (on port 22 or `--ssh`). | Routine compliance & post-quantum readiness baselines. |
| `extensive` | `<= 12` | Everything in `audit` + per-category weak cipher sweeps (`SSLv3`, `TLS 1.0`, `TLS 1.1`, `NULL`, `EXPORT`, `RC4`, `3DES`, `DHE`, `CBC`, `STATIC_RSA`). | Deep decommissioning audits to verify legacy ciphers are disabled. |

## Authoritative Monitoring Sources
Avoid emergency key rotations driven by unverified social media rumors. Cross-check cryptographic advisories against primary bodies:
- **[Cryptography Incident Review Group (CIRG)](https://cirg.org/)**
- **[NIST Post-Quantum Cryptography Project](https://csrc.nist.gov/projects/post-quantum-cryptography)** ([NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/ipd))
- **[CISA Quantum-Readiness Initiative](https://www.cisa.gov/quantum)**
- **[German BSI (Federal Office for Information Security)](https://www.bsi.bund.de/EN/Home/home_node.html)**
