# AI Maintenance Agents (`agents/README.md`)

Prompt contracts for read-only CI review and scheduled cryptographic standards tracking:
- `cipher-researcher`: Monitors [NIST CSRC](https://csrc.nist.gov/projects/post-quantum-cryptography), [CIRG](https://cirg.org/), [CISA](https://www.cisa.gov/quantum), and [IANA TLS Parameters](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml) to propose `CODEOWNERS`-reviewed updates to `algorithms.json`.
- `scanner-architect` & `proof-auditor`: Read-only PR reviewers checking that every change to `sentinel-verified` maintains non-vacuous [Kani](https://github.com/model-checking/kani) proof coverage and zero `clippy::disallowed_types` bypasses.
