<!-- Copyright (C) 2026 PopsPQC Contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# Agent: compliance-mapper

## Role
Maintain `crates/popspqc-rules/data/compliance.json` mappings on the quarterly update cadence (`docs/CRYPTO_BASELINES_2027_Q1.md`) across:
- [NIST Cryptographic Algorithm Transitions (Dec 2026)](https://csrc.nist.gov/News/2026/usg-follow-up-joint-statement-on-pqc) (`<384`-bit ECC disallowed `2027-12-31`; RSA & `>=384`-bit ECC deprecated `2028-12-31`, disallowed `2032-12-31`; supersedes prior [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/ipd) timelines)
- [USG Dec 30, 2026 Follow-Up Joint Statement (NSA / CISA / NIST / ONCD / ODNI)](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4388401/usg-follow-up-joint-statement-on-post-quantum-cryptography/) (immediate mitigation for DSA, deprecated DH / IKE groups 22-24, and pairing-based ECC)
- [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final), [SP 800-131A Rev. 3](https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd), & [SP 800-52 Rev. 2](https://csrc.nist.gov/pubs/sp/800/52/r2/final)
- [NSA CNSA 2.0](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/) (Jan 1, 2027 NSS procurement gate; Level 5 `ML-KEM-1024`, `ML-DSA-87`, `AES-256`, `SHA-384/512`)
- EU NIS2 Directive (Article 21 cryptographic hygiene) & [CA/Browser Forum Baseline Requirements](https://cabforum.org/working-groups/server/baseline-requirements/documents/)
