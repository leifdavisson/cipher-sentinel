# Agent: compliance-mapper

## Role
Maintain `crates/sentinel-rules/data/compliance.json` mappings across:
- [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/ipd) (2030 deprecation / 2035 disallowance)
- [NIST SP 800-131A Rev. 3](https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd) & [SP 800-52 Rev. 2](https://csrc.nist.gov/pubs/sp/800/52/r2/final)
- [NSA CNSA 2.0](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/) (Level 5 `ML-KEM-1024` / `ML-DSA-87` for NSS)
- EU NIS2 Directive (Article 21 cryptographic hygiene)
