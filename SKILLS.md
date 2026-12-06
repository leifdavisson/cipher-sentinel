<!-- Copyright (C) 2026 Cipher Sentinel Contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# SKILLS.md — AI Agent Skills & Contributor Workflows

Reusable procedural skills for AI agents ([Claude Code](https://docs.anthropic.com/en/docs/claude-code/overview), Codex, Antigravity, Cursor, etc.) auditing systems with `sentinel` or contributing to `cipher-sentinel`.

- **Primary References:** [`AGENTS.md`](AGENTS.md) · [`CLAUDE.md`](CLAUDE.md) · [`CLA.md`](CLA.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md)
- **License:** [GNU AGPLv3 (`AGPL-3.0-only`)](https://www.gnu.org/licenses/agpl-3.0.html)

---

## Skill 1: `AGPL-3.0-only` & `CLA.md` PR Compliance (Required for All PRs)

**When to apply:** Every time you create files, add dependencies, or open/update a Pull Request.

1. Add `Copyright (C) 2026 Cipher Sentinel Contributors` and `SPDX-License-Identifier: AGPL-3.0-only` to every new source file, script, and Markdown document.
2. Run `cargo deny check licenses bans sources` and `cargo vet --locked` whenever `Cargo.toml` or `Cargo.lock` changes (ensuring every dependency is `AGPL-3.0-only`-compatible and updating `THIRD_PARTY_NOTICES.md` when adding crates).
3. Before opening a PR with `gh pr create`, confirm with the human contributor that they agree to [`CLA.md`](CLA.md) (`AGPL-3.0-only`) so the PR checklist item `- [x] Code is licensed under GNU AGPLv3 (AGPL-3.0-only) and I agree to CLA.md` can be accurately completed. PRs without confirmed `AGPL-3.0-only` / `CLA.md` attestation cannot be merged.

---

## Skill 2: Safe Non-Intrusive `sentinel` Auditing

**When to apply:** Running `sentinel scan` against live hosts, lab testbeds, or local filesystems.

1. Start with `--mode fast` (`<= 1` TCP connection/target) and machine-readable `--format json` / `cbom` / `sarif` written to `-o <file>`. Escalate to `--mode audit` (`<= 3` conns) or `--mode extensive` (`<= 12` conns) only when explicitly requested.
2. Follow the exact exit-code (`0`, `1`, `2`, `3`) and `cert_status` (`Complete` / `Incomplete` / `StubPending` / `NotPresented`) interpretation rules in [`AGENTS.md`](AGENTS.md) Part 1.
3. Never read, print, or paste raw private keys (`*.key`, `id_rsa`, `privkey.pem`); use `sentinel scan --local <dir>` inside [`zeroize`](https://github.com/RustCrypto/utils/tree/master/zeroize) memory.

---

## Skill 3: Formal Verification (`sentinel-verified`) & Capability-Gated I/O

**When to apply:** Modifying `crates/sentinel-verified` or `crates/sentinel-scanner/src/net_shell.rs`.

1. Keep `sentinel-verified` `#![no_std]` + `alloc` with zero OS/network crates and zero `unsafe` (`unsafe_code = "forbid"`).
2. Ensure every public socket function in `crates/sentinel-scanner/src/net_shell.rs` consumes `(SafeSocketAddr, ConnectionPermit, ProbeSlot)` by value.
3. Keep [Kani](https://github.com/model-checking/kani) / [CBMC](https://github.com/diffblue/cbmc) harnesses tractable (avoid symbolic `Vec` allocations in unbounded loops or `core::str::from_utf8` over symbolic slices), run `cargo kani -p sentinel-verified`, and document exact symbolic/unwind bounds in [`PROOF.md`](PROOF.md).
4. Review against [`agents/proof-auditor.md`](agents/proof-auditor.md) and [`agents/scanner-architect.md`](agents/scanner-architect.md).

---

## Skill 4: Cryptographic Rules, CBOM/SARIF Schemas & Remediation Breadcrumbs

**When to apply:** Updating `crates/sentinel-core`, `crates/sentinel-rules/data/*.json`, or `crates/sentinel-output`.

1. Validate embedded rule tables (`cargo run -p sentinel-cli -- rules-validate`) and ensure every `breadcrumbs.json` rule ID has a non-empty `compliance.json` mapping.
2. Validate generated [OWASP CycloneDX 1.6 CBOM](https://github.com/CycloneDX/specification) and [OASIS SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) outputs against pinned schemas:
   ```bash
   python3 scripts/validate-schemas.py --kind cbom --input <cbom.json> --require-non-empty-components
   python3 scripts/validate-schemas.py --kind sarif --input <findings.sarif>
   ```
3. Keep SSH, TLS/ACME, and local private-key remediation strictly separated; review against [`agents/cipher-researcher.md`](agents/cipher-researcher.md), [`agents/compliance-mapper.md`](agents/compliance-mapper.md), and [`agents/breadcrumb-author.md`](agents/breadcrumb-author.md).
4. Include direct backlinks to official standards and project repositories in all Markdown documentation.
