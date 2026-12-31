<!-- Copyright (C) 2026 PopsPQC Contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# PopsPQC — Brand Identity & Rebrand Blueprint

**Status:** Active (`v1.0` — renamed across workspace)  
**Project Home:** *Follow Your Technolust // Open-Source Lab* (`https://github.com/leifdavisson/popspqc`)  
**License:** [GNU AGPLv3 (`AGPL-3.0-only`)](https://www.gnu.org/licenses/agpl-3.0.html)

---

## 1. Brand Core & Naming Architecture

`PopsPQC` replaces `Cipher Sentinel` to eliminate namespace collisions with commercial entities (`Vektorium Cypher Sentinel`, `DFCI Cipher Sentinel`, `Cyphersentinel Inc.`, `Cipher Sentinel Academy`, and Prosegur's `Cipher`) while creating a distinct, unforgettable identity rooted in real infrastructure engineering.

| Asset | Value | Notes |
|---|---|---|
| **Display Name** | **PopsPQC** | CamelCase ensures readers immediately see **"Pops" + "PQC"** rather than an all-caps networking acronym (`PoPs`). |
| **CLI Binary** | `popspqc` | Unhyphenated, fast to type (`popspqc scan -t ...`), zero collision with `prompt-ops/pops`. |
| **GitHub Repo / Pages** | `leifdavisson/popspqc` / `leifdavisson.github.io/popspqc/` | Zero existing matches on GitHub or `crates.io`. |
| **Cargo Crate Prefix** | `popspqc-*` | `popspqc-verified`, `popspqc-core`, `popspqc-rules`, `popspqc-scanner`, `popspqc-output`, `popspqc-cli`, `popspqc-testgen`. |
| **SSH Wire Banner** | `SSH-2.0-PopsPQC_0.1` | Clean RFC 4253 identification string. |
| **SARIF / CBOM Tool Name** | `PopsPQC` | Clean, professional tool metadata in compliance exports. |

### The Dual-Meaning Advantage (Sysadmin Grin + CISO Audit Proof)
- **The Persona ("Pops"):** The veteran greybeard network & Unix engineer who kept racks running through SSLv3, Heartbleed, and Logjam — skeptical of bloated SaaS agents, allergic to `unsafe` C dependencies, and relentlessly methodical about retiring legacy cryptography before the deadline hits.
- **The Enterprise Backronym (Optional in Formal Docs / Audit Reports):**  
  **P**rovably-safe **O**perations & **P**rotocol **S**canner for **P**ost-**Q**uantum **C**ryptography.  
  *(Gives auditors and defense/CNSA 2.0 teams a clean formal expansion while preserving the human warmth and memorability of the brand.)*

---

## 2. Taglines & Positioning Copy

**Primary Tagline:**
> **Retiring grandpa ciphers for the post-quantum era.**

**Technical Subtitle (README / GitHub Description / Meta Description):**
> **Provably-safe, Kani-verified Rust CLI scanner that detects weak & quantum-vulnerable TLS/SSH/PKI cryptography and guides exact remediation — exporting CycloneDX 1.6 CBOM, SARIF 2.1.0, and offline HTML.**

**Short Social / Terminal Variants:**
- *"Old-school operational rigor. Post-quantum proof."*
- *"No daemons. No OpenSSL. No grandpa ciphers."*
- *"Find weak crypto. Prove the bounds. Ship the fix."*

---

## 3. Visual Identity (Harmonized with *Follow Your Technolust* CRT Aesthetic)

`PopsPQC` leans directly into the existing **Follow Your Technolust** retro-CRT dark terminal palette in [`docs/index.html`](index.html), bridging vintage mainframe/Unix craft with modern post-quantum lattices:

| Role | Name | Hex | Semantic Meaning in UI & Reports |
|---|---|---|---|
| **Canvas** | Obsidian Rack | `#050911` | Primary dark background / terminal void |
| **Surface** | Console Panel | `#0a1220` | Cards, code blocks, report panels |
| **Primary Accent** | Quantum Cyan | `#22d3ee` | PQC lattice elements (`ML-KEM`, `ML-DSA`), active focus, borders |
| **Verified / Safe** | Phosphor Mint | `#34d399` | Kani formal proofs, PQC-ready pass states, `SAFE` ciphers |
| **Legacy / Warning** | CRT Amber | `#fbbf24` | Deprecated `<384`-bit curves (`P-256`/`Ed25519`), transitional warnings, vintage CRT warmth |
| **Critical / Broken** | Alert Coral | `#ff5e5b` | Immediate mitigation (`DSA`, `RSA-1024`, `3DES`, `SSLv3`, `STATIC-RSA`) |
| **Body Ink** | Ice Phosphor | `#e6f4ff` | Primary readable text |
| **Secondary Ink** | Slate Telemetry | `#93adc6` | Captions, metadata, timestamps |

**Typography:**
- **Display / CLI / Badges / Metrics:** `JetBrains Mono` / `Fira Code` (monospace first — authentic CLI toolcraft)
- **Body / Docs:** `Inter` / system sans-serif

---

## 4. Mascot, Logo & Generated Brand Assets (`docs/brand/`)

All four brand visuals share the locked CRT terminal palette (`#050911` / `#0A1220` / `#22D3EE` / `#34D399` / `#FBBF24` / `#FF5E5B`) and live in [`docs/brand/`](brand/):

### 4.1 Brand Palette & Typography Sheet
![PopsPQC Brand Style Guide & Palette](brand/popspqc-palette-sheet.jpg)
- **File:** [`docs/brand/popspqc-palette-sheet.jpg`](brand/popspqc-palette-sheet.jpg)

### 4.2 Primary Mascot ("Pops") — README, Avatar & Stickers
![PopsPQC Cartoon Mascot](brand/popspqc-mascot.jpg)
- **File:** [`docs/brand/popspqc-mascot.jpg`](brand/popspqc-mascot.jpg)
- **Vibe:** Over-the-top Saturday-morning-cartoon grandpa hacker in white cartoon gloves, swirling lightning CRT glasses, and a PCB/LED-loaded pocket-protector cardigan, leaping mid-air to smash a panicking antique golden padlock with a glowing Quantum Cyan lattice wrench-mallet.
- **Usage:** README hero companion, GitHub avatar, conference stickers, release notes.

### 4.3 Minimal Geometric Logo Mark (`P//Q` Cipher Lattice Seal) — Favicon & App Icon
![PopsPQC Minimal Geometric Logo Mark with Cryptography Easter Eggs](brand/popspqc-logo-mark.jpg)
- **File:** [`docs/brand/popspqc-logo-mark.jpg`](brand/popspqc-logo-mark.jpg)
- **Hidden Cryptography & Cipher Easter Eggs (for engineers who zoom in):**
  - **`0x11EC`** (upper-left hexagonal bevel) — real [IANA TLS 1.3 `NamedGroup`](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml) codepoint for **`X25519MLKEM768`** ([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)).
  - **`0x0202`** (lower-right hexagonal bevel) — real IANA TLS 1.3 `NamedGroup` codepoint for **`ML-KEM-1024`** ([NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) / NSA CNSA 2.0 Level 5).
  - **Concentric Cipher-Wheel Dial** — precision Enigma/Caesar rotor tick ring encircling the glowing CRT Amber (`#fbbf24`) central keyhole node.
  - **Morse Code Edge Traces** — recessed glowing circuit dots and dashes along the left & right vertical struts encoding **`PQC`** (`.--. --.- -.-.`).
- **Usage:** Browser favicon, compact header icon, badges, small-scale terminal/HTML watermarks.

### 4.4 Social OpenGraph & Hero Banner (`og-card`)
![PopsPQC Social OpenGraph Banner](brand/popspqc-og-card.jpg)
- **File:** [`docs/brand/popspqc-og-card.jpg`](brand/popspqc-og-card.jpg)
- **Usage:** GitHub Social Preview, `docs/index.html` OpenGraph / Twitter card (`og:image`), README top hero banner.

---

## 5. Voice & Tone Guidelines

| Do | Don't |
|---|---|
| Speak like a sharp principal network engineer: direct, calm, evidence-first, zero FUD. | Never use hype ("unbreakable military-grade quantum shield!") or unverified social media panic. |
| Let light, dry wit live in the README hero, mascot copy, and release notes (*"retiring grandpa ciphers"*). | Keep finding summaries, SARIF/CBOM exports, and remediation breadcrumbs 100% crisp, technical, and audit-ready. |
| Always cite primary standards ([NIST CSRC](https://csrc.nist.gov/projects/post-quantum-cryptography), [NSA CNSA 2.0](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/), [CISA](https://www.cisa.gov/quantum), [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)) and report unknowns honestly (`key_size_bits: null`). | Never guess key sizes, mix SSH commands into TLS findings, or hide scan truncations. |

### Sample README Hero Block (Post-Rename Preview)
```markdown
# PopsPQC (`popspqc`)

> **Retiring grandpa ciphers for the post-quantum era.**  
> *Provably-safe, Kani-verified Rust CLI scanner that detects weak & quantum-vulnerable TLS, SSH, and local PKI cryptography — and hands engineers the exact commands to fix it.*
```

### Sample Terminal Report Header
```text
========================================================================
  PopsPQC v0.2.0 — Post-Quantum & Legacy Cipher Audit (2027-Q1 Rules)
  Zero daemons · Pure RustCrypto · Kani-verified Sans-I/O core
========================================================================
```

---

## 6. Execution Plan (When Ready to Apply the Rename)

Once you approve this brand guide (and optionally generate the mascot / `og-card.png` artwork), the rename executes cleanly in two stages:

### Stage A — User-Facing Brand, Metadata & Binary (`popspqc`)
1. Update CLI binary name (`[[bin]] name = "popspqc"`), CLI `--help` descriptions, terminal/HTML banners, SARIF tool driver name (`PopsPQC`), CycloneDX 1.6 CBOM metadata tool name, and SSH probe banner (`SSH-2.0-PopsPQC_0.1`).
2. Update all documentation & agent briefs: `README.md`, `AGENTS.md`, `CLAUDE.md`, `SKILLS.md`, `ARCHITECTURE.md`, `PROOF.md`, `CONTRIBUTING.md`, `GOVERNANCE.md`, `FUNDING.md`, `CITATION.cff`, `SOURCE_OFFER.md`, `THIRD_PARTY_NOTICES.md`, `docs/OPERATIONS.md`, `docs/SAFETY.md`, `docs/CRYPTO_BASELINES_2027_Q1.md`, `docs/index.html`, `docs/llms.txt`, `docs/llms-full.txt`, `docs/llm.txt`, `docs/sitemap.xml`, `docs/robots.txt`, and `docs/og-card.png`.
3. Update copyright/SPDX headers where appropriate (preserving historical attribution in `CHANGELOG.md` and `docs/reviews/`).

### Stage B — Full Workspace Crate & CI Rename (`popspqc-*`)
1. Rename workspace crates & directories:
   - `crates/sentinel-verified` -> `crates/popspqc-verified`
   - `crates/sentinel-core` -> `crates/popspqc-core`
   - `crates/sentinel-rules` -> `crates/popspqc-rules`
   - `crates/sentinel-scanner` -> `crates/popspqc-scanner`
   - `crates/sentinel-output` -> `crates/popspqc-output`
   - `crates/sentinel-cli` -> `crates/popspqc-cli`
   - `crates/sentinel-testgen` -> `crates/popspqc-testgen`
2. Update `Cargo.toml` workspace members/dependencies, `use popspqc_*::` imports, `CARGO_BIN_EXE_popspqc` integration test macros, `Makefile`, `scripts/build-binaries.sh`, and `.github/workflows/*.yml` (including Kani command `cargo kani -p popspqc-verified`).
3. Run the full verification gate:
   - `cargo fmt --all -- --check`
   - `cargo clippy --workspace --all-targets -- -D warnings`
   - `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`
   - `cargo test --workspace` (incl. pinned CBOM 1.6 & SARIF 2.1.0 validation)
   - `cargo deny check licenses bans sources` & `cargo vet --locked`
4. **GitHub repo transfer note:** When you rename the repository on GitHub from `leifdavisson/cipher-sentinel` to `leifdavisson/popspqc`, GitHub automatically redirects existing git remotes and web URLs until a new repo reuses the old name.
