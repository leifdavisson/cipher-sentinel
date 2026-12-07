<!-- Copyright (C) 2026 Cipher Sentinel Contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# CLAUDE.md — Cipher Sentinel (`sentinel`)

Repository instructions for [Claude Code](https://docs.anthropic.com/en/docs/claude-code/overview) and other AI coding agents working in `cipher-sentinel`.

Read [`AGENTS.md`](AGENTS.md), [`SKILLS.md`](SKILLS.md), [`CLA.md`](CLA.md), and [`CONTRIBUTING.md`](CONTRIBUTING.md) before making changes or opening a Pull Request.

---

## Mandatory Licensing & Contributor Attestation (`AGPL-3.0-only`)

1. **Exclusive License (`AGPL-3.0-only`):** This entire repository is licensed exclusively under the **[GNU Affero General Public License v3.0 (`AGPL-3.0-only`)](https://www.gnu.org/licenses/agpl-3.0.html)**. Do **not** introduce incompatible licenses, MIT/Apache-only license headers on new project files, or proprietary code.
2. **SPDX Headers Required:** Every new source file (`.rs`), script (`.sh`, `.py`), and documentation file (`.md`) **must** include:
   - Rust/JS/etc.: `// Copyright (C) 2026 Cipher Sentinel Contributors` + `// SPDX-License-Identifier: AGPL-3.0-only`
   - Shell/Python/YAML/TOML: `# Copyright (C) 2026 Cipher Sentinel Contributors` + `# SPDX-License-Identifier: AGPL-3.0-only`
   - Markdown: `<!-- Copyright (C) 2026 Cipher Sentinel Contributors -->` + `<!-- SPDX-License-Identifier: AGPL-3.0-only -->`
3. **`CLA.md` & PR Checklist Confirmation:**
   - Pull Requests **cannot be merged** until the human contributor confirms that their contribution is licensed under **`AGPL-3.0-only`** and that they agree to [`CLA.md`](CLA.md).
   - **Before running `gh pr create`**, explicitly ask the human contributor to confirm `CLA.md` / `AGPL-3.0-only` (and the verification checklist items), and once confirmed, check `[x]` on the `AGPL-3.0-only` / `CLA.md` item in the PR description. Never check the legal CLA box on a human's behalf without their confirmation, and never silently leave it unchecked without telling the human it blocks merge.

---

## Non-Negotiable Engineering Guardrails

See [`AGENTS.md`](AGENTS.md) for full details and [`SKILLS.md`](SKILLS.md) for task workflows:

- **Zero `unsafe` Code:** `unsafe_code = "forbid"` is enforced workspace-wide. No C/[OpenSSL](https://www.openssl.org/) FFI crates.
- **Capability-Gated Network I/O:** No `std::net::{TcpStream, TcpListener, UdpSocket}` or `std::process::Command` in production code outside `crates/sentinel-scanner/src/net_shell.rs`.
- **No Opaque Binaries or Real Keys:** Never commit `.bin`, `.der`, `.pfx`, `.p12`, `.jks`, `.exe`, archives, or real private keys; generate synthetic fixtures in Rust (`crates/sentinel-testgen`).
- **Pre-PR Verification Gates (all must pass):**
  ```bash
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets -- -D warnings
  RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
  cargo test --workspace
  cargo deny check licenses bans sources advisories
  cargo vet --locked
  cargo kani -p sentinel-verified
  ```
