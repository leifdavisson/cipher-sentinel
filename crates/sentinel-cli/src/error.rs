// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//! Structured CLI errors and documented exit-code constants (`0`, `1`, `2`, `3`).

use std::process::ExitCode;

/// Documented CLI Exit Codes:
/// - `0`: Scan completed; either `--fail-on` was omitted (and at least one target or local asset was scanned), or zero findings met/exceeded `--fail-on` and all targets/files completed.
/// - `1`: Policy threshold violation (`--fail-on` specified and `>= 1` finding met/exceeded threshold). Output is ALWAYS flushed first.
/// - `2`: CLI argument or TOML configuration file error.
/// - `3`: Operational / incomplete scan error (I/O or serialization failure, unreadable `--local` files, `--fail-on` active when `>= 1` target failed/truncated/stubbed without a prior exit-`1` finding, or, without `--fail-on`, no requested network target could be scanned and no local asset was found).
pub const EXIT_POLICY_VIOLATION: u8 = 1;
pub const EXIT_USAGE_ERROR: u8 = 2;
pub const EXIT_OPERATIONAL_OR_INCOMPLETE: u8 = 3;

#[derive(Debug, thiserror::Error)]
pub enum CliError {
    #[error("{0}")]
    Usage(String),
    #[error("{0}")]
    Operational(String),
}

impl CliError {
    pub fn exit_code(&self) -> ExitCode {
        match self {
            CliError::Usage(_) => ExitCode::from(EXIT_USAGE_ERROR),
            CliError::Operational(_) => ExitCode::from(EXIT_OPERATIONAL_OR_INCOMPLETE),
        }
    }
}
