// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::process::ExitCode;

use sentinel_rules::RulesEngine;

use crate::error::CliError;

pub fn execute() -> Result<ExitCode, CliError> {
    let engine =
        RulesEngine::load_embedded().map_err(|e| CliError::Operational(format!("FAIL: {e}")))?;
    println!(
        "OK: Validated {} algorithms (version {}), {} compliance mappings, and {} breadcrumb templates.",
        engine.algorithms.algorithms.len(),
        engine.algorithms.version,
        engine.compliance.mappings.len(),
        engine.breadcrumbs.len()
    );
    Ok(ExitCode::SUCCESS)
}
