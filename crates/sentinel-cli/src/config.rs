// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//! TOML configuration file loader and CLI flag merger.

use std::fs;
use std::path::{Path, PathBuf};

use sentinel_rules::Severity;
use sentinel_scanner::engine::ScanJobConfig;
use serde::Deserialize;

use crate::cli::{CliFailOnSeverity, CliOutputFormat, CliScanMode, ScanArgs};
use crate::error::CliError;

#[derive(Debug, Default, Deserialize)]
pub struct TomlFileConfig {
    pub mode: Option<CliScanMode>,
    pub targets: Option<Vec<String>>,
    pub local_paths: Option<Vec<PathBuf>>,
    pub max_rps: Option<u32>,
    pub timeout_ms: Option<u64>,
    pub concurrency: Option<usize>,
    pub allow_private: Option<bool>,
    pub ssh: Option<bool>,
    pub format: Option<CliOutputFormat>,
    pub fail_on: Option<CliFailOnSeverity>,
}

pub struct ResolvedScanPlan {
    pub job: ScanJobConfig,
    pub format: CliOutputFormat,
    pub output: Option<PathBuf>,
    pub fail_on: Option<Severity>,
}

impl TomlFileConfig {
    pub fn load(path: &Path) -> Result<Self, CliError> {
        let raw = fs::read_to_string(path).map_err(|e| {
            CliError::Usage(format!("Error reading config {}: {e}", path.display()))
        })?;
        toml::from_str::<Self>(&raw)
            .map_err(|e| CliError::Usage(format!("Error parsing config {}: {e}", path.display())))
    }
}

pub fn resolve_scan_plan(args: ScanArgs) -> Result<ResolvedScanPlan, CliError> {
    let file_cfg = match &args.config {
        Some(cfg_path) => TomlFileConfig::load(cfg_path)?,
        None => TomlFileConfig::default(),
    };

    let targets = if !args.target.is_empty() {
        args.target
    } else {
        file_cfg.targets.unwrap_or_default()
    };

    let local_paths = if !args.local.is_empty() {
        args.local
    } else {
        file_cfg.local_paths.unwrap_or_default()
    };

    if targets.is_empty() && local_paths.is_empty() {
        return Err(CliError::Usage(
            "Error: provide at least one `--target <host:port>` or `--local <path>`.".to_string(),
        ));
    }

    for lp in &local_paths {
        if !lp.exists() {
            return Err(CliError::Operational(format!(
                "Error: local scan path does not exist: {}",
                lp.display()
            )));
        }
    }

    let resolved_mode = args.mode.or(file_cfg.mode).unwrap_or(CliScanMode::Fast);
    let format = args
        .format
        .or(file_cfg.format)
        .unwrap_or(CliOutputFormat::Terminal);
    let fail_on = args.fail_on.or(file_cfg.fail_on).map(Severity::from);

    let job = ScanJobConfig {
        targets,
        local_paths,
        mode: resolved_mode.into(),
        max_rps: args.max_rps.or(file_cfg.max_rps).unwrap_or(10),
        timeout_ms: args.timeout_ms.or(file_cfg.timeout_ms).unwrap_or(3_000),
        concurrency: args.concurrency.or(file_cfg.concurrency).unwrap_or(4),
        allow_private: args.allow_private || file_cfg.allow_private.unwrap_or(false),
        probe_ssh: args.ssh || file_cfg.ssh.unwrap_or(false),
    };

    Ok(ResolvedScanPlan {
        job,
        format,
        output: args.output,
        fail_on,
    })
}
