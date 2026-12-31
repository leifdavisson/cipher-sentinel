// Copyright (C) 2026 PopsPQC Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//! TOML configuration file loader, `--targets-file` reader, bounded CIDR expander, and CLI flag merger.

use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use popspqc_rules::Severity;
use popspqc_scanner::engine::ScanJobConfig;
use popspqc_verified::cidr::{
    expand_ipv4_cidr_bounded, expand_ipv6_cidr_bounded, CidrError, DEFAULT_MAX_EXPANDED_HOSTS,
    HARD_MAX_EXPANDED_HOSTS,
};
use serde::Deserialize;

use crate::cli::{CliFailOnSeverity, CliOutputFormat, CliScanMode, ScanArgs};
use crate::error::CliError;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TomlFileConfig {
    pub mode: Option<CliScanMode>,
    pub targets: Option<Vec<String>>,
    pub targets_file: Option<PathBuf>,
    pub max_hosts: Option<usize>,
    pub local_paths: Option<Vec<PathBuf>>,
    pub max_rps: Option<u32>,
    pub timeout_ms: Option<u64>,
    pub concurrency: Option<usize>,
    pub max_connections_per_ip: Option<u32>,
    pub allow_private: Option<bool>,
    pub allow_loopback: Option<bool>,
    pub ssh: Option<bool>,
    pub format: Option<CliOutputFormat>,
    pub fail_on: Option<CliFailOnSeverity>,
    pub quiet: Option<bool>,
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

fn resolve_config_relative_path(path: PathBuf, cfg_dir: Option<&Path>) -> PathBuf {
    if path.is_relative() {
        if let Some(dir) = cfg_dir {
            return dir.join(path);
        }
    }
    path
}

pub fn resolve_scan_plan(args: ScanArgs) -> Result<ResolvedScanPlan, CliError> {
    let (file_cfg, cfg_dir) = match &args.config {
        Some(cfg_path) => (
            TomlFileConfig::load(cfg_path)?,
            cfg_path.parent().filter(|p| !p.as_os_str().is_empty()),
        ),
        None => (TomlFileConfig::default(), None),
    };

    let max_hosts = args
        .max_hosts
        .or(file_cfg.max_hosts)
        .unwrap_or(DEFAULT_MAX_EXPANDED_HOSTS);
    if max_hosts == 0 || max_hosts > HARD_MAX_EXPANDED_HOSTS {
        return Err(CliError::Usage(format!(
            "Error: `--max-hosts` must be between 1 and {HARD_MAX_EXPANDED_HOSTS} (got {max_hosts})."
        )));
    }

    let mut raw_specs: Vec<String> = Vec::new();
    if !args.target.is_empty() {
        raw_specs.extend(args.target);
    } else if let Some(cfg_targets) = file_cfg.targets {
        raw_specs.extend(cfg_targets);
    }

    let resolved_targets_file = args.targets_file.or_else(|| {
        file_cfg
            .targets_file
            .map(|p| resolve_config_relative_path(p, cfg_dir))
    });
    if let Some(tf_path) = resolved_targets_file {
        let tf_entries = load_targets_file(&tf_path)?;
        raw_specs.extend(tf_entries);
    }

    let targets = expand_target_specs(&raw_specs, max_hosts)?;

    let local_paths = if !args.local.is_empty() {
        args.local
    } else {
        file_cfg
            .local_paths
            .unwrap_or_default()
            .into_iter()
            .map(|p| resolve_config_relative_path(p, cfg_dir))
            .collect()
    };

    if targets.is_empty() && local_paths.is_empty() {
        return Err(CliError::Usage(
            "Error: provide at least one `--target <host:port>`, `--targets-file <path>`, or `--local <path>`."
                .to_string(),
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
        allow_loopback: args.allow_loopback || file_cfg.allow_loopback.unwrap_or(false),
        probe_ssh: args.ssh || file_cfg.ssh.unwrap_or(false),
        quiet: args.quiet || file_cfg.quiet.unwrap_or(false),
        max_connections_per_ip: args
            .max_connections_per_ip
            .or(file_cfg.max_connections_per_ip)
            .map(|n| n.max(1)),
    };

    Ok(ResolvedScanPlan {
        job,
        format,
        output: args.output,
        fail_on,
    })
}

fn load_targets_file(path: &Path) -> Result<Vec<String>, CliError> {
    const MAX_TARGETS_FILE_BYTES: u64 = 1_048_576; // 1 MiB safety cap
    let meta = fs::metadata(path).map_err(|e| {
        CliError::Usage(format!(
            "Error reading `--targets-file` {}: {e}",
            path.display()
        ))
    })?;
    if meta.len() > MAX_TARGETS_FILE_BYTES {
        return Err(CliError::Usage(format!(
            "Error: `--targets-file` {} exceeds 1 MiB limit ({} bytes).",
            path.display(),
            meta.len()
        )));
    }
    let content = fs::read_to_string(path).map_err(|e| {
        CliError::Usage(format!(
            "Error reading `--targets-file` {}: {e}",
            path.display()
        ))
    })?;

    let content = content.strip_prefix('\u{feff}').unwrap_or(&content);

    let mut specs = Vec::new();
    for raw_line in content.lines() {
        let without_comment = raw_line.split('#').next().unwrap_or("").trim();
        if !without_comment.is_empty() {
            specs.push(without_comment.to_string());
        }
    }
    Ok(specs)
}

fn expand_target_specs(specs: &[String], max_hosts: usize) -> Result<Vec<String>, CliError> {
    let mut expanded = Vec::new();

    for spec in specs {
        let trimmed = spec.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            continue;
        }

        let (scheme_prefix, rest) = if let Some(r) = trimmed.strip_prefix("ssh://") {
            ("ssh://", r)
        } else if let Some(r) = trimmed.strip_prefix("tls://") {
            ("tls://", r)
        } else {
            ("", trimmed)
        };

        if let Some(slash_idx) = rest.find('/') {
            let addr_part = &rest[..slash_idx];
            let after_slash = &rest[slash_idx + 1..];

            let (prefix_str, port_opt) = if let Some((p, port_s)) = after_slash.split_once(':') {
                let port: u16 = port_s.parse().map_err(|_| {
                    CliError::Usage(format!(
                        "Error: invalid port `:{port_s}` on CIDR target `{spec}`."
                    ))
                })?;
                (p, Some(port))
            } else {
                (after_slash, None)
            };

            let prefix_len: u8 = prefix_str.parse().map_err(|_| {
                CliError::Usage(format!(
                    "Error: invalid CIDR prefix length `/{prefix_str}` in target `{spec}`."
                ))
            })?;

            let remaining_budget = max_hosts.saturating_sub(expanded.len());
            if remaining_budget == 0 {
                return Err(CliError::Usage(format!(
                    "Error: target list exceeds `--max-hosts {max_hosts}` ceiling (hard max {HARD_MAX_EXPANDED_HOSTS}). Pass `--max-hosts <N>` up to {HARD_MAX_EXPANDED_HOSTS} or split your scan."
                )));
            }

            let unbracketed = addr_part
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(addr_part);

            if let Ok(v4) = unbracketed.parse::<Ipv4Addr>() {
                let ips = expand_ipv4_cidr_bounded(v4, prefix_len, remaining_budget)
                    .map_err(|e| format_cidr_error(spec, e, max_hosts))?;
                for ip in ips {
                    match port_opt {
                        Some(port) => expanded.push(format!("{scheme_prefix}{ip}:{port}")),
                        None => expanded.push(format!("{scheme_prefix}{ip}")),
                    }
                }
            } else if let Ok(v6) = unbracketed.parse::<Ipv6Addr>() {
                let ips = expand_ipv6_cidr_bounded(v6, prefix_len, remaining_budget)
                    .map_err(|e| format_cidr_error(spec, e, max_hosts))?;
                for ip in ips {
                    match port_opt {
                        Some(port) => expanded.push(format!("{scheme_prefix}[{ip}]:{port}")),
                        None => expanded.push(format!("{scheme_prefix}{ip}")),
                    }
                }
            } else {
                return Err(CliError::Usage(format!(
                    "Error: invalid IPv4/IPv6 base address `{addr_part}` in CIDR target `{spec}`."
                )));
            }
        } else {
            if expanded.len() >= max_hosts {
                return Err(CliError::Usage(format!(
                    "Error: target list exceeds `--max-hosts {max_hosts}` ceiling (hard max {HARD_MAX_EXPANDED_HOSTS})."
                )));
            }
            expanded.push(trimmed.to_string());
        }
    }

    Ok(expanded)
}

fn format_cidr_error(spec: &str, err: CidrError, max_hosts: usize) -> CliError {
    match err {
        CidrError::InvalidPrefixLen {
            prefix_len,
            max_prefix,
        } => CliError::Usage(format!(
            "Error: invalid CIDR prefix `/{prefix_len}` in `{spec}` (must be 0..={max_prefix})."
        )),
        CidrError::LimitExceeded { .. } => CliError::Usage(format!(
            "Error: CIDR `{spec}` exceeds `--max-hosts {max_hosts}` host ceiling (hard max {HARD_MAX_EXPANDED_HOSTS}). Pass `--max-hosts <N>` (up to {HARD_MAX_EXPANDED_HOSTS}) or scan smaller subnets (e.g. `/24` or `/120`)."
        )),
    }
}
