// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

mod sandbox;

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use sentinel_output::cbom::render_cbom_json;
use sentinel_output::json::render_report_json;
use sentinel_output::sarif::render_sarif_json;
use sentinel_output::terminal::render_terminal_report;
use sentinel_rules::RulesEngine;
use sentinel_scanner::engine::{execute_scan, ScanJobConfig};
use sentinel_verified::permits::ScanMode;
use serde::Deserialize;

const AGPL_NOTICE: &str = "\
cipher-sentinel (sentinel) v0.1.0-alpha.1
Copyright (C) 2026 Cipher Sentinel Contributors
License: GNU Affero General Public License v3.0 only (SPDX: AGPL-3.0-only)

This program is free software: you can redistribute it and/or modify it under
the terms of the GNU Affero General Public License as published by the Free
Software Foundation, version 3 of the License.

If you modify this program and let users interact with it remotely through a
computer network (Section 13), your modified version must prominently offer all
users interacting with it remotely an opportunity to receive the Corresponding
Source of your version under AGPL-3.0-only.

Complete Corresponding Source: https://github.com/leifdavisson/cipher-sentinel
License URL: https://www.gnu.org/licenses/agpl-3.0.html";

#[derive(Parser, Debug)]
#[command(
    name = "sentinel",
    version,
    about = "Provable-safe, cross-platform cryptographic & PQC cipher inventory scanner (AGPL-3.0-only)"
)]
struct Cli {
    /// Print GNU AGPL-3.0-only license & Corresponding Source notice and exit
    #[arg(long)]
    license: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Inventory network TLS/SSH endpoints and/or local certificates & SSH keys
    Scan {
        /// Optional TOML configuration file path
        #[arg(long, short = 'c')]
        config: Option<PathBuf>,

        /// Network target(s) (`host:port` or `host`, repeatable)
        #[arg(long, short = 't')]
        target: Vec<String>,

        /// Local filesystem path(s) to scan in read-only mode (repeatable)
        #[arg(long, short = 'l')]
        local: Vec<PathBuf>,

        /// Scan mode controlling provable per-target connection bounds (`fast`<=1, `audit`<=3, `extensive`<=12)
        #[arg(long, short = 'm', value_enum)]
        mode: Option<CliScanMode>,

        /// Maximum connections per second across all targets (clamped 1..=100)
        #[arg(long)]
        max_rps: Option<u32>,

        /// Per-connection timeout in milliseconds
        #[arg(long)]
        timeout_ms: Option<u64>,

        /// Permit probing enterprise private ranges (RFC 1918, RFC 6598 CGNAT, IPv6 ULA; loopback & cloud IMDS stay blocked)
        #[arg(long)]
        allow_private: bool,

        /// Force SSH banner/KEXINIT probing even when target port != 22
        #[arg(long)]
        ssh: bool,

        /// Output format (`terminal`, `json`, `cbom`, `sarif`)
        #[arg(long, short = 'f', value_enum)]
        format: Option<CliOutputFormat>,

        /// Write output report to file instead of stdout
        #[arg(long, short = 'o')]
        output: Option<PathBuf>,
    },
    /// Validate embedded algorithm, compliance, and remediation breadcrumb databases
    RulesValidate,
}

#[derive(Debug, Clone, Copy, ValueEnum, Deserialize)]
#[serde(rename_all = "lowercase")]
enum CliScanMode {
    Fast,
    Audit,
    Extensive,
}

impl From<CliScanMode> for ScanMode {
    fn from(v: CliScanMode) -> Self {
        match v {
            CliScanMode::Fast => ScanMode::Fast,
            CliScanMode::Audit => ScanMode::Audit,
            CliScanMode::Extensive => ScanMode::Extensive,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum, Deserialize)]
#[serde(rename_all = "lowercase")]
enum CliOutputFormat {
    Terminal,
    Json,
    Cbom,
    Sarif,
}

#[derive(Debug, Default, Deserialize)]
struct TomlFileConfig {
    mode: Option<CliScanMode>,
    targets: Option<Vec<String>>,
    local_paths: Option<Vec<PathBuf>>,
    max_rps: Option<u32>,
    timeout_ms: Option<u64>,
    allow_private: Option<bool>,
    ssh: Option<bool>,
    format: Option<CliOutputFormat>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.license {
        println!("{AGPL_NOTICE}");
        return ExitCode::SUCCESS;
    }

    match cli.command {
        None => {
            eprintln!("No command specified. Run `sentinel --help` or `sentinel --license`.");
            ExitCode::from(2)
        }
        Some(Commands::RulesValidate) => match RulesEngine::load_embedded() {
            Ok(engine) => {
                println!(
                    "OK: Validated {} algorithms (version {}), {} compliance mappings, and {} breadcrumb templates.",
                    engine.algorithms.algorithms.len(),
                    engine.algorithms.version,
                    engine.compliance.mappings.len(),
                    engine.breadcrumbs.len()
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("FAIL: {e}");
                ExitCode::FAILURE
            }
        },
        Some(Commands::Scan {
            config,
            mut target,
            mut local,
            mode,
            max_rps,
            timeout_ms,
            allow_private,
            ssh,
            format,
            output,
        }) => {
            let file_cfg = if let Some(cfg_path) = config {
                match fs::read_to_string(&cfg_path) {
                    Ok(raw) => match toml::from_str::<TomlFileConfig>(&raw) {
                        Ok(parsed) => parsed,
                        Err(e) => {
                            eprintln!("Error parsing config {}: {e}", cfg_path.display());
                            return ExitCode::from(2);
                        }
                    },
                    Err(e) => {
                        eprintln!("Error reading config {}: {e}", cfg_path.display());
                        return ExitCode::from(2);
                    }
                }
            } else {
                TomlFileConfig::default()
            };

            if target.is_empty() {
                if let Some(t) = file_cfg.targets {
                    target = t;
                }
            }
            if local.is_empty() {
                if let Some(l) = file_cfg.local_paths {
                    local = l;
                }
            }
            if target.is_empty() && local.is_empty() {
                eprintln!("Error: provide at least one `--target <host:port>` or `--local <path>`.");
                return ExitCode::from(2);
            }

            // If scanning ONLY local paths, engage OS-level network sandbox (Landlock on Linux)
            if target.is_empty() && !local.is_empty() {
                let _sandbox_status = sandbox::apply_local_only_network_sandbox();
            }

            let resolved_mode = mode.or(file_cfg.mode).unwrap_or(CliScanMode::Fast);
            let resolved_fmt = format.or(file_cfg.format).unwrap_or(CliOutputFormat::Terminal);

            let job = ScanJobConfig {
                targets: target,
                local_paths: local,
                mode: resolved_mode.into(),
                max_rps: max_rps.or(file_cfg.max_rps).unwrap_or(10),
                timeout_ms: timeout_ms.or(file_cfg.timeout_ms).unwrap_or(3000),
                allow_private: allow_private || file_cfg.allow_private.unwrap_or(false),
                probe_ssh: ssh || file_cfg.ssh.unwrap_or(false),
            };

            let report = match execute_scan(&job) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("Scan failed: {e}");
                    return ExitCode::FAILURE;
                }
            };

            let rendered = match resolved_fmt {
                CliOutputFormat::Terminal => Ok(render_terminal_report(&report)),
                CliOutputFormat::Json => render_report_json(&report),
                CliOutputFormat::Cbom => render_cbom_json(&report),
                CliOutputFormat::Sarif => render_sarif_json(&report),
            };

            match rendered {
                Ok(text) => {
                    if let Some(out_path) = output {
                        if let Err(e) = fs::write(&out_path, text) {
                            eprintln!("Failed writing output to {}: {e}", out_path.display());
                            return ExitCode::FAILURE;
                        }
                    } else {
                        print!("{text}");
                        if !text.ends_with('\n') {
                            println!();
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Serialization error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}
