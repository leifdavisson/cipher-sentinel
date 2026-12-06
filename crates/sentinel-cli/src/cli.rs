// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//! Clap command-line definitions and AGPL-3.0-only Corresponding Source notice.

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use sentinel_rules::Severity;
use sentinel_verified::permits::ScanMode;
use serde::Deserialize;

pub const AGPL_NOTICE: &str = concat!(
    "cipher-sentinel (sentinel) v",
    env!("CARGO_PKG_VERSION"),
    "\n\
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
License URL: https://www.gnu.org/licenses/agpl-3.0.html"
);

#[derive(Parser, Debug)]
#[command(
    name = "sentinel",
    version,
    about = "Provable-safe, cross-platform cryptographic & PQC cipher inventory scanner (AGPL-3.0-only)"
)]
pub struct Cli {
    /// Print GNU AGPL-3.0-only license & Corresponding Source notice and exit
    #[arg(long)]
    pub license: bool,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Inventory network TLS/SSH endpoints and/or local certificates & SSH keys
    Scan(Box<ScanArgs>),
    /// Validate embedded algorithm, compliance, and remediation breadcrumb databases
    RulesValidate,
}

#[derive(Parser, Debug, Clone)]
pub struct ScanArgs {
    /// Optional TOML configuration file path
    #[arg(long, short = 'c')]
    pub config: Option<PathBuf>,

    /// Network target(s) (`host:port`, `host`, CIDR `10.0.0.0/24[:port]`, `[ipv6]/120[:port]`, or `ssh://...`, repeatable)
    #[arg(long, short = 't')]
    pub target: Vec<String>,

    /// Path to newline-delimited targets file (supports `#` comments, blank lines, hostnames, IPv4/IPv6, and bounded CIDRs)
    #[arg(long, short = 'T')]
    pub targets_file: Option<PathBuf>,

    /// Maximum total expanded network hosts permitted across `--target` / `--targets-file` (1..=4096, default 256)
    #[arg(long)]
    pub max_hosts: Option<usize>,

    /// Local filesystem path(s) to scan in read-only mode (repeatable)
    #[arg(long, short = 'l')]
    pub local: Vec<PathBuf>,

    /// Scan mode controlling provable per-target connection bounds (`fast`<=1, `audit`<=3, `extensive`<=12)
    #[arg(long, short = 'm', value_enum)]
    pub mode: Option<CliScanMode>,

    /// Maximum connections per second across all targets (clamped 1..=100)
    #[arg(long)]
    pub max_rps: Option<u32>,

    /// Per-connection timeout in milliseconds (clamped 100..=30000)
    #[arg(long)]
    pub timeout_ms: Option<u64>,

    /// Bounded worker-thread concurrency across multiple network targets (clamped 1..=32, default 4)
    #[arg(long, short = 'j')]
    pub concurrency: Option<usize>,

    /// Cap TCP connections to any single IP address across ALL targets of the scan (for example
    /// many host names or ports on one server). Default: no job-wide cap, per-target budget only.
    /// Independently of this flag, at most one connection per IP is open at any time.
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
    pub max_connections_per_ip: Option<u32>,

    /// Permit probing enterprise private ranges (RFC 1918, RFC 6598 CGNAT, IPv6 ULA; loopback & cloud IMDS stay blocked)
    #[arg(long)]
    pub allow_private: bool,

    /// Also permit loopback (127.0.0.0/8, ::1) to scan services on this host; implies --allow-private.
    /// Link-local and cloud metadata endpoints stay blocked.
    #[arg(long)]
    pub allow_loopback: bool,

    /// Force SSH banner/KEXINIT probing even when target port != 22
    #[arg(long)]
    pub ssh: bool,

    /// Output format (`terminal`, `json`, `cbom`, `sarif`, `html`)
    #[arg(long, short = 'f', value_enum)]
    pub format: Option<CliOutputFormat>,

    /// Write output report to file instead of stdout
    #[arg(long, short = 'o')]
    pub output: Option<PathBuf>,

    /// Suppress multi-target progress messages written to stderr
    #[arg(long, short = 'q')]
    pub quiet: bool,

    /// Opt-in CI policy gate: exit `1` if any finding meets/exceeds this severity (`info`, `low`, `medium`, `high`, `critical`),
    /// or exit `3` if any target/file scan was incomplete. Report output is always written before exiting.
    #[arg(long, value_enum)]
    pub fail_on: Option<CliFailOnSeverity>,
}

#[derive(Debug, Clone, Copy, ValueEnum, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CliScanMode {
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
pub enum CliOutputFormat {
    Terminal,
    Json,
    Cbom,
    Sarif,
    Html,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CliFailOnSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl From<CliFailOnSeverity> for Severity {
    fn from(v: CliFailOnSeverity) -> Self {
        match v {
            CliFailOnSeverity::Info => Severity::Info,
            CliFailOnSeverity::Low => Severity::Low,
            CliFailOnSeverity::Medium => Severity::Medium,
            CliFailOnSeverity::High => Severity::High,
            CliFailOnSeverity::Critical => Severity::Critical,
        }
    }
}
