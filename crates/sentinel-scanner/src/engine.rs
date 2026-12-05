// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use sentinel_core::cipher_catalog::EXTENSIVE_PROBE_CATALOG;
use sentinel_core::ssh_prober::{build_ssh_probe_payload, parse_ssh_probe_response, SshProbeSummary};
use sentinel_core::tls_prober::{PreparedTlsProbe, TlsProbeSummary};
use sentinel_rules::{Finding, RulesEngine};
use sentinel_verified::ip_filter::IpPolicy;
use sentinel_verified::permits::{ConnectionPermit, SafeSocketAddr, ScanMode, TargetBudget};
use sentinel_verified::rate_limiter::RateLimiter;
use serde::{Deserialize, Serialize};

use crate::local_fs::{scan_local_path, LocalAssetDiscovery};
use crate::net_shell::{exchange_ssh_kexinit, exchange_tls_records};

#[derive(Debug, Clone)]
pub struct ScanJobConfig {
    pub targets: Vec<String>,
    pub local_paths: Vec<PathBuf>,
    pub mode: ScanMode,
    pub max_rps: u32,
    pub timeout_ms: u64,
    pub allow_private: bool,
    pub probe_ssh: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetScanOutcome {
    pub target: String,
    pub resolved_ip: Option<String>,
    pub connections_used: u8,
    pub max_connection_budget: u8,
    pub tls_probes: Vec<TlsProbeSummary>,
    pub ssh_probe: Option<SshProbeSummary>,
    pub skipped_or_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub scanned_at: DateTime<Utc>,
    pub mode: String,
    pub target_outcomes: Vec<TargetScanOutcome>,
    pub local_discoveries: Vec<LocalAssetDiscovery>,
    pub findings: Vec<Finding>,
}

pub fn execute_scan(config: &ScanJobConfig) -> Result<ScanReport, sentinel_rules::RulesError> {
    let rules = RulesEngine::load_embedded()?;
    let ip_policy = if config.allow_private {
        IpPolicy::AllowEnterprisePrivate
    } else {
        IpPolicy::PublicOnly
    };
    let mut limiter = RateLimiter::new(config.max_rps);
    let epoch = Instant::now();
    let timeout = Duration::from_millis(config.timeout_ms.clamp(250, 30_000));

    let mut target_outcomes = Vec::new();
    let mut findings = Vec::new();

    for raw_target in &config.targets {
        let outcome = scan_single_network_target(
            raw_target,
            config.mode,
            ip_policy,
            config.probe_ssh,
            timeout,
            &mut limiter,
            epoch,
            &rules,
            &mut findings,
        );
        target_outcomes.push(outcome);
    }

    let mut local_discoveries = Vec::new();
    for path in &config.local_paths {
        let found = scan_local_path(path);
        for item in &found {
            findings.extend(rules.evaluate_public_key(&item.path, &item.key_info));
        }
        local_discoveries.extend(found);
    }

    let mode_str = match config.mode {
        ScanMode::Fast => "fast",
        ScanMode::Audit => "audit",
        ScanMode::Extensive => "extensive",
    }
    .to_string();

    Ok(ScanReport {
        scanned_at: Utc::now(),
        mode: mode_str,
        target_outcomes,
        local_discoveries,
        findings,
    })
}

#[allow(clippy::too_many_arguments)]
fn scan_single_network_target(
    raw_target: &str,
    mode: ScanMode,
    ip_policy: IpPolicy,
    force_ssh: bool,
    timeout: Duration,
    limiter: &mut RateLimiter,
    epoch: Instant,
    rules: &RulesEngine,
    findings: &mut Vec<Finding>,
) -> TargetScanOutcome {
    let mut budget = TargetBudget::new(mode);
    let (stripped_target, has_ssh_scheme) = match raw_target.strip_prefix("ssh://") {
        Some(rest) => (rest, true),
        None => (raw_target, false),
    };
    let normalized = if stripped_target.contains(':') {
        stripped_target.to_string()
    } else if has_ssh_scheme {
        format!("{stripped_target}:22")
    } else {
        format!("{stripped_target}:443")
    };

    // Resolve DNS ONCE to prevent DNS-rebinding TOCTOU between ip_filter and connect
    let sock_addr: SocketAddr = match normalized.to_socket_addrs() {
        Ok(mut iter) => match iter.next() {
            Some(a) => a,
            None => {
                return TargetScanOutcome {
                    target: raw_target.to_string(),
                    resolved_ip: None,
                    connections_used: 0,
                    max_connection_budget: budget.mode().max_connections(),
                    tls_probes: Vec::new(),
                    ssh_probe: None,
                    skipped_or_error: Some("DNS returned zero addresses".to_string()),
                };
            }
        },
        Err(e) => {
            return TargetScanOutcome {
                target: raw_target.to_string(),
                resolved_ip: None,
                connections_used: 0,
                max_connection_budget: budget.mode().max_connections(),
                tls_probes: Vec::new(),
                ssh_probe: None,
                skipped_or_error: Some(format!("DNS resolution failed: {e}")),
            };
        }
    };

    let safe_addr = match SafeSocketAddr::try_new(sock_addr, ip_policy) {
        Ok(sa) => sa,
        Err(blocked) => {
            return TargetScanOutcome {
                target: raw_target.to_string(),
                resolved_ip: Some(blocked.0.ip().to_string()),
                connections_used: 0,
                max_connection_budget: budget.mode().max_connections(),
                tls_probes: Vec::new(),
                ssh_probe: None,
                skipped_or_error: Some(format!(
                    "Blocked by provable IP safety policy ({}) — pass --allow-private for RFC1918/CGNAT/ULA",
                    blocked.0.ip()
                )),
            };
        }
    };

    let sni_host = extract_sni_hostname(&normalized);
    let is_ssh_port = sock_addr.port() == 22 || force_ssh || has_ssh_scheme;

    let mut tls_probes = Vec::new();
    let mut ssh_probe = None;
    let mut skipped_or_error = None;

    if is_ssh_port {
        if let Some(slot) = budget.take_slot() {
            let permit = wait_for_permit(limiter, epoch);
            let payload = build_ssh_probe_payload();
            match exchange_ssh_kexinit(safe_addr, permit, slot, &payload, timeout) {
                Ok(raw_resp) => match parse_ssh_probe_response(&raw_resp) {
                    Ok(summary) => {
                        findings.extend(rules.evaluate_ssh_probe(raw_target, &summary));
                        ssh_probe = Some(summary);
                    }
                    Err(e) => skipped_or_error = Some(e.to_string()),
                },
                Err(e) => skipped_or_error = Some(e.to_string()),
            }
        }
        return TargetScanOutcome {
            target: raw_target.to_string(),
            resolved_ip: Some(safe_addr.as_socket_addr().ip().to_string()),
            connections_used: budget.issued(),
            max_connection_budget: budget.mode().max_connections(),
            tls_probes,
            ssh_probe,
            skipped_or_error,
        };
    }

    // 1. Primary dual TLS 1.3 (X25519MLKEM768) + TLS 1.2 probe (runs in Fast, Audit, and Extensive)
    if let Some(slot) = budget.take_slot() {
        match PreparedTlsProbe::new_primary_pqc_probe(sni_host.as_deref()) {
            Ok(prepared) => {
                let permit = wait_for_permit(limiter, epoch);
                match exchange_tls_records(
                    safe_addr,
                    permit,
                    slot,
                    &prepared.client_hello_record,
                    timeout,
                ) {
                    Ok(records) => match prepared.parse_server_records(&records) {
                        Ok(summary) => {
                            findings.extend(rules.evaluate_tls_probe(raw_target, &summary));
                            tls_probes.push(summary);
                        }
                        Err(e) => skipped_or_error = Some(e.to_string()),
                    },
                    Err(e) => skipped_or_error = Some(e.to_string()),
                }
            }
            Err(e) => skipped_or_error = Some(e.to_string()),
        }
    }

    // 2. Audit mode: dedicated TLS 1.2 Static-RSA acceptance probe (`<= 3` total budget)
    if mode == ScanMode::Audit {
        let static_rsa_group = &EXTENSIVE_PROBE_CATALOG[0];
        if let Some(slot) = budget.take_slot() {
            if let Ok(prepared) =
                PreparedTlsProbe::new_cipher_group_probe(static_rsa_group, sni_host.as_deref())
            {
                let permit = wait_for_permit(limiter, epoch);
                if let Ok(records) = exchange_tls_records(
                    safe_addr,
                    permit,
                    slot,
                    &prepared.client_hello_record,
                    timeout,
                ) {
                    if let Ok(summary) = prepared.parse_server_records(&records) {
                        findings.extend(rules.evaluate_tls_probe(raw_target, &summary));
                        tls_probes.push(summary);
                    }
                }
            }
        }
    }

    // 3. Extensive mode: sweep all weak protocol & cipher groups within `TargetBudget` (`<= 12`)
    if mode == ScanMode::Extensive {
        for group in EXTENSIVE_PROBE_CATALOG {
            let Some(slot) = budget.take_slot() else {
                break;
            };
            let Ok(prepared) = PreparedTlsProbe::new_cipher_group_probe(group, sni_host.as_deref())
            else {
                continue;
            };
            let permit = wait_for_permit(limiter, epoch);
            if let Ok(records) = exchange_tls_records(
                safe_addr,
                permit,
                slot,
                &prepared.client_hello_record,
                timeout,
            ) {
                if let Ok(summary) = prepared.parse_server_records(&records) {
                    findings.extend(rules.evaluate_tls_probe(raw_target, &summary));
                    tls_probes.push(summary);
                }
            }
        }
    }

    TargetScanOutcome {
        target: raw_target.to_string(),
        resolved_ip: Some(safe_addr.as_socket_addr().ip().to_string()),
        connections_used: budget.issued(),
        max_connection_budget: budget.mode().max_connections(),
        tls_probes,
        ssh_probe,
        skipped_or_error,
    }
}

fn wait_for_permit(limiter: &mut RateLimiter, epoch: Instant) -> ConnectionPermit {
    loop {
        let now_ms = epoch.elapsed().as_millis() as u64;
        if let Some(permit) = limiter.try_acquire(now_ms) {
            return permit;
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn extract_sni_hostname(normalized_target: &str) -> Option<String> {
    if normalized_target.starts_with('[') {
        // Bracketed IPv6 literal `[2606:4700::1]:443` — IP literals are not valid TLS SNI host_names per RFC 6066 §3
        return None;
    }
    let host = normalized_target.rsplit_once(':')?.0;
    if host.parse::< std::net::IpAddr >().is_ok() {
        return None;
    }
    Some(host.to_string())
}
