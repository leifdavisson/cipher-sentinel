// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use sentinel_core::cipher_catalog::EXTENSIVE_PROBE_CATALOG;
use sentinel_core::ssh_prober::{
    build_ssh_probe_payload, parse_ssh_probe_response, SshProbeSummary,
};
use sentinel_core::tls_prober::{PreparedTlsProbe, TlsProbeSummary};
use sentinel_rules::{Finding, RulesEngine};
use sentinel_verified::ip_filter::IpPolicy;
use sentinel_verified::permits::{ConnectionPermit, SafeSocketAddr, ScanMode, TargetBudget};
use sentinel_verified::rate_limiter::RateLimiter;
use sentinel_verified::tls_wire::MAX_HANDSHAKE_BYTES;
use serde::{Deserialize, Serialize};

use crate::local_fs::{scan_local_path, LocalAssetDiscovery};
use crate::net_shell::{exchange_ssh_kexinit, exchange_tls_probe_bounded, NetShellError};

/// Documented maximum consecutive TCP connect-timeout attempts permitted per target
/// (across retries or alternate resolved addresses) before aborting further probes on that target.
pub const MAX_CONNECT_TIMEOUT_ATTEMPTS_PER_TARGET: u8 = 2;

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
    /// Exact `ip:port` socket address that answered the scan (recorded after any IPv6->IPv4 fallback).
    pub answered_addr: Option<String>,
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
    let timeout = Duration::from_millis(config.timeout_ms.clamp(100, 30_000));

    let mut target_outcomes = Vec::new();
    let mut findings = Vec::new();

    for raw_target in &config.targets {
        let outcome = scan_single_network_target(
            raw_target,
            config.mode,
            ip_policy,
            config.probe_ssh,
            timeout,
            MAX_HANDSHAKE_BYTES,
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
    max_handshake_bytes: usize,
    limiter: &mut RateLimiter,
    epoch: Instant,
    rules: &RulesEngine,
    findings: &mut Vec<Finding>,
) -> TargetScanOutcome {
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
    let sni_host = extract_sni_hostname(&normalized);

    let candidate_addrs: Vec<SocketAddr> = match normalized.to_socket_addrs() {
        Ok(iter) => {
            let mut deduped = Vec::new();
            for a in iter {
                if !deduped.contains(&a) {
                    deduped.push(a);
                }
            }
            deduped
        }
        Err(e) => {
            return TargetScanOutcome {
                target: raw_target.to_string(),
                resolved_ip: None,
                answered_addr: None,
                connections_used: 0,
                max_connection_budget: mode.max_connections(),
                tls_probes: Vec::new(),
                ssh_probe: None,
                skipped_or_error: Some(format!("DNS resolution failed: {e}")),
            };
        }
    };

    if candidate_addrs.is_empty() {
        return TargetScanOutcome {
            target: raw_target.to_string(),
            resolved_ip: None,
            answered_addr: None,
            connections_used: 0,
            max_connection_budget: mode.max_connections(),
            tls_probes: Vec::new(),
            ssh_probe: None,
            skipped_or_error: Some("DNS returned zero addresses".to_string()),
        };
    }

    scan_resolved_target_candidates(
        raw_target,
        sni_host.as_deref(),
        &candidate_addrs,
        mode,
        ip_policy,
        force_ssh || has_ssh_scheme,
        timeout,
        max_handshake_bytes,
        limiter,
        epoch,
        rules,
        findings,
    )
}

/// Scans a target given its pre-resolved candidate `SocketAddr` list while preserving `sni_host`.
///
/// Default Multi-Address Semantics:
/// Tries candidate addresses in resolver order within `TargetBudget` (`<=1` fast, `<=3` audit, `<=12` extensive)
/// and locks onto the **first reachable address** that accepts TCP, recording it in `answered_addr`.
/// - `ConnectionRefused` / `Unreachable` on an address immediately skips remaining probes on that dead `(ip, port)`
///   and tries the next candidate address if budget remains.
/// - `ConnectTimedOut` allows bounded fallback/retry up to `MAX_CONNECT_TIMEOUT_ATTEMPTS_PER_TARGET` (`2`).
/// - Protocol/cipher rejection (TLS Alert or post-connect EOF) on a reachable service NEVER short-circuits
///   subsequent `audit` or `extensive` probes against that reachable address.
#[allow(clippy::too_many_arguments)]
pub fn scan_resolved_target_candidates(
    raw_target: &str,
    sni_host: Option<&str>,
    candidate_addrs: &[SocketAddr],
    mode: ScanMode,
    ip_policy: IpPolicy,
    force_ssh: bool,
    timeout: Duration,
    max_handshake_bytes: usize,
    limiter: &mut RateLimiter,
    epoch: Instant,
    rules: &RulesEngine,
    findings: &mut Vec<Finding>,
) -> TargetScanOutcome {
    let mut budget = TargetBudget::new(mode);
    let first_resolved_ip = candidate_addrs.first().map(|a| a.ip().to_string());

    let mut safe_candidates = Vec::new();
    let mut last_blocked = None;
    for &addr in candidate_addrs {
        match SafeSocketAddr::try_new(addr, ip_policy) {
            Ok(sa) => safe_candidates.push(sa),
            Err(b) => last_blocked = Some(b.0),
        }
    }

    if safe_candidates.is_empty() {
        let blocked_ip = last_blocked
            .map(|a| a.ip().to_string())
            .unwrap_or_else(|| "unknown".to_string());
        return TargetScanOutcome {
            target: raw_target.to_string(),
            resolved_ip: Some(blocked_ip.clone()),
            answered_addr: None,
            connections_used: 0,
            max_connection_budget: budget.mode().max_connections(),
            tls_probes: Vec::new(),
            ssh_probe: None,
            skipped_or_error: Some(format!(
                "Blocked by provable IP safety policy ({blocked_ip}) — pass --allow-private for RFC1918/CGNAT/ULA"
            )),
        };
    }

    let is_ssh = safe_candidates[0].as_socket_addr().port() == 22 || force_ssh;
    let mut tls_probes = Vec::new();
    let mut ssh_probe = None;
    let mut skipped_or_error = None;
    let mut answered_safe_addr: Option<SafeSocketAddr> = None;
    let mut connect_timeouts: u8 = 0;

    if is_ssh {
        let payload = build_ssh_probe_payload();
        for &cand in &safe_candidates {
            if connect_timeouts >= MAX_CONNECT_TIMEOUT_ATTEMPTS_PER_TARGET {
                break;
            }
            let Some(slot) = budget.take_slot() else {
                break;
            };
            let permit = wait_for_permit(limiter, epoch);
            match exchange_ssh_kexinit(cand, permit, slot, &payload, timeout) {
                Ok(raw_resp) => {
                    answered_safe_addr = Some(cand);
                    match parse_ssh_probe_response(&raw_resp) {
                        Ok(summary) => {
                            findings.extend(rules.evaluate_ssh_probe(raw_target, &summary));
                            ssh_probe = Some(summary);
                            skipped_or_error = None;
                        }
                        Err(e) => skipped_or_error = Some(e.to_string()),
                    }
                    break;
                }
                Err(e) if e.is_connect_refused_or_unreachable() => {
                    skipped_or_error = Some(e.to_string());
                    continue; // Try next resolved address if budget allows
                }
                Err(e) if e.is_connect_timeout() => {
                    connect_timeouts += 1;
                    skipped_or_error = Some(e.to_string());
                    continue;
                }
                Err(e) => {
                    answered_safe_addr = Some(cand);
                    skipped_or_error = Some(e.to_string());
                    break;
                }
            }
        }

        return TargetScanOutcome {
            target: raw_target.to_string(),
            resolved_ip: answered_safe_addr
                .map(|a| a.as_socket_addr().ip().to_string())
                .or(first_resolved_ip),
            answered_addr: answered_safe_addr.map(|a| a.as_socket_addr().to_string()),
            connections_used: budget.issued(),
            max_connection_budget: budget.mode().max_connections(),
            tls_probes,
            ssh_probe,
            skipped_or_error,
        };
    }

    // Step 1: Primary TLS 1.3 (X25519MLKEM768) + TLS 1.2 probe across candidate resolved addresses
    // until we find the first reachable address (or exhaust budget / timeout cap).
    let primary_probe = match PreparedTlsProbe::new_primary_pqc_probe(sni_host) {
        Ok(p) => p,
        Err(e) => {
            return TargetScanOutcome {
                target: raw_target.to_string(),
                resolved_ip: first_resolved_ip,
                answered_addr: None,
                connections_used: 0,
                max_connection_budget: budget.mode().max_connections(),
                tls_probes,
                ssh_probe,
                skipped_or_error: Some(e.to_string()),
            };
        }
    };

    for (idx, &cand) in safe_candidates.iter().enumerate() {
        if connect_timeouts >= MAX_CONNECT_TIMEOUT_ATTEMPTS_PER_TARGET {
            break;
        }
        // On a single-address target that timed out once in Audit/Extensive mode, allow 1 retry within budget
        let max_tries_this_addr: u8 = if safe_candidates.len() == 1 && mode != ScanMode::Fast {
            2
        } else {
            1
        };
        let mut attempt = 0u8;
        let mut move_to_next_addr = false;

        while attempt < max_tries_this_addr {
            attempt += 1;
            if connect_timeouts >= MAX_CONNECT_TIMEOUT_ATTEMPTS_PER_TARGET {
                break;
            }
            let Some(slot) = budget.take_slot() else {
                break;
            };
            let permit = wait_for_permit(limiter, epoch);
            match exchange_tls_probe_bounded(
                cand,
                permit,
                slot,
                &primary_probe,
                timeout,
                max_handshake_bytes,
            ) {
                Ok(exch) => {
                    // TCP connect succeeded -> service IS reachable! Lock onto `cand` even if it sent a TLS Alert!
                    answered_safe_addr = Some(cand);
                    match primary_probe.parse_server_records_with_truncation(
                        &exch.records,
                        exch.truncation_note.as_deref(),
                    ) {
                        Ok(summary) => {
                            skipped_or_error = None;
                            tls_probes.push(summary);
                        }
                        Err(proto_err) => {
                            // Protocol rejection (e.g. TLS Alert on primary probe) — record note, DO NOT short-circuit!
                            skipped_or_error = Some(proto_err.to_string());
                        }
                    }
                    break;
                }
                Err(NetShellError::PostConnectIo(io_err)) => {
                    // TCP connect succeeded, then server reset/closed stream upon seeing ClientHello -> protocol rejection!
                    answered_safe_addr = Some(cand);
                    skipped_or_error = Some(format!("post-connect handshake rejection: {io_err}"));
                    break;
                }
                Err(e) if e.is_connect_refused_or_unreachable() => {
                    // Dead port on this address -> NEVER retry this address or run cipher catalog against it!
                    skipped_or_error = Some(e.to_string());
                    move_to_next_addr = true;
                    break;
                }
                Err(e) if e.is_connect_timeout() => {
                    connect_timeouts += 1;
                    skipped_or_error = Some(e.to_string());
                    if idx + 1 < safe_candidates.len() {
                        move_to_next_addr = true;
                        break; // Prefer trying alternate address over retrying same timed-out IP
                    }
                }
                Err(e) => {
                    answered_safe_addr = Some(cand);
                    skipped_or_error = Some(e.to_string());
                    break;
                }
            }
        }

        if answered_safe_addr.is_some() || !move_to_next_addr {
            break;
        }
    }

    // Only run secondary `audit` / `extensive` cipher probes if a service actually accepted TCP!
    let Some(reachable_addr) = answered_safe_addr else {
        return TargetScanOutcome {
            target: raw_target.to_string(),
            resolved_ip: first_resolved_ip,
            answered_addr: None,
            connections_used: budget.issued(),
            max_connection_budget: budget.mode().max_connections(),
            tls_probes,
            ssh_probe,
            skipped_or_error,
        };
    };

    // Step 2: Audit mode — dedicated TLS 1.2 Static-RSA acceptance probe
    if mode == ScanMode::Audit {
        let static_rsa_group = &EXTENSIVE_PROBE_CATALOG[0];
        if let Some(slot) = budget.take_slot() {
            if let Ok(prepared) =
                PreparedTlsProbe::new_cipher_group_probe(static_rsa_group, sni_host)
            {
                let permit = wait_for_permit(limiter, epoch);
                match exchange_tls_probe_bounded(
                    reachable_addr,
                    permit,
                    slot,
                    &prepared,
                    timeout,
                    max_handshake_bytes,
                ) {
                    Ok(exch) => {
                        if let Ok(summary) = prepared.parse_server_records_with_truncation(
                            &exch.records,
                            exch.truncation_note.as_deref(),
                        ) {
                            if !tls_probes.is_empty() || skipped_or_error.is_some() {
                                skipped_or_error = None;
                            }
                            tls_probes.push(summary);
                        }
                    }
                    Err(e) if e.is_connect_refused_or_unreachable() => {}
                    Err(_) => {}
                }
            }
        }
    }

    // Step 3: Extensive mode — sweep weak protocol & cipher catalog against `reachable_addr`
    if mode == ScanMode::Extensive {
        for group in EXTENSIVE_PROBE_CATALOG {
            if connect_timeouts >= MAX_CONNECT_TIMEOUT_ATTEMPTS_PER_TARGET {
                break;
            }
            let Some(slot) = budget.take_slot() else {
                break;
            };
            let Ok(prepared) = PreparedTlsProbe::new_cipher_group_probe(group, sni_host) else {
                continue;
            };
            let permit = wait_for_permit(limiter, epoch);
            match exchange_tls_probe_bounded(
                reachable_addr,
                permit,
                slot,
                &prepared,
                timeout,
                max_handshake_bytes,
            ) {
                Ok(exch) => {
                    if let Ok(summary) = prepared.parse_server_records_with_truncation(
                        &exch.records,
                        exch.truncation_note.as_deref(),
                    ) {
                        skipped_or_error = None;
                        tls_probes.push(summary);
                    }
                }
                Err(e) if e.is_connect_refused_or_unreachable() => {
                    // Port closed mid-sweep -> stop remaining extensive probes immediately
                    break;
                }
                Err(e) if e.is_connect_timeout() => {
                    connect_timeouts += 1;
                }
                Err(_) => {
                    // Post-connect protocol/cipher rejection (EOF/RST on rejected cipher) -> continue catalog!
                }
            }
        }
    }

    // Consolidate certificate findings per `(target, sha256_fingerprint)` across all probes while keeping all probe evidence
    findings.extend(rules.evaluate_target_tls_probes(raw_target, &tls_probes));

    TargetScanOutcome {
        target: raw_target.to_string(),
        resolved_ip: Some(reachable_addr.as_socket_addr().ip().to_string()),
        answered_addr: Some(reachable_addr.as_socket_addr().to_string()),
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

pub fn extract_sni_hostname(normalized_target: &str) -> Option<String> {
    if normalized_target.starts_with('[') {
        return None;
    }
    let host = normalized_target.rsplit_once(':')?.0;
    if host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    Some(host.to_string())
}
