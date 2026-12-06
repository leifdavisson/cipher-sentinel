// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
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

use crate::local_fs::{scan_local_path_detailed, LocalAssetDiscovery, SkippedLocalFile};
use crate::net_shell::{exchange_ssh_kexinit, exchange_tls_probe_bounded, NetShellError};

/// Documented maximum consecutive TCP connect-timeout attempts permitted per target
/// (across retries or alternate resolved addresses) before aborting further probes on that target.
pub const MAX_CONNECT_TIMEOUT_ATTEMPTS_PER_TARGET: u8 = 2;

/// Minimum spacing between successive TCP connections to the same destination `IpAddr`
/// when scanning multiple virtual hosts or extensive probes against one shared IP.
const MIN_PER_IP_SPACING: Duration = Duration::from_millis(40);

#[derive(Debug, Clone)]
pub struct ScanJobConfig {
    pub targets: Vec<String>,
    pub local_paths: Vec<PathBuf>,
    pub mode: ScanMode,
    pub max_rps: u32,
    pub timeout_ms: u64,
    pub concurrency: usize,
    pub allow_private: bool,
    pub probe_ssh: bool,
}

impl Default for ScanJobConfig {
    fn default() -> Self {
        Self {
            targets: Vec::new(),
            local_paths: Vec::new(),
            mode: ScanMode::Fast,
            max_rps: 10,
            timeout_ms: 3_000,
            concurrency: 4,
            allow_private: false,
            probe_ssh: false,
        }
    }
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_skipped: Vec<SkippedLocalFile>,
    #[serde(default)]
    pub local_permission_denied_count: usize,
    pub findings: Vec<Finding>,
}

/// Structured request parameters for scanning a pre-resolved target's candidate addresses.
#[derive(Debug, Clone, Copy)]
pub struct TargetScanRequest<'a> {
    pub raw_target: &'a str,
    pub sni_host: Option<&'a str>,
    pub candidate_addrs: &'a [SocketAddr],
    pub mode: ScanMode,
    pub ip_policy: IpPolicy,
    pub force_ssh: bool,
    pub timeout: Duration,
    pub max_handshake_bytes: usize,
}

struct PacerState {
    limiter: RateLimiter,
    last_ip_connect: HashMap<IpAddr, Instant>,
}

struct SharedPacer {
    epoch: Instant,
    state: Mutex<PacerState>,
}

impl SharedPacer {
    fn new(max_rps: u32, epoch: Instant) -> Self {
        Self {
            epoch,
            state: Mutex::new(PacerState {
                limiter: RateLimiter::new(max_rps),
                last_ip_connect: HashMap::new(),
            }),
        }
    }

    fn acquire_for_ip(&self, ip: IpAddr) -> ConnectionPermit {
        loop {
            let sleep_dur = {
                let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let now_inst = Instant::now();
                let ip_wait = guard
                    .last_ip_connect
                    .get(&ip)
                    .map(|prev| {
                        MIN_PER_IP_SPACING.saturating_sub(now_inst.saturating_duration_since(*prev))
                    })
                    .unwrap_or(Duration::ZERO);

                if ip_wait.is_zero() {
                    let now_ms = self.epoch.elapsed().as_millis() as u64;
                    if let Some(permit) = guard.limiter.try_acquire(now_ms) {
                        guard.last_ip_connect.insert(ip, now_inst);
                        return permit;
                    }
                    Duration::from_millis(15)
                } else {
                    ip_wait
                }
            };
            thread::sleep(sleep_dur);
        }
    }
}

pub fn execute_scan(config: &ScanJobConfig) -> Result<ScanReport, sentinel_rules::RulesError> {
    let rules = RulesEngine::load_embedded()?;
    let ip_policy = if config.allow_private {
        IpPolicy::AllowEnterprisePrivate
    } else {
        IpPolicy::PublicOnly
    };
    let pacer = SharedPacer::new(config.max_rps, Instant::now());
    let timeout = Duration::from_millis(config.timeout_ms.clamp(100, 30_000));
    let worker_count = config
        .concurrency
        .clamp(1, 32)
        .min(config.targets.len().max(1));

    let mut target_outcomes = Vec::with_capacity(config.targets.len());
    let mut findings = Vec::new();

    if config.targets.len() <= 1 || worker_count == 1 {
        for raw_target in &config.targets {
            let (outcome, target_findings) = scan_single_network_target(
                raw_target,
                config.mode,
                ip_policy,
                config.probe_ssh,
                timeout,
                MAX_HANDSHAKE_BYTES,
                &pacer,
                &rules,
            );
            target_outcomes.push(outcome);
            findings.extend(target_findings);
        }
    } else {
        // Bounded std::thread::scope worker pool preserving exact input target ordering
        type WorkerSlot = Option<(TargetScanOutcome, Vec<Finding>)>;
        let next_idx = AtomicUsize::new(0);
        let slots: Mutex<Vec<WorkerSlot>> = Mutex::new(vec![None; config.targets.len()]);

        thread::scope(|s| {
            for _ in 0..worker_count {
                s.spawn(|| loop {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    if idx >= config.targets.len() {
                        break;
                    }
                    let res = scan_single_network_target(
                        &config.targets[idx],
                        config.mode,
                        ip_policy,
                        config.probe_ssh,
                        timeout,
                        MAX_HANDSHAKE_BYTES,
                        &pacer,
                        &rules,
                    );
                    let mut guard = slots.lock().unwrap_or_else(|e| e.into_inner());
                    guard[idx] = Some(res);
                });
            }
        });

        let collected = slots.into_inner().unwrap_or_else(|e| e.into_inner());
        for (outcome, target_findings) in collected.into_iter().flatten() {
            target_outcomes.push(outcome);
            findings.extend(target_findings);
        }
    }

    let mut local_discoveries = Vec::new();
    let mut local_skipped = Vec::new();
    let mut local_permission_denied_count = 0usize;

    for path in &config.local_paths {
        let batch = scan_local_path_detailed(path);
        for item in &batch.discoveries {
            findings.extend(rules.evaluate_public_key(&item.path, &item.key_info));
        }
        local_discoveries.extend(batch.discoveries);
        local_permission_denied_count += batch.permission_denied_count;
        for sk in batch.skipped {
            if local_skipped.len() < 64 {
                local_skipped.push(sk);
            }
        }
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
        local_skipped,
        local_permission_denied_count,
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
    pacer: &SharedPacer,
    rules: &RulesEngine,
) -> (TargetScanOutcome, Vec<Finding>) {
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
            return (
                TargetScanOutcome {
                    target: raw_target.to_string(),
                    resolved_ip: None,
                    answered_addr: None,
                    connections_used: 0,
                    max_connection_budget: mode.max_connections(),
                    tls_probes: Vec::new(),
                    ssh_probe: None,
                    skipped_or_error: Some(format!("DNS resolution failed: {e}")),
                },
                Vec::new(),
            );
        }
    };

    if candidate_addrs.is_empty() {
        return (
            TargetScanOutcome {
                target: raw_target.to_string(),
                resolved_ip: None,
                answered_addr: None,
                connections_used: 0,
                max_connection_budget: mode.max_connections(),
                tls_probes: Vec::new(),
                ssh_probe: None,
                skipped_or_error: Some("DNS returned zero addresses".to_string()),
            },
            Vec::new(),
        );
    }

    let req = TargetScanRequest {
        raw_target,
        sni_host: sni_host.as_deref(),
        candidate_addrs: &candidate_addrs,
        mode,
        ip_policy,
        force_ssh: force_ssh || has_ssh_scheme,
        timeout,
        max_handshake_bytes,
    };
    let mut target_findings = Vec::new();
    let outcome = scan_target_with_pacer(&req, pacer, rules, &mut target_findings);
    (outcome, target_findings)
}

/// Public single-threaded entry point retained for unit/regression tests passing an explicit `&mut RateLimiter`.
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
    let rps = limiter.max_rps() as u32;
    let moved_limiter = core::mem::replace(limiter, RateLimiter::new(rps));
    let pacer = SharedPacer {
        epoch,
        state: Mutex::new(PacerState {
            limiter: moved_limiter,
            last_ip_connect: HashMap::new(),
        }),
    };
    let req = TargetScanRequest {
        raw_target,
        sni_host,
        candidate_addrs,
        mode,
        ip_policy,
        force_ssh,
        timeout,
        max_handshake_bytes,
    };
    let out = scan_target_with_pacer(&req, &pacer, rules, findings);
    *limiter = pacer
        .state
        .into_inner()
        .unwrap_or_else(|e| e.into_inner())
        .limiter;
    out
}

fn scan_target_with_pacer(
    req: &TargetScanRequest<'_>,
    pacer: &SharedPacer,
    rules: &RulesEngine,
    findings: &mut Vec<Finding>,
) -> TargetScanOutcome {
    let mut budget = TargetBudget::new(req.mode);
    let first_resolved_ip = req.candidate_addrs.first().map(|a| a.ip().to_string());

    let mut safe_candidates = Vec::new();
    let mut last_blocked = None;
    for &addr in req.candidate_addrs {
        match SafeSocketAddr::try_new(addr, req.ip_policy) {
            Ok(sa) => safe_candidates.push(sa),
            Err(b) => last_blocked = Some(b.0),
        }
    }

    if safe_candidates.is_empty() {
        let blocked_ip = last_blocked
            .map(|a| a.ip().to_string())
            .unwrap_or_else(|| "unknown".to_string());
        return TargetScanOutcome {
            target: req.raw_target.to_string(),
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

    let is_ssh = safe_candidates[0].as_socket_addr().port() == 22 || req.force_ssh;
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
            let permit = pacer.acquire_for_ip(cand.as_socket_addr().ip());
            match exchange_ssh_kexinit(cand, permit, slot, &payload, req.timeout) {
                Ok(raw_resp) => {
                    answered_safe_addr = Some(cand);
                    match parse_ssh_probe_response(&raw_resp) {
                        Ok(summary) => {
                            findings.extend(rules.evaluate_ssh_probe(req.raw_target, &summary));
                            ssh_probe = Some(summary);
                            skipped_or_error = None;
                        }
                        Err(e) => skipped_or_error = Some(e.to_string()),
                    }
                    break;
                }
                Err(e) if e.is_connect_refused_or_unreachable() => {
                    skipped_or_error = Some(e.to_string());
                    continue;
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
            target: req.raw_target.to_string(),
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

    let primary_probe = match PreparedTlsProbe::new_primary_pqc_probe(req.sni_host) {
        Ok(p) => p,
        Err(e) => {
            return TargetScanOutcome {
                target: req.raw_target.to_string(),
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
        let max_tries_this_addr: u8 = if safe_candidates.len() == 1 && req.mode != ScanMode::Fast {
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
            let permit = pacer.acquire_for_ip(cand.as_socket_addr().ip());
            match exchange_tls_probe_bounded(
                cand,
                permit,
                slot,
                &primary_probe,
                req.timeout,
                req.max_handshake_bytes,
            ) {
                Ok(exch) => {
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
                            skipped_or_error = Some(proto_err.to_string());
                        }
                    }
                    break;
                }
                Err(NetShellError::PostConnectIo(io_err)) => {
                    answered_safe_addr = Some(cand);
                    skipped_or_error = Some(format!("post-connect handshake rejection: {io_err}"));
                    break;
                }
                Err(e) if e.is_connect_refused_or_unreachable() => {
                    skipped_or_error = Some(e.to_string());
                    move_to_next_addr = true;
                    break;
                }
                Err(e) if e.is_connect_timeout() => {
                    connect_timeouts += 1;
                    skipped_or_error = Some(e.to_string());
                    if idx + 1 < safe_candidates.len() {
                        move_to_next_addr = true;
                        break;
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

    let Some(reachable_addr) = answered_safe_addr else {
        return TargetScanOutcome {
            target: req.raw_target.to_string(),
            resolved_ip: first_resolved_ip,
            answered_addr: None,
            connections_used: budget.issued(),
            max_connection_budget: budget.mode().max_connections(),
            tls_probes,
            ssh_probe,
            skipped_or_error,
        };
    };

    if req.mode == ScanMode::Audit {
        let static_rsa_group = &EXTENSIVE_PROBE_CATALOG[0];
        if let Some(slot) = budget.take_slot() {
            if let Ok(prepared) =
                PreparedTlsProbe::new_cipher_group_probe(static_rsa_group, req.sni_host)
            {
                let permit = pacer.acquire_for_ip(reachable_addr.as_socket_addr().ip());
                if let Ok(exch) = exchange_tls_probe_bounded(
                    reachable_addr,
                    permit,
                    slot,
                    &prepared,
                    req.timeout,
                    req.max_handshake_bytes,
                ) {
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
            }
        }
    }

    if req.mode == ScanMode::Extensive {
        for group in EXTENSIVE_PROBE_CATALOG {
            if connect_timeouts >= MAX_CONNECT_TIMEOUT_ATTEMPTS_PER_TARGET {
                break;
            }
            let Some(slot) = budget.take_slot() else {
                break;
            };
            let Ok(prepared) = PreparedTlsProbe::new_cipher_group_probe(group, req.sni_host) else {
                continue;
            };
            let permit = pacer.acquire_for_ip(reachable_addr.as_socket_addr().ip());
            match exchange_tls_probe_bounded(
                reachable_addr,
                permit,
                slot,
                &prepared,
                req.timeout,
                req.max_handshake_bytes,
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
                    break;
                }
                Err(e) if e.is_connect_timeout() => {
                    connect_timeouts += 1;
                }
                Err(_) => {}
            }
        }
    }

    findings.extend(rules.evaluate_target_tls_probes(req.raw_target, &tls_probes));

    TargetScanOutcome {
        target: req.raw_target.to_string(),
        resolved_ip: Some(reachable_addr.as_socket_addr().ip().to_string()),
        answered_addr: Some(reachable_addr.as_socket_addr().to_string()),
        connections_used: budget.issued(),
        max_connection_budget: budget.mode().max_connections(),
        tls_probes,
        ssh_probe,
        skipped_or_error,
    }
}

pub fn extract_sni_hostname(normalized_target: &str) -> Option<String> {
    if normalized_target.starts_with('[') {
        return None;
    }
    let host = normalized_target.rsplit_once(':')?.0;
    if host.parse::<IpAddr>().is_ok() {
        return None;
    }
    Some(host.to_string())
}
