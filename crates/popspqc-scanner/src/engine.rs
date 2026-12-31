// Copyright (C) 2026 PopsPQC Contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use popspqc_core::cipher_catalog::EXTENSIVE_PROBE_CATALOG;
use popspqc_core::ssh_prober::{
    build_ssh_probe_payload, parse_ssh_probe_response, SshProbeSummary,
};
use popspqc_core::tls_prober::{PreparedTlsProbe, TlsProbeSummary};
use popspqc_rules::{Finding, RulesEngine};
use popspqc_verified::ip_filter::{blocked_reason, IpPolicy};
use popspqc_verified::permits::{
    ConnectionPermit, ProbeSlot, SafeSocketAddr, ScanMode, TargetBudget,
};
use popspqc_verified::rate_limiter::RateLimiter;
use popspqc_verified::tls_wire::MAX_HANDSHAKE_BYTES;
use serde::{Deserialize, Serialize};

use crate::local_fs::{
    scan_local_path_detailed, LocalAssetDiscovery, SkippedLocalFile, MAX_RECORDED_SKIPPED_FILES,
};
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
    /// Also permit loopback (`127.0.0.0/8`, `::1`); implies `allow_private`.
    pub allow_loopback: bool,
    pub probe_ssh: bool,
    pub quiet: bool,
    /// Optional cap on TCP connections to any one IP address across ALL targets in the job
    /// (for example several host names or ports on one server). `None` = per-target budget only.
    pub max_connections_per_ip: Option<u32>,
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
            allow_loopback: false,
            probe_ssh: false,
            quiet: false,
            max_connections_per_ip: None,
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

impl TargetScanOutcome {
    /// `true` when the target was skipped, blocked or unreachable and no probe succeeded,
    /// so the report holds nothing about it. An empty finding list then does not mean "clean".
    pub fn was_not_scanned(&self) -> bool {
        self.skipped_or_error.is_some() && self.tls_probes.is_empty() && self.ssh_probe.is_none()
    }
}

impl ScanReport {
    /// Number of network targets that could not be scanned at all.
    pub fn unscanned_target_count(&self) -> usize {
        self.target_outcomes
            .iter()
            .filter(|t| t.was_not_scanned())
            .count()
    }

    /// `true` when network targets were requested, none of them could be scanned and no local
    /// asset was found: the scan produced no information, which must not read as a clean result.
    pub fn nothing_was_scanned(&self) -> bool {
        !self.target_outcomes.is_empty()
            && self.unscanned_target_count() == self.target_outcomes.len()
            && self.local_discoveries.is_empty()
    }
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

fn is_false_bool(v: &bool) -> bool {
    !*v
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
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub local_oversized_count: usize,
    #[serde(default, skip_serializing_if = "is_false_bool")]
    pub local_walk_limit_reached: bool,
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

/// Mutable single-threaded execution state passed to [`scan_resolved_target_candidates`].
pub struct ScanRuntime<'a> {
    pub limiter: &'a mut RateLimiter,
    pub epoch: Instant,
    pub rules: &'a RulesEngine,
    pub findings: &'a mut Vec<Finding>,
}

struct NetworkWorkerConfig<'a> {
    mode: ScanMode,
    ip_policy: IpPolicy,
    force_ssh: bool,
    timeout: Duration,
    max_handshake_bytes: usize,
    pacer: &'a SharedPacer,
    rules: &'a RulesEngine,
}

struct PacerState {
    limiter: RateLimiter,
    last_ip_connect: HashMap<IpAddr, Instant>,
    /// Connections issued per IP across all targets (for `max_connections_per_ip`).
    ip_connections: HashMap<IpAddr, u32>,
    /// IPs with a connection currently open: at most one at a time per IP.
    ip_in_flight: HashSet<IpAddr>,
}

struct SharedPacer {
    epoch: Instant,
    state: Mutex<PacerState>,
    ip_released: Condvar,
    max_connections_per_ip: Option<u32>,
}

/// Holds an IP's single in-flight slot; released (and waiters woken) on drop.
struct IpLease<'a> {
    pacer: &'a SharedPacer,
    ip: IpAddr,
}

impl Drop for IpLease<'_> {
    fn drop(&mut self) {
        let mut guard = self.pacer.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.ip_in_flight.remove(&self.ip);
        drop(guard);
        self.pacer.ip_released.notify_all();
    }
}

/// Error text recorded when the job-wide per-IP connection cap stops a target.
fn per_ip_budget_exhausted_note(ip: IpAddr, cap: u32) -> String {
    format!("per-IP connection budget exhausted ({cap} connections to {ip} across all targets)")
}

impl SharedPacer {
    fn new(max_rps: u32, epoch: Instant, max_connections_per_ip: Option<u32>) -> Self {
        Self::with_limiter(RateLimiter::new(max_rps), epoch, max_connections_per_ip)
    }

    fn with_limiter(
        limiter: RateLimiter,
        epoch: Instant,
        max_connections_per_ip: Option<u32>,
    ) -> Self {
        Self {
            epoch,
            state: Mutex::new(PacerState {
                limiter,
                last_ip_connect: HashMap::new(),
                ip_connections: HashMap::new(),
                ip_in_flight: HashSet::new(),
            }),
            ip_released: Condvar::new(),
            max_connections_per_ip,
        }
    }

    /// The job-wide per-IP cap (only meaningful when `acquire_for_ip` returned `None`).
    fn cap(&self) -> u32 {
        self.max_connections_per_ip.unwrap_or(u32::MAX)
    }

    /// Waits until `ip` has no other connection open, honours the per-IP spacing and the global
    /// rate limit, then returns a permit plus a lease that keeps other targets off this IP until
    /// it is dropped. Returns `None` when the job-wide per-IP connection cap is used up.
    fn acquire_for_ip(&self, ip: IpAddr) -> Option<(ConnectionPermit, IpLease<'_>)> {
        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            while guard.ip_in_flight.contains(&ip) {
                guard = self
                    .ip_released
                    .wait(guard)
                    .unwrap_or_else(|e| e.into_inner());
            }
            if let Some(cap) = self.max_connections_per_ip {
                if guard.ip_connections.get(&ip).copied().unwrap_or(0) >= cap {
                    return None;
                }
            }
            guard.ip_in_flight.insert(ip);
        }
        // From here on the lease owns the IP's slot, so every exit path releases it.
        let lease = IpLease { pacer: self, ip };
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
                        *guard.ip_connections.entry(ip).or_insert(0) += 1;
                        return Some((permit, lease));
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

/// Removes targets that normalise to the same endpoint (scheme, lower-cased host, port and SNI),
/// so `host`, `HOST:443` and `tls://host:443` are scanned once and share one connection budget.
/// Returns the kept targets in input order, plus `(duplicate, kept)` pairs for reporting.
pub fn merge_duplicate_targets(
    targets: &[String],
    force_ssh: bool,
) -> (Vec<String>, Vec<(String, String)>) {
    let mut seen: HashMap<(String, bool, Option<String>), usize> = HashMap::new();
    let mut kept: Vec<String> = Vec::with_capacity(targets.len());
    let mut merged = Vec::new();
    for raw in targets {
        let (normalized, has_ssh_scheme, sni) = normalize_network_target(raw, force_ssh);
        let normalized = normalized.to_ascii_lowercase();
        // Same rule as the scanner: an `ssh://` scheme, `--ssh`, or port 22 means SSH, which has no SNI.
        let is_ssh = has_ssh_scheme || force_ssh || normalized.ends_with(":22");
        let sni = if is_ssh {
            None
        } else {
            sni.map(|h| h.to_ascii_lowercase())
        };
        let key = (normalized, is_ssh, sni);
        match seen.get(&key) {
            Some(&idx) => merged.push((raw.clone(), kept[idx].clone())),
            None => {
                seen.insert(key, kept.len());
                kept.push(raw.clone());
            }
        }
    }
    (kept, merged)
}

struct ProgressReporter {
    emit: bool,
    total: usize,
    step: usize,
    started: Instant,
}

impl ProgressReporter {
    fn new(quiet: bool, total: usize) -> Self {
        Self {
            emit: !quiet && total > 1,
            total,
            step: (total / 4).clamp(8, 32),
            started: Instant::now(),
        }
    }

    fn report(&self, done: usize) {
        if self.emit && (done.is_multiple_of(self.step) || done == self.total) {
            eprintln!(
                "[popspqc] Progress: {done}/{} targets complete ({:.1}s)",
                self.total,
                self.started.elapsed().as_secs_f64()
            );
        }
    }
}

enum ProbeAcquire<'a> {
    Ready(ProbeSlot, ConnectionPermit, IpLease<'a>),
    TargetBudgetExhausted,
    PerIpBudgetExhausted(String),
}

/// Acquires a per-target [`ProbeSlot`] together with a paced [`ConnectionPermit`] and [`IpLease`].
///
/// Order of checks avoids any TOCTOU race under `--concurrency > 1`:
/// 1. Check `budget.issued() >= budget.mode().max_connections()` before touching `pacer`, so an
///    exhausted target never consumes a job-wide per-IP slot.
/// 2. Acquire `(permit, ip_lease)` from `pacer` *before* calling `budget.take_slot()`, so if
///    another worker takes the last per-IP slot concurrently, `budget.issued()` is not overcounted.
fn acquire_probe_slot<'a>(
    budget: &mut TargetBudget,
    pacer: &'a SharedPacer,
    ip: IpAddr,
) -> ProbeAcquire<'a> {
    if budget.issued() >= budget.mode().max_connections() {
        return ProbeAcquire::TargetBudgetExhausted;
    }
    let Some((permit, ip_lease)) = pacer.acquire_for_ip(ip) else {
        return ProbeAcquire::PerIpBudgetExhausted(per_ip_budget_exhausted_note(ip, pacer.cap()));
    };
    let Some(slot) = budget.take_slot() else {
        return ProbeAcquire::TargetBudgetExhausted;
    };
    ProbeAcquire::Ready(slot, permit, ip_lease)
}

pub fn execute_scan(config: &ScanJobConfig) -> Result<ScanReport, popspqc_rules::RulesError> {
    let rules = RulesEngine::load_embedded()?;
    let ip_policy = if config.allow_loopback {
        IpPolicy::AllowEnterprisePrivateAndLoopback
    } else if config.allow_private {
        IpPolicy::AllowEnterprisePrivate
    } else {
        IpPolicy::PublicOnly
    };
    let (targets, merged) = merge_duplicate_targets(&config.targets, config.probe_ssh);
    if !config.quiet {
        for (dup, kept) in &merged {
            eprintln!("[popspqc] Duplicate target {dup:?} is the same endpoint as {kept:?}; scanning it once.");
        }
    }
    let pacer = SharedPacer::new(
        config.max_rps,
        Instant::now(),
        config.max_connections_per_ip.map(|n| n.max(1)),
    );
    let timeout = Duration::from_millis(config.timeout_ms.clamp(100, 30_000));
    let worker_count = config.concurrency.clamp(1, 32).min(targets.len().max(1));

    let mut target_outcomes = Vec::with_capacity(targets.len());
    let mut findings = Vec::new();

    let worker_cfg = NetworkWorkerConfig {
        mode: config.mode,
        ip_policy,
        force_ssh: config.probe_ssh,
        timeout,
        max_handshake_bytes: MAX_HANDSHAKE_BYTES,
        pacer: &pacer,
        rules: &rules,
    };

    let total_targets = targets.len();
    let progress = ProgressReporter::new(config.quiet, total_targets);

    if progress.emit {
        eprintln!(
            "[popspqc] Scanning {total_targets} network targets (mode={:?}, concurrency={worker_count}, max_rps={})...",
            config.mode,
            config.max_rps.clamp(1, 100)
        );
    }

    if total_targets <= 1 || worker_count == 1 {
        for (i, raw_target) in targets.iter().enumerate() {
            let (outcome, target_findings) = scan_single_network_target(raw_target, &worker_cfg);
            target_outcomes.push(outcome);
            findings.extend(target_findings);
            progress.report(i + 1);
        }
    } else {
        // Bounded std::thread::scope worker pool preserving exact input target ordering
        type WorkerSlot = Option<(TargetScanOutcome, Vec<Finding>)>;
        let next_idx = AtomicUsize::new(0);
        let completed_count = AtomicUsize::new(0);
        let slots: Mutex<Vec<WorkerSlot>> = Mutex::new(vec![None; total_targets]);

        thread::scope(|s| {
            for _ in 0..worker_count {
                s.spawn(|| loop {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    if idx >= total_targets {
                        break;
                    }
                    let res = scan_single_network_target(&targets[idx], &worker_cfg);
                    let mut guard = slots.lock().unwrap_or_else(|e| e.into_inner());
                    guard[idx] = Some(res);
                    drop(guard);

                    let done = completed_count.fetch_add(1, Ordering::Relaxed) + 1;
                    progress.report(done);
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
    let mut local_oversized_count = 0usize;
    let mut local_walk_limit_reached = false;

    for path in &config.local_paths {
        let batch = scan_local_path_detailed(path);
        for item in &batch.discoveries {
            findings.extend(rules.evaluate_public_key_with_line(
                &item.path,
                item.line,
                &item.key_info,
            ));
        }
        local_discoveries.extend(batch.discoveries);
        local_permission_denied_count += batch.permission_denied_count;
        local_oversized_count += batch.oversized_file_count;
        local_walk_limit_reached |= batch.walk_limit_reached;
        for sk in batch.skipped {
            if local_skipped.len() < MAX_RECORDED_SKIPPED_FILES {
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
        local_oversized_count,
        local_walk_limit_reached,
        findings,
    })
}

fn scan_single_network_target(
    raw_target: &str,
    cfg: &NetworkWorkerConfig<'_>,
) -> (TargetScanOutcome, Vec<Finding>) {
    let (normalized, has_ssh_scheme, sni_host) =
        normalize_network_target(raw_target, cfg.force_ssh);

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
                    max_connection_budget: cfg.mode.max_connections(),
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
                max_connection_budget: cfg.mode.max_connections(),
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
        mode: cfg.mode,
        ip_policy: cfg.ip_policy,
        force_ssh: cfg.force_ssh || has_ssh_scheme,
        timeout: cfg.timeout,
        max_handshake_bytes: cfg.max_handshake_bytes,
    };
    let mut target_findings = Vec::new();
    let outcome = scan_target_with_pacer(&req, cfg.pacer, cfg.rules, &mut target_findings);
    (outcome, target_findings)
}

/// Public single-threaded entry point accepting structured [`TargetScanRequest`] and [`ScanRuntime`].
pub fn scan_resolved_target_candidates(
    req: &TargetScanRequest<'_>,
    runtime: &mut ScanRuntime<'_>,
) -> TargetScanOutcome {
    let rps = runtime.limiter.max_rps() as u32;
    let moved_limiter = core::mem::replace(runtime.limiter, RateLimiter::new(rps));
    let pacer = SharedPacer::with_limiter(moved_limiter, runtime.epoch, None);
    let out = scan_target_with_pacer(req, &pacer, runtime.rules, runtime.findings);
    *runtime.limiter = pacer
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
        let reason = last_blocked
            .and_then(|a| blocked_reason(a.ip(), req.ip_policy))
            .unwrap_or("not allowed by the IP policy");
        return TargetScanOutcome {
            target: req.raw_target.to_string(),
            resolved_ip: Some(blocked_ip.clone()),
            answered_addr: None,
            connections_used: 0,
            max_connection_budget: budget.mode().max_connections(),
            tls_probes: Vec::new(),
            ssh_probe: None,
            skipped_or_error: Some(format!(
                "Blocked by provable IP safety policy ({blocked_ip}): {reason}"
            )),
        };
    }

    let is_ssh = safe_candidates[0].as_socket_addr().port() == 22 || req.force_ssh;
    let mut tls_probes = Vec::new();
    let mut ssh_probe = None;
    let mut skipped_or_error = None;
    let mut answered_safe_addr: Option<SafeSocketAddr> = None;
    let mut connect_timeouts: u8 = 0;
    let mut server_silent = false;

    if is_ssh {
        let payload = build_ssh_probe_payload();
        for &cand in &safe_candidates {
            if connect_timeouts >= MAX_CONNECT_TIMEOUT_ATTEMPTS_PER_TARGET {
                break;
            }
            let ip = cand.as_socket_addr().ip();
            let (slot, permit, _ip_lease) = match acquire_probe_slot(&mut budget, pacer, ip) {
                ProbeAcquire::Ready(slot, permit, lease) => (slot, permit, lease),
                ProbeAcquire::TargetBudgetExhausted => break,
                ProbeAcquire::PerIpBudgetExhausted(note) => {
                    skipped_or_error = Some(note);
                    break;
                }
            };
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
            let ip = cand.as_socket_addr().ip();
            let (slot, permit, _ip_lease) = match acquire_probe_slot(&mut budget, pacer, ip) {
                ProbeAcquire::Ready(slot, permit, lease) => (slot, permit, lease),
                ProbeAcquire::TargetBudgetExhausted => break,
                ProbeAcquire::PerIpBudgetExhausted(note) => {
                    skipped_or_error = Some(note);
                    break;
                }
            };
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
                    match primary_probe.parse_server_records_with_hrr(
                        &exch.records,
                        exch.hrr_client_hello2_record.as_deref(),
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
                Err(e) if e.is_silent_server() => {
                    // Accepted but silent: retries and follow-up probes would each wait out the
                    // same timeout, so stop here instead of spending the whole budget.
                    answered_safe_addr = Some(cand);
                    server_silent = true;
                    skipped_or_error = Some(e.to_string());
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

    if server_silent {
        return TargetScanOutcome {
            target: req.raw_target.to_string(),
            resolved_ip: Some(reachable_addr.as_socket_addr().ip().to_string()),
            answered_addr: Some(reachable_addr.as_socket_addr().to_string()),
            connections_used: budget.issued(),
            max_connection_budget: budget.mode().max_connections(),
            tls_probes,
            ssh_probe,
            skipped_or_error,
        };
    }

    if req.mode == ScanMode::Audit {
        let static_rsa_group = &EXTENSIVE_PROBE_CATALOG[0];
        if let Ok(prepared) =
            PreparedTlsProbe::new_cipher_group_probe(static_rsa_group, req.sni_host)
        {
            if let ProbeAcquire::Ready(slot, permit, ip_lease) =
                acquire_probe_slot(&mut budget, pacer, reachable_addr.as_socket_addr().ip())
            {
                let res = exchange_tls_probe_bounded(
                    reachable_addr,
                    permit,
                    slot,
                    &prepared,
                    req.timeout,
                    req.max_handshake_bytes,
                );
                drop(ip_lease);
                if let Ok(exch) = res {
                    if let Ok(summary) = prepared.parse_server_records_with_hrr(
                        &exch.records,
                        exch.hrr_client_hello2_record.as_deref(),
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
            let Ok(prepared) = PreparedTlsProbe::new_cipher_group_probe(group, req.sni_host) else {
                continue;
            };
            let ProbeAcquire::Ready(slot, permit, _ip_lease) =
                acquire_probe_slot(&mut budget, pacer, reachable_addr.as_socket_addr().ip())
            else {
                break;
            };
            match exchange_tls_probe_bounded(
                reachable_addr,
                permit,
                slot,
                &prepared,
                req.timeout,
                req.max_handshake_bytes,
            ) {
                Ok(exch) => {
                    if let Ok(summary) = prepared.parse_server_records_with_hrr(
                        &exch.records,
                        exch.hrr_client_hello2_record.as_deref(),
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

/// Normalizes user-supplied network target strings (`host`, `host:port`, `ssh://host[:port]`,
/// `tls://host[:port]`, bare IPv6 `2606:4700:4700::1111`, portless bracketed `[2606:4700:4700::1111]`,
/// or `[ipv6]:port`) into a valid `ToSocketAddrs` string, SSH scheme flag, and optional SNI hostname.
pub fn normalize_network_target(
    raw_target: &str,
    force_ssh: bool,
) -> (String, bool, Option<String>) {
    let trimmed = raw_target.trim().trim_end_matches('/');
    let (stripped, has_ssh_scheme) = if let Some(rest) = trimmed.strip_prefix("ssh://") {
        (rest, true)
    } else if let Some(rest) = trimmed.strip_prefix("tls://") {
        (rest, false)
    } else {
        (trimmed, false)
    };

    let default_port = if has_ssh_scheme || force_ssh { 22 } else { 443 };

    if stripped.parse::<Ipv6Addr>().is_ok() {
        return (format!("[{stripped}]:{default_port}"), has_ssh_scheme, None);
    }

    if stripped.starts_with('[') {
        let normalized = if stripped.ends_with(']') {
            format!("{stripped}:{default_port}")
        } else {
            stripped.to_string()
        };
        return (normalized, has_ssh_scheme, None);
    }

    let normalized = if stripped.contains(':') {
        stripped.to_string()
    } else {
        format!("{stripped}:{default_port}")
    };
    let sni_host = extract_sni_hostname(&normalized);
    (normalized, has_ssh_scheme, sni_host)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_bare_and_bracketed_ipv6_and_ssh_targets() {
        assert_eq!(
            normalize_network_target("2606:4700:4700::1111", false),
            ("[2606:4700:4700::1111]:443".to_string(), false, None)
        );
        assert_eq!(
            normalize_network_target("2606:4700:4700::1111", true),
            ("[2606:4700:4700::1111]:22".to_string(), false, None)
        );
        assert_eq!(
            normalize_network_target("ssh://3fff:0abc::2", false),
            ("[3fff:0abc::2]:22".to_string(), true, None)
        );
        assert_eq!(
            normalize_network_target("[2606:4700:4700::1111]", false),
            ("[2606:4700:4700::1111]:443".to_string(), false, None)
        );
        assert_eq!(
            normalize_network_target("ssh://[2606:4700:90::1]", false),
            ("[2606:4700:90::1]:22".to_string(), true, None)
        );
        assert_eq!(
            normalize_network_target("[2606:4700:4700::1111]:8443", false),
            ("[2606:4700:4700::1111]:8443".to_string(), false, None)
        );
        assert_eq!(
            normalize_network_target("git.example.com", true),
            (
                "git.example.com:22".to_string(),
                false,
                Some("git.example.com".to_string())
            )
        );
        assert_eq!(
            normalize_network_target("tls://ipv6.google.com", false),
            (
                "ipv6.google.com:443".to_string(),
                false,
                Some("ipv6.google.com".to_string())
            )
        );
    }

    #[test]
    fn acquire_probe_slot_never_overcounts_target_budget_when_per_ip_cap_is_hit() {
        let pacer = SharedPacer::new(100, Instant::now(), Some(1));
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let mut budget = TargetBudget::new(ScanMode::Audit);

        // First slot succeeds and consumes both 1 per-IP connection and 1 target budget slot.
        let first = acquire_probe_slot(&mut budget, &pacer, ip);
        assert!(matches!(first, ProbeAcquire::Ready(_, _, _)));
        drop(first);
        assert_eq!(budget.issued(), 1);

        // Second attempt hits the job-wide per-IP cap (1) and MUST NOT increment budget.issued().
        let second = acquire_probe_slot(&mut budget, &pacer, ip);
        assert!(matches!(second, ProbeAcquire::PerIpBudgetExhausted(_)));
        assert_eq!(budget.issued(), 1);

        // An already-exhausted Fast target budget MUST NOT consume a per-IP slot on another IP.
        let ip2: IpAddr = "10.0.0.2".parse().unwrap();
        let mut fast_budget = TargetBudget::new(ScanMode::Fast);
        let fast_first = acquire_probe_slot(&mut fast_budget, &pacer, ip2);
        assert!(matches!(fast_first, ProbeAcquire::Ready(_, _, _)));
        drop(fast_first);
        let fast_second = acquire_probe_slot(&mut fast_budget, &pacer, ip2);
        assert!(matches!(fast_second, ProbeAcquire::TargetBudgetExhausted));
        assert_eq!(fast_budget.issued(), 1);
    }
}
