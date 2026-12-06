// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::fmt::Write;

use sentinel_scanner::engine::ScanReport;

pub fn render_terminal_report(report: &ScanReport) -> String {
    let mut out = String::with_capacity(4096);
    let _ = writeln!(
        out,
        "=== Cipher Sentinel Inventory & Post-Quantum Readiness Report ==="
    );
    let _ = writeln!(
        out,
        "Scanned At : {} | Mode: {}",
        report.scanned_at.to_rfc3339(),
        report.mode
    );
    let _ = writeln!(out);

    if !report.target_outcomes.is_empty() {
        let _ = writeln!(out, "--- Network Targets ---");
        for t in &report.target_outcomes {
            let addr_note = match (&t.answered_addr, &t.resolved_ip) {
                (Some(ans), _) => format!("Answered: {ans}"),
                (None, Some(res)) => format!("Answered: none, Resolved: {res}"),
                (None, None) => "Answered: none (unresolved)".to_string(),
            };
            let _ = writeln!(
                out,
                "* Target: {} ({addr_note}) | Connections Used: {}/{}",
                t.target, t.connections_used, t.max_connection_budget
            );
            if let Some(err) = &t.skipped_or_error {
                let _ = writeln!(out, "  Status: {err}");
            }
            for p in &t.tls_probes {
                let _ = writeln!(
                    out,
                    "  [TLS] {} -> {} | Cipher: {} ({:?}) | Group: {} | PQC Hybrid: {}",
                    p.probe_label,
                    p.negotiated_version,
                    p.cipher.iana_name,
                    p.cipher.posture,
                    p.negotiated_group.as_deref().unwrap_or("n/a"),
                    if p.is_pqc_hybrid_kex { "YES" } else { "NO" }
                );
                for c in &p.certificates {
                    let bits_str = c
                        .key_size_bits
                        .map(|b| b.to_string())
                        .unwrap_or_else(|| "unknown".to_string());
                    let _ = writeln!(
                        out,
                        "        Cert: {}-{bits_str} | Sig: {} | Subject: {}",
                        c.algorithm,
                        c.signature_algorithm.as_deref().unwrap_or("unknown"),
                        c.subject.as_deref().unwrap_or("n/a")
                    );
                }
                if let Some(stub) = &p.tls13_cert_stub_note {
                    let _ = writeln!(out, "        Info: {stub}");
                }
            }
            if let Some(ssh) = &t.ssh_probe {
                let _ = writeln!(
                    out,
                    "  [SSH] Banner: {} | mlkem768x25519: {} | ssh-ed25519: {} | legacy ssh-rsa: {}",
                    ssh.server_banner,
                    ssh.supports_mlkem768x25519,
                    ssh.supports_ed25519_hostkey,
                    ssh.offers_legacy_ssh_rsa
                );
            }
        }
        let _ = writeln!(out);
    }

    if !report.local_discoveries.is_empty() {
        let _ = writeln!(
            out,
            "--- Local Cryptographic Assets ({}) ---",
            report.local_discoveries.len()
        );
        for d in &report.local_discoveries {
            let bits_str = d
                .key_info
                .key_size_bits
                .map(|b| b.to_string())
                .unwrap_or_else(|| "unknown".to_string());
            let loc_display = match d.line {
                Some(ln) => format!("{}:{ln}", d.path),
                None => d.path.clone(),
            };
            let _ = writeln!(
                out,
                "* [{}] {loc_display} -> {}-{bits_str} ({})",
                d.asset_kind,
                d.key_info.algorithm,
                d.key_info
                    .parse_note
                    .as_deref()
                    .or(d.key_info.subject.as_deref())
                    .unwrap_or("no label")
            );
        }
        let _ = writeln!(out);
    }

    if !report.local_skipped.is_empty() || report.local_permission_denied_count > 0 {
        let _ = writeln!(
            out,
            "--- Skipped Local Paths ({} recorded, {} permission denied) ---",
            report.local_skipped.len(),
            report.local_permission_denied_count
        );
        for sk in report.local_skipped.iter().take(10) {
            let _ = writeln!(out, "* [{:?}] {}", sk.reason, sk.path);
        }
        let _ = writeln!(out);
    }

    let _ = writeln!(
        out,
        "--- Findings & Remediation Breadcrumbs ({}) ---",
        report.findings.len()
    );
    let unscanned = report.unscanned_target_count();
    let total_targets = report.target_outcomes.len();
    if report.findings.is_empty() && unscanned > 0 {
        let _ = writeln!(
            out,
            "No findings, but {unscanned} of {total_targets} network target(s) could not be scanned (see Status above). This is not a clean result."
        );
    } else if report.findings.is_empty() {
        let _ = writeln!(out, "No cryptographic policy findings detected.");
    } else {
        if unscanned > 0 {
            let _ = writeln!(
                out,
                "Note: {unscanned} of {total_targets} network target(s) could not be scanned (see Status above); their findings are missing."
            );
            let _ = writeln!(out);
        }
        for (i, f) in report.findings.iter().enumerate() {
            let loc_display = match f.line {
                Some(ln) => format!("{}:{ln}", f.location),
                None => f.location.clone(),
            };
            let _ = writeln!(
                out,
                "{}. [{}] {} @ {loc_display} (Asset: {})",
                i + 1,
                f.severity,
                f.finding_id,
                f.asset_name
            );
            let _ = writeln!(out, "   Summary: {}", f.summary);
            for c in &f.compliance {
                let _ = writeln!(
                    out,
                    "   Compliance: {} -> {} (Deadline: {}, {})",
                    c.framework, c.status, c.deadline, c.citation
                );
            }
            for step in &f.breadcrumbs {
                let _ = writeln!(out, "   Step {} [{}]: {}", step.order, step.os, step.action);
                let _ = writeln!(out, "     $ {}", step.command);
            }
            let _ = writeln!(out);
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use sentinel_scanner::engine::TargetScanOutcome;

    fn report_with(outcomes: Vec<TargetScanOutcome>) -> ScanReport {
        ScanReport {
            scanned_at: Utc::now(),
            mode: "fast".to_string(),
            target_outcomes: outcomes,
            local_discoveries: Vec::new(),
            local_skipped: Vec::new(),
            local_permission_denied_count: 0,
            findings: Vec::new(),
        }
    }

    fn unreachable(target: &str) -> TargetScanOutcome {
        TargetScanOutcome {
            target: target.to_string(),
            resolved_ip: None,
            answered_addr: None,
            connections_used: 1,
            max_connection_budget: 10,
            tls_probes: Vec::new(),
            ssh_probe: None,
            skipped_or_error: Some("connect timed out".to_string()),
        }
    }

    #[test]
    fn unscanned_targets_are_never_reported_as_no_findings() {
        let report = report_with(vec![unreachable("10.0.0.9:443")]);
        assert!(report.nothing_was_scanned());
        let text = render_terminal_report(&report);
        assert!(!text.contains("No cryptographic policy findings detected."));
        assert!(text.contains("1 of 1 network target(s) could not be scanned"));
        assert!(text.contains("This is not a clean result."));
    }

    #[test]
    fn empty_report_without_failures_still_says_no_findings() {
        let report = report_with(Vec::new());
        assert!(!report.nothing_was_scanned());
        let text = render_terminal_report(&report);
        assert!(text.contains("No cryptographic policy findings detected."));
    }
}
