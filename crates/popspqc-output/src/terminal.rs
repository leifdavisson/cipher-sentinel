// Copyright (C) 2026 PopsPQC Contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::fmt::Write;

use popspqc_scanner::engine::ScanReport;

/// Renders the plain-text report for a terminal.
///
/// Much of the text comes from the scanned servers or files (SSH banners, certificate subjects,
/// SAN entries, file names). Before the report is returned, every control character except
/// newline and tab, and every bidirectional-override character, is replaced with a visible
/// escape (for example `\x1b`), so a hostile server cannot send terminal escape sequences
/// (retitle the window, clear the screen, rewrite earlier lines, or OSC 52 clipboard writes).
pub fn render_terminal_report(report: &ScanReport) -> String {
    neutralize_terminal_controls(&render_terminal_report_raw(report))
}

/// Replaces C0/C1 control characters (except `\n` and `\t`), `DEL`, and Unicode bidi
/// embedding/override/isolate characters with visible `\xNN` / `\u{NNNN}` escapes.
pub fn neutralize_terminal_controls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\n' | '\t' => out.push(ch),
            '\u{00}'..='\u{1f}' | '\u{7f}' => {
                let _ = write!(out, "\\x{:02x}", u32::from(ch));
            }
            '\u{80}'..='\u{9f}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}' => {
                let _ = write!(out, "\\u{{{:04x}}}", u32::from(ch));
            }
            _ => out.push(ch),
        }
    }
    out
}

fn render_terminal_report_raw(report: &ScanReport) -> String {
    let mut out = String::with_capacity(4096);
    let _ = writeln!(
        out,
        "=== PopsPQC Inventory & Post-Quantum Readiness Report ==="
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
                let pqc_label = match p.pqc_kex_mode {
                    popspqc_core::cipher_catalog::PqcKexMode::Hybrid => "YES (Hybrid)",
                    popspqc_core::cipher_catalog::PqcKexMode::PurePqc => "YES (Pure PQC)",
                    popspqc_core::cipher_catalog::PqcKexMode::None => {
                        if p.is_pqc_ready() {
                            "YES"
                        } else {
                            "NO"
                        }
                    }
                };
                let _ = writeln!(
                    out,
                    "  [TLS] {} -> {} | Cipher: {} ({:?}) | Group: {} | PQC KEX: {}",
                    p.probe_label,
                    p.negotiated_version,
                    p.cipher.iana_name,
                    p.cipher.posture,
                    p.negotiated_group.as_deref().unwrap_or("n/a"),
                    pqc_label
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
    use popspqc_scanner::engine::TargetScanOutcome;

    fn report_with(outcomes: Vec<TargetScanOutcome>) -> ScanReport {
        ScanReport {
            scanned_at: Utc::now(),
            mode: "fast".to_string(),
            target_outcomes: outcomes,
            local_discoveries: Vec::new(),
            local_skipped: Vec::new(),
            local_permission_denied_count: 0,
            local_oversized_count: 0,
            local_walk_limit_reached: false,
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

#[cfg(test)]
mod escape_tests {
    use super::*;
    use chrono::Utc;
    use popspqc_core::ssh_prober::SshProbeSummary;
    use popspqc_scanner::engine::TargetScanOutcome;

    #[test]
    fn server_supplied_escape_sequences_are_shown_not_executed() {
        let hostile_banner =
            "SSH-2.0-x\u{1b}]0;owned\u{07}\u{1b}[2J\rfake\u{9b}31m\u{202e}txt.exe\u{7f}";
        let report = ScanReport {
            scanned_at: Utc::now(),
            mode: "fast".to_string(),
            target_outcomes: vec![TargetScanOutcome {
                target: "ssh://10.0.0.7:22".to_string(),
                resolved_ip: Some("10.0.0.7".to_string()),
                answered_addr: Some("10.0.0.7:22".to_string()),
                connections_used: 1,
                max_connection_budget: 10,
                tls_probes: Vec::new(),
                ssh_probe: Some(SshProbeSummary {
                    server_banner: hostile_banner.to_string(),
                    supports_mlkem768x25519: false,
                    supports_sntrup761x25519: false,
                    supports_ed25519_hostkey: true,
                    offers_legacy_ssh_rsa: false,
                    offers_legacy_dsa_or_sha1_kex: false,
                    kex_algorithms: Vec::new(),
                    host_key_algorithms: Vec::new(),
                }),
                skipped_or_error: None,
            }],
            local_discoveries: Vec::new(),
            local_skipped: Vec::new(),
            local_permission_denied_count: 0,
            local_oversized_count: 0,
            local_walk_limit_reached: false,
            findings: Vec::new(),
        };

        let text = render_terminal_report(&report);
        for bad in ['\u{1b}', '\u{07}', '\r', '\u{9b}', '\u{202e}', '\u{7f}'] {
            assert!(!text.contains(bad), "raw {bad:?} reached the terminal");
        }
        assert!(text.contains(
            "SSH-2.0-x\\x1b]0;owned\\x07\\x1b[2J\\x0dfake\\u{009b}31m\\u{202e}txt.exe\\x7f"
        ));
        // Layout characters survive.
        assert!(text.contains('\n'));
        assert_eq!(neutralize_terminal_controls("a\tb\nc"), "a\tb\nc");
    }

    #[test]
    fn cert_subjects_findings_and_local_paths_also_neutralize_controls() {
        use popspqc_core::cert_inspector::{KeyContextKind, PublicKeyInventory};
        use popspqc_core::cipher_catalog::lookup_cipher;
        use popspqc_core::tls_prober::{CertCollectionStatus, TlsProbeSummary};
        use popspqc_scanner::local_fs::{LocalAssetDiscovery, LocalAssetKind};

        let hostile_cn = "CN=bad\u{1b}]52;c;ZWNobw==\u{07}\u{2066}fake";
        let report = ScanReport {
            scanned_at: Utc::now(),
            mode: "fast".to_string(),
            target_outcomes: vec![TargetScanOutcome {
                target: "10.0.0.8:443".to_string(),
                resolved_ip: Some("10.0.0.8".to_string()),
                answered_addr: Some("10.0.0.8:443".to_string()),
                connections_used: 1,
                max_connection_budget: 1,
                tls_probes: vec![TlsProbeSummary {
                    probe_label: "Primary".to_string(),
                    negotiated_version_code: 0x0304,
                    negotiated_version: "TLS 1.3".to_string(),
                    cipher: lookup_cipher(0x1301),
                    negotiated_group: Some("X25519".to_string()),
                    negotiated_group_code: Some(0x001D),
                    dhe_prime_bits: None,
                    expected_sni: None,
                    is_pqc_hybrid_kex: false,
                    pqc_kex_mode: popspqc_core::cipher_catalog::PqcKexMode::None,
                    cert_status: CertCollectionStatus::Complete,
                    certificates: vec![PublicKeyInventory {
                        algorithm: "RSA".to_string(),
                        key_size_bits: Some(2048),
                        context_kind: KeyContextKind::X509Certificate,
                        subject: Some(hostile_cn.to_string()),
                        ..Default::default()
                    }],
                    tls13_cert_stub_note: None,
                }],
                ssh_probe: None,
                skipped_or_error: None,
            }],
            local_discoveries: vec![LocalAssetDiscovery {
                path: "/tmp/evil\u{1b}[31m.pem".to_string(),
                line: None,
                asset_kind: LocalAssetKind::X509Certificate,
                key_info: PublicKeyInventory {
                    algorithm: "Ed25519".to_string(),
                    key_size_bits: Some(256),
                    subject: Some(hostile_cn.to_string()),
                    ..Default::default()
                },
            }],
            local_skipped: Vec::new(),
            local_permission_denied_count: 0,
            local_oversized_count: 0,
            local_walk_limit_reached: false,
            findings: Vec::new(),
        };

        let text = render_terminal_report(&report);
        for bad in ['\u{1b}', '\u{07}', '\u{2066}'] {
            assert!(!text.contains(bad), "raw {bad:?} reached terminal output");
        }
        assert!(text.contains("\\x1b]52;c;ZWNobw==\\x07\\u{2066}fake"));
        assert!(text.contains("/tmp/evil\\x1b[31m.pem"));
    }
}
