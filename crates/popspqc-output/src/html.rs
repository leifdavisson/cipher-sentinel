// Copyright (C) 2026 PopsPQC Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//! Zero-dependency, single-file offline HTML report writer (`--format html`).
//!
//! Security Invariants:
//! - Enforces `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'` so opening
//!   a report in a browser makes zero external network requests and blocks script execution.
//! - HTML-escapes every untrusted string (X.509 subjects/SANs, SSH banners, target names, paths).

use std::fmt::Write;

use popspqc_rules::Severity;
use popspqc_scanner::engine::ScanReport;

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

const fn severity_badge_class(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "sev-critical",
        Severity::High => "sev-high",
        Severity::Medium => "sev-medium",
        Severity::Low => "sev-low",
        Severity::Info => "sev-info",
    }
}

pub fn render_html_report(report: &ScanReport) -> String {
    let mut out = String::with_capacity(16_384);

    let total_targets = report.target_outcomes.len();
    let pqc_ready_targets = report
        .target_outcomes
        .iter()
        .filter(|t| {
            t.tls_probes.iter().any(|p| p.is_pqc_ready())
                || t.ssh_probe
                    .as_ref()
                    .is_some_and(|s| s.supports_mlkem768x25519 || s.supports_sntrup761x25519)
        })
        .count();
    let crit_count = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .count();
    let high_count = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::High)
        .count();

    let _ = writeln!(out, "<!DOCTYPE html>");
    let _ = writeln!(out, "<html lang=\"en\">");
    let _ = writeln!(out, "<head>");
    let _ = writeln!(out, "  <meta charset=\"utf-8\">");
    let _ = writeln!(
        out,
        "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
    );
    let _ = writeln!(
        out,
        "  <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline';\">"
    );
    let _ = writeln!(
        out,
        "  <title>PopsPQC Report — {}</title>",
        escape_html(&report.scanned_at.to_rfc3339())
    );
    let _ = writeln!(
        out,
        "  <style>
    :root {{
      color-scheme: light dark;
      --bg: #f8fafc; --card: #ffffff; --text: #0f172a; --muted: #475569;
      --border: #cbd5e1; --code-bg: #f1f5f9;
      --crit: #b91c1c; --high: #c2410c; --med: #b45309; --low: #1d4ed8; --info: #334155; --ok: #15803d;
    }}
    @media (prefers-color-scheme: dark) {{
      :root {{
        --bg: #0f172a; --card: #1e293b; --text: #f1f5f9; --muted: #94a3b8;
        --border: #334155; --code-bg: #0b1120;
        --crit: #ef4444; --high: #f97316; --med: #f59e0b; --low: #60a5fa; --info: #94a3b8; --ok: #22c55e;
      }}
    }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; padding: 2rem; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }}
    .wrap {{ max-width: 1180px; margin: 0 auto; }}
    header {{ margin-bottom: 1.5rem; padding-bottom: 1rem; border-bottom: 1px solid var(--border); }}
    h1 {{ margin: 0 0 0.25rem 0; font-size: 1.5rem; }}
    h2 {{ margin: 2rem 0 0.75rem 0; font-size: 1.15rem; }}
    .meta {{ color: var(--muted); font-size: 0.9rem; }}
    .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 1rem; margin: 1.25rem 0; }}
    .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 1rem 1.25rem; }}
    .kpi-val {{ font-size: 1.6rem; font-weight: 700; margin-top: 0.25rem; }}
    table {{ width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--border); border-radius: 8px; overflow: hidden; font-size: 0.9rem; }}
    th, td {{ text-align: left; padding: 0.65rem 0.85rem; border-bottom: 1px solid var(--border); vertical-align: top; }}
    th {{ font-weight: 600; color: var(--muted); }}
    .badge {{ display: inline-block; padding: 0.12rem 0.5rem; border-radius: 999px; font-size: 0.75rem; font-weight: 700; color: #fff; }}
    .sev-critical {{ background: var(--crit); }}
    .sev-high {{ background: var(--high); }}
    .sev-medium {{ background: var(--med); }}
    .sev-low {{ background: var(--low); }}
    .sev-info {{ background: var(--info); }}
    .sev-ok {{ background: var(--ok); }}
    .finding {{ margin-bottom: 0.85rem; }}
    .finding-hdr {{ display: flex; flex-wrap: wrap; gap: 0.5rem; align-items: baseline; margin-bottom: 0.4rem; }}
    pre, code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.84rem; }}
    pre {{ background: var(--code-bg); padding: 0.65rem; border-radius: 6px; overflow-x: auto; margin: 0.35rem 0; border: 1px solid var(--border); }}
    details {{ margin-top: 0.5rem; }}
    summary {{ cursor: pointer; font-weight: 600; font-size: 0.88rem; color: var(--muted); }}
    footer {{ margin-top: 2.5rem; padding-top: 1rem; border-top: 1px solid var(--border); color: var(--muted); font-size: 0.82rem; }}
  </style>"
    );
    let _ = writeln!(out, "</head>");
    let _ = writeln!(out, "<body><div class=\"wrap\">");

    let _ = writeln!(out, "  <header>");
    let _ = writeln!(
        out,
        "    <h1>PopsPQC Cryptographic &amp; Post-Quantum Inventory Report</h1>"
    );
    let _ = writeln!(
        out,
        "    <div class=\"meta\">Scanned At: <code>{}</code> &middot; Mode: <code>{}</code> &middot; Engine: <code>popspqc v{}</code></div>",
        escape_html(&report.scanned_at.to_rfc3339()),
        escape_html(&report.mode),
        escape_html(env!("CARGO_PKG_VERSION"))
    );
    let _ = writeln!(out, "  </header>");

    let _ = writeln!(out, "  <section class=\"kpis\">");
    let _ = writeln!(
        out,
        "    <div class=\"card\"><div class=\"meta\">Network Targets</div><div class=\"kpi-val\">{total_targets}</div></div>"
    );
    let _ = writeln!(
        out,
        "    <div class=\"card\"><div class=\"meta\">PQC KEX Ready</div><div class=\"kpi-val\">{pqc_ready_targets} / {total_targets}</div></div>"
    );
    let _ = writeln!(
        out,
        "    <div class=\"card\"><div class=\"meta\">Local Crypto Assets</div><div class=\"kpi-val\">{}</div></div>",
        report.local_discoveries.len()
    );
    let _ = writeln!(
        out,
        "    <div class=\"card\"><div class=\"meta\">Findings (Crit / High / Total)</div><div class=\"kpi-val\">{crit_count} / {high_count} / {}</div></div>",
        report.findings.len()
    );
    let _ = writeln!(out, "  </section>");

    if !report.target_outcomes.is_empty() {
        let _ = writeln!(out, "  <h2>Network Endpoints</h2>");
        let _ = writeln!(out, "  <table><thead><tr><th>Target</th><th>Answered Address</th><th>Budget</th><th>Protocol &amp; Cipher Observations</th><th>PQC KEX</th></tr></thead><tbody>");
        for t in &report.target_outcomes {
            let ans = t
                .answered_addr
                .as_deref()
                .or(t.resolved_ip.as_deref())
                .unwrap_or("unresolved");
            let mut obs = String::new();
            if let Some(err) = &t.skipped_or_error {
                let _ = write!(obs, "<div><em>{}</em></div>", escape_html(err));
            }
            for p in &t.tls_probes {
                let grp = p.negotiated_group.as_deref().unwrap_or("n/a");
                let _ = write!(
                    obs,
                    "<div><strong>{}</strong>: <code>{}</code> / <code>{}</code> (group: <code>{}</code>)</div>",
                    escape_html(&p.negotiated_version),
                    escape_html(&p.cipher.iana_name),
                    escape_html(&format!("{:?}", p.cipher.posture)),
                    escape_html(grp)
                );
                for c in &p.certificates {
                    let bits = c
                        .key_size_bits
                        .map(|b| b.to_string())
                        .unwrap_or_else(|| "unknown".to_string());
                    let _ = write!(
                        obs,
                        "<div class=\"meta\">&hookrightarrow; [{:?}] {}-{bits} &middot; {}</div>",
                        c.chain_role,
                        escape_html(&c.algorithm),
                        escape_html(c.subject.as_deref().unwrap_or("n/a"))
                    );
                }
            }
            if let Some(ssh) = &t.ssh_probe {
                let _ = write!(
                    obs,
                    "<div><strong>SSH</strong>: <code>{}</code> (ed25519={}, legacy_ssh_rsa={})</div>",
                    escape_html(&ssh.server_banner),
                    ssh.supports_ed25519_hostkey,
                    ssh.offers_legacy_ssh_rsa
                );
            }
            let has_hybrid = t
                .tls_probes
                .iter()
                .any(|p| p.pqc_kex_mode == popspqc_core::cipher_catalog::PqcKexMode::Hybrid)
                || t.ssh_probe
                    .as_ref()
                    .is_some_and(|s| s.supports_mlkem768x25519 || s.supports_sntrup761x25519);
            let has_pure_pqc = t
                .tls_probes
                .iter()
                .any(|p| p.pqc_kex_mode == popspqc_core::cipher_catalog::PqcKexMode::PurePqc);
            let is_pqc = t.tls_probes.iter().any(|p| p.is_pqc_ready());
            let pqc_badge = if has_hybrid {
                "<span class=\"badge sev-ok\">YES (Hybrid)</span>"
            } else if has_pure_pqc {
                "<span class=\"badge sev-ok\">YES (Pure)</span>"
            } else if is_pqc {
                "<span class=\"badge sev-ok\">YES</span>"
            } else {
                "<span class=\"badge sev-medium\">NO</span>"
            };
            let _ = writeln!(
                out,
                "    <tr><td><code>{}</code></td><td><code>{}</code></td><td>{}/{}</td><td>{}</td><td>{pqc_badge}</td></tr>",
                escape_html(&t.target),
                escape_html(ans),
                t.connections_used,
                t.max_connection_budget,
                obs
            );
        }
        let _ = writeln!(out, "  </tbody></table>");
    }

    if !report.local_discoveries.is_empty() {
        let _ = writeln!(out, "  <h2>Local Cryptographic Assets</h2>");
        let _ = writeln!(
            out,
            "  <table><thead><tr><th>Kind</th><th>Location</th><th>Algorithm &amp; Size</th><th>Details</th></tr></thead><tbody>"
        );
        for d in &report.local_discoveries {
            let loc = match d.line {
                Some(ln) => format!("{}:{ln}", d.path),
                None => d.path.clone(),
            };
            let bits = d
                .key_info
                .key_size_bits
                .map(|b| format!("{b} bits"))
                .unwrap_or_else(|| "unknown".to_string());
            let detail = d
                .key_info
                .parse_note
                .as_deref()
                .or(d.key_info.subject.as_deref())
                .unwrap_or("n/a");
            let _ = writeln!(
                out,
                "    <tr><td><code>{}</code></td><td><code>{}</code></td><td>{} ({})</td><td>{}</td></tr>",
                escape_html(d.asset_kind.as_str()),
                escape_html(&loc),
                escape_html(&d.key_info.algorithm),
                escape_html(&bits),
                escape_html(detail)
            );
        }
        let _ = writeln!(out, "  </tbody></table>");
    }

    let _ = writeln!(
        out,
        "  <h2>Findings &amp; Remediation ({})</h2>",
        report.findings.len()
    );
    let unscanned = report.unscanned_target_count();
    let total_targets = report.target_outcomes.len();
    if unscanned > 0 {
        let what = if report.findings.is_empty() {
            "No findings, but this is not a clean result."
        } else {
            "Their findings are missing."
        };
        let _ = writeln!(
            out,
            "  <div class=\"card\"><strong>{unscanned} of {total_targets} network target(s) could not be scanned.</strong> {what}</div>"
        );
    } else if report.findings.is_empty() {
        let _ = writeln!(
            out,
            "  <div class=\"card\">No cryptographic policy findings detected.</div>"
        );
    }
    if !report.findings.is_empty() {
        for f in &report.findings {
            let loc = match f.line {
                Some(ln) => format!("{}:{ln}", f.location),
                None => f.location.clone(),
            };
            let _ = writeln!(out, "  <div class=\"card finding\">");
            let _ = writeln!(
                out,
                "    <div class=\"finding-hdr\"><span class=\"badge {}\">{}</span> <strong><code>{}</code></strong> &middot; <code>{}</code> &middot; <span class=\"meta\">{}</span></div>",
                severity_badge_class(f.severity),
                f.severity,
                escape_html(&f.finding_id),
                escape_html(&loc),
                escape_html(&f.asset_name)
            );
            let _ = writeln!(out, "    <div>{}</div>", escape_html(&f.summary));
            if !f.compliance.is_empty() || !f.breadcrumbs.is_empty() {
                let _ = writeln!(
                    out,
                    "    <details><summary>Compliance Citations &amp; Remediation Commands</summary>"
                );
                for c in &f.compliance {
                    let _ = writeln!(
                        out,
                        "      <div class=\"meta\">&bull; <strong>{}</strong>: {} (Deadline: {}, {})</div>",
                        escape_html(&c.framework),
                        escape_html(&c.status),
                        escape_html(&c.deadline),
                        escape_html(&c.citation)
                    );
                }
                for step in &f.breadcrumbs {
                    let _ = writeln!(
                        out,
                        "      <div><strong>Step {} [{}]:</strong> {}</div><pre>{}</pre>",
                        step.order,
                        escape_html(&step.os),
                        escape_html(&step.action),
                        escape_html(&step.command)
                    );
                }
                let _ = writeln!(out, "    </details>");
            }
            let _ = writeln!(out, "  </div>");
        }
    }

    let _ = writeln!(
        out,
        "  <footer>Generated offline by <strong>PopsPQC</strong> (<code>popspqc v{}</code>) &middot; Licensed under GNU AGPLv3 (<code>AGPL-3.0-only</code>)</footer>",
        escape_html(env!("CARGO_PKG_VERSION"))
    );
    let _ = writeln!(out, "</div></body></html>");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use popspqc_rules::Finding;

    #[test]
    fn html_report_enforces_strict_csp_and_escapes_untrusted_xss_inputs() {
        let report = ScanReport {
            scanned_at: Utc::now(),
            mode: "fast".to_string(),
            target_outcomes: Vec::new(),
            local_discoveries: Vec::new(),
            local_skipped: Vec::new(),
            local_permission_denied_count: 0,
            local_oversized_count: 0,
            local_walk_limit_reached: false,
            findings: vec![Finding {
                finding_id: "CERT-EXPIRED".to_string(),
                severity: Severity::High,
                location: "evil.example:443".to_string(),
                line: None,
                asset_name: "CN=<script>alert('xss')</script>".to_string(),
                primitive: "signature".to_string(),
                key_size_bits: Some(2048),
                nist_quantum_security_level: 0,
                classical_security_level: 0,
                summary: "Subject \"<img src=x onerror=alert(1)>\" expired".to_string(),
                compliance: Vec::new(),
                breadcrumbs: Vec::new(),
            }],
        };

        let html = render_html_report(&report);
        assert!(html.contains("default-src 'none'; style-src 'unsafe-inline';"));
        assert!(!html.contains("<script>"));
        assert!(!html.contains("<img src=x"));
        assert!(html.contains("&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;"));
    }

    #[test]
    fn html_report_does_not_call_an_unscanned_target_clean() {
        let report = ScanReport {
            scanned_at: Utc::now(),
            mode: "fast".to_string(),
            target_outcomes: vec![popspqc_scanner::engine::TargetScanOutcome {
                target: "10.0.0.9:443".to_string(),
                resolved_ip: None,
                answered_addr: None,
                connections_used: 1,
                max_connection_budget: 10,
                tls_probes: Vec::new(),
                ssh_probe: None,
                skipped_or_error: Some("connect timed out".to_string()),
            }],
            local_discoveries: Vec::new(),
            local_skipped: Vec::new(),
            local_permission_denied_count: 0,
            local_oversized_count: 0,
            local_walk_limit_reached: false,
            findings: Vec::new(),
        };
        let html = render_html_report(&report);
        assert!(!html.contains("No cryptographic policy findings detected."));
        assert!(html.contains("1 of 1 network target(s) could not be scanned."));
    }
}
