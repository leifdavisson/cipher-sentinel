// Copyright (C) 2026 PopsPQC Contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::fs;
use std::io::{self, Write};
use std::process::ExitCode;

use popspqc_core::tls_prober::CertCollectionStatus;
use popspqc_output::cbom::render_cbom_json;
use popspqc_output::html::render_html_report;
use popspqc_output::json::render_report_json;
use popspqc_output::sarif::render_sarif_json;
use popspqc_output::terminal::render_terminal_report;
use popspqc_rules::Severity;
use popspqc_scanner::engine::{execute_scan, ScanReport};
use popspqc_scanner::local_fs::LocalSkipReason;

use crate::cli::{CliOutputFormat, ScanArgs};
use crate::config::resolve_scan_plan;
use crate::error::{CliError, EXIT_OPERATIONAL_OR_INCOMPLETE, EXIT_POLICY_VIOLATION};
use crate::sandbox;

pub fn evaluate_exit_code(report: &ScanReport, fail_on: Option<Severity>) -> ExitCode {
    let Some(threshold) = fail_on else {
        // Report-only mode still must not exit `0` when no requested target could be scanned:
        // an unreachable or blocked host would otherwise look like a clean result to scripts.
        if report.nothing_was_scanned() {
            return ExitCode::from(EXIT_OPERATIONAL_OR_INCOMPLETE);
        }
        return ExitCode::SUCCESS;
    };

    if report.findings.iter().any(|f| f.severity >= threshold) {
        return ExitCode::from(EXIT_POLICY_VIOLATION);
    }

    let any_incomplete_target = report.target_outcomes.iter().any(|t| {
        let has_incomplete_cert = t.tls_probes.iter().any(|p| {
            matches!(
                p.cert_status,
                CertCollectionStatus::Incomplete { .. } | CertCollectionStatus::StubPending { .. }
            )
        });
        t.was_not_scanned() || has_incomplete_cert
    });

    let any_incomplete_local = report.local_permission_denied_count > 0
        || report.local_oversized_count > 0
        || report.local_walk_limit_reached
        || report.local_skipped.iter().any(|s| {
            matches!(
                s.reason,
                LocalSkipReason::PermissionDenied
                    | LocalSkipReason::OversizedFile
                    | LocalSkipReason::WalkLimitReached
            )
        });

    if any_incomplete_target || any_incomplete_local {
        return ExitCode::from(EXIT_OPERATIONAL_OR_INCOMPLETE);
    }

    ExitCode::SUCCESS
}

pub fn execute(args: ScanArgs) -> Result<ExitCode, CliError> {
    let plan = resolve_scan_plan(args)?;

    if !plan.job.local_paths.is_empty() {
        let sandbox_status = if plan.job.targets.is_empty() {
            sandbox::apply_local_only_sandbox(plan.output.as_deref())
        } else {
            sandbox::apply_fs_readonly_sandbox(plan.output.as_deref())
        };
        if !plan.job.quiet {
            eprintln!("[popspqc] Local scan sandbox: {sandbox_status}");
        }
    }

    let report =
        execute_scan(&plan.job).map_err(|e| CliError::Operational(format!("Scan failed: {e}")))?;

    let text = match plan.format {
        CliOutputFormat::Terminal => Ok(render_terminal_report(&report)),
        CliOutputFormat::Json => render_report_json(&report),
        CliOutputFormat::Cbom => render_cbom_json(&report),
        CliOutputFormat::Sarif => render_sarif_json(&report),
        CliOutputFormat::Html => Ok(render_html_report(&report)),
    }
    .map_err(|e| CliError::Operational(format!("Serialization error: {e}")))?;

    if let Some(out_path) = &plan.output {
        fs::write(out_path, &text).map_err(|e| {
            CliError::Operational(format!(
                "Failed writing output to {}: {e}",
                out_path.display()
            ))
        })?;
    } else {
        let mut stdout = io::stdout().lock();
        stdout
            .write_all(text.as_bytes())
            .and_then(|()| {
                if !text.ends_with('\n') {
                    stdout.write_all(b"\n")
                } else {
                    Ok(())
                }
            })
            .and_then(|()| stdout.flush())
            .map_err(|e| CliError::Operational(format!("Failed writing output to stdout: {e}")))?;
    }

    Ok(evaluate_exit_code(&report, plan.fail_on))
}

#[cfg(test)]
mod tests {
    use popspqc_rules::Severity;
    use popspqc_scanner::engine::{execute_scan, ScanJobConfig, ScanReport};

    use super::*;

    fn empty_report() -> ScanReport {
        execute_scan(&ScanJobConfig::default()).expect("empty scan report")
    }

    #[test]
    fn fail_on_returns_exit_3_on_oversized_count_or_walk_limit_reached() {
        let mut oversized = empty_report();
        oversized.local_oversized_count = 1;
        assert_eq!(
            evaluate_exit_code(&oversized, Some(Severity::High)),
            ExitCode::from(EXIT_OPERATIONAL_OR_INCOMPLETE)
        );

        let mut walk_limited = empty_report();
        walk_limited.local_walk_limit_reached = true;
        assert_eq!(
            evaluate_exit_code(&walk_limited, Some(Severity::High)),
            ExitCode::from(EXIT_OPERATIONAL_OR_INCOMPLETE)
        );
    }
}
