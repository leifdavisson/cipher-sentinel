// Copyright (C) 2026 PopsPQC Contributors
// SPDX-License-Identifier: AGPL-3.0-only

#![allow(clippy::disallowed_types)]

use std::fs;
use std::process::Command;

use popspqc_testgen::make_synthetic_ssh_rsa_pub;
use serde_json::Value;

fn popspqc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_popspqc")
}

#[test]
fn report_only_default_returns_zero_even_with_critical_findings() {
    let tmp_dir = std::env::temp_dir().join(format!("popspqc_exit_default_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();
    fs::write(
        tmp_dir.join("authorized_keys"),
        format!("{}\n", make_synthetic_ssh_rsa_pub(1024, "crit@test")),
    )
    .unwrap();

    let status = Command::new(popspqc_bin())
        .args([
            "scan",
            "--local",
            tmp_dir.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    let _ = fs::remove_dir_all(&tmp_dir);

    assert_eq!(status.status.code(), Some(0));
}

#[test]
fn fail_on_writes_valid_json_cbom_and_sarif_before_returning_exit_code_1() {
    let tmp_dir = std::env::temp_dir().join(format!("popspqc_exit_policy_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();
    fs::write(
        tmp_dir.join("authorized_keys"),
        format!("{}\n", make_synthetic_ssh_rsa_pub(1024, "crit@test")),
    )
    .unwrap();

    for (fmt, check_key) in [
        ("json", "findings"),
        ("cbom", "bomFormat"),
        ("sarif", "runs"),
    ] {
        let out_path = tmp_dir.join(format!("report_{fmt}.txt"));
        let status = Command::new(popspqc_bin())
            .args([
                "scan",
                "--local",
                tmp_dir.to_str().unwrap(),
                "--format",
                fmt,
                "--fail-on",
                "high",
                "-o",
                out_path.to_str().unwrap(),
            ])
            .status()
            .unwrap();

        assert_eq!(
            status.code(),
            Some(1),
            "expected policy exit code 1 for format {fmt}"
        );
        let raw = fs::read_to_string(&out_path)
            .expect("output file must be written before exit code 1 is returned");
        let parsed: Value = serde_json::from_str(&raw).expect("output must be valid JSON");
        assert!(
            parsed.get(check_key).is_some(),
            "missing {check_key} in {fmt} output"
        );
    }

    // Verify self-contained offline HTML report (`--format html`) writes CSP-locked HTML before exit 1
    let html_path = tmp_dir.join("report_html.html");
    let html_status = Command::new(popspqc_bin())
        .args([
            "scan",
            "--local",
            tmp_dir.to_str().unwrap(),
            "--format",
            "html",
            "--fail-on",
            "high",
            "-o",
            html_path.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert_eq!(html_status.code(), Some(1));
    let html_raw = fs::read_to_string(&html_path).unwrap();
    assert!(html_raw.contains("<!DOCTYPE html>"));
    assert!(html_raw.contains("default-src 'none'; style-src 'unsafe-inline';"));
    assert!(html_raw.contains("RSA-1024-KEY-OR-CERT"));

    // Verify threshold above finding severity (`--fail-on critical` on `LOW` RSA-2048) returns 0
    let low_dir = tmp_dir.join("low_only");
    fs::create_dir_all(&low_dir).unwrap();
    fs::write(
        low_dir.join("authorized_keys"),
        format!("{}\n", make_synthetic_ssh_rsa_pub(2048, "low@test")),
    )
    .unwrap();
    let ok_status = Command::new(popspqc_bin())
        .args([
            "scan",
            "--local",
            low_dir.to_str().unwrap(),
            "--fail-on",
            "critical",
        ])
        .output()
        .unwrap();
    assert_eq!(ok_status.status.code(), Some(0));

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn fail_on_returns_exit_code_3_on_incomplete_target_and_2_on_usage_error() {
    let tmp_dir = std::env::temp_dir().join(format!("popspqc_exit_inc_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();
    let out_json = tmp_dir.join("incomplete_out.txt");

    // 169.254.169.254 is blocked by IP policy -> 0 probes succeeded (`skipped_or_error.is_some()`).
    // With `--fail-on medium`, scan cannot certify compliance -> returns exit code 3 AFTER writing JSON!
    let inc_status = Command::new(popspqc_bin())
        .args([
            "scan",
            "-t",
            "169.254.169.254:443",
            "--fail-on",
            "medium",
            "--format",
            "json",
            "-o",
            out_json.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert_eq!(inc_status.code(), Some(3));
    let parsed: Value = serde_json::from_str(&fs::read_to_string(&out_json).unwrap()).unwrap();
    assert!(parsed["target_outcomes"][0]["skipped_or_error"].is_string());

    // Usage error (missing --target and --local) returns exit code 2
    let usage_status = Command::new(popspqc_bin()).args(["scan"]).output().unwrap();
    assert_eq!(usage_status.status.code(), Some(2));

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn report_only_scan_of_unscannable_target_exits_3_and_does_not_claim_no_findings() {
    // 169.254.169.254 is always blocked by IP policy, so nothing is scanned. Without `--fail-on`
    // this used to print "No cryptographic policy findings detected." and exit `0`.
    let out = Command::new(popspqc_bin())
        .args(["scan", "-t", "169.254.169.254:443"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("No cryptographic policy findings detected."));
    assert!(stdout.contains("could not be scanned"));
}

#[test]
fn fail_on_returns_exit_code_3_on_oversized_local_file_even_after_64_other_skips() {
    let tmp_dir =
        std::env::temp_dir().join(format!("popspqc_failon_oversized_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();

    // Populate > 64 skipped entries sorted before `zzz_big.pem` so `local_skipped` fills up
    #[cfg(unix)]
    for i in 0..70 {
        std::os::unix::fs::symlink(
            tmp_dir.join("missing_target"),
            tmp_dir.join(format!("aaa_{i:03}")),
        )
        .unwrap();
    }
    fs::write(tmp_dir.join("zzz_big.pem"), vec![b'X'; 1_048_576 + 128]).unwrap();

    let out = Command::new(popspqc_bin())
        .args([
            "scan",
            "--local",
            tmp_dir.to_str().unwrap(),
            "--fail-on",
            "critical",
            "-f",
            "json",
        ])
        .output()
        .unwrap();
    let _ = fs::remove_dir_all(&tmp_dir);

    assert_eq!(
        out.status.code(),
        Some(3),
        "oversized file past 64-skip cap must still trigger exit code 3 under --fail-on; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["local_oversized_count"].as_u64(), Some(1));
}
