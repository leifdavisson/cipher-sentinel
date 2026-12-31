// Copyright (C) 2026 PopsPQC Contributors
// SPDX-License-Identifier: AGPL-3.0-only

#![allow(clippy::disallowed_types)]

use std::fs;
use std::process::Command;

use serde_json::Value;

fn popspqc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_popspqc")
}

#[test]
fn targets_file_and_bounded_cidr_expand_v4_and_v6_and_preserve_ports_and_schemes() {
    let tmp_dir = std::env::temp_dir().join(format!("popspqc_cidr_ok_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();

    let targets_path = tmp_dir.join("targets.txt");
    // Use 127.0.0.0/30 (loopback, instantly rejected by SafeSocketAddr with 0 network wait!)
    // and [::1]/128 + [3fff:0abc::]/126 (blocked without --allow-private -> 0 network wait!)
    fs::write(
        &targets_path,
        "\
# Enterprise inventory list with comments and blank lines

127.0.0.0/30:8443   # inline comment: /30 -> .1 and .2 (2 usable hosts)
ssh://127.0.0.5/32
[3fff:0abc::]/126:9443
",
    )
    .unwrap();

    let out_json = tmp_dir.join("cidr_report.json");
    let out = Command::new(popspqc_bin())
        .args([
            "scan",
            "-T",
            targets_path.to_str().unwrap(),
            "--format",
            "json",
            "-o",
            out_json.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    // Every target here is blocked, so nothing is scanned: report-only mode exits `3`, not `0`.
    assert_eq!(
        out.status.code(),
        Some(3),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr_txt = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr_txt.contains("7/7"),
        "expected multi-target stderr progress summary, got: {stderr_txt}"
    );

    // Verify `--quiet` (`-q`) suppresses stderr progress lines cleanly
    let quiet_out = Command::new(popspqc_bin())
        .args([
            "scan",
            "-T",
            targets_path.to_str().unwrap(),
            "-q",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(quiet_out.status.code(), Some(3));
    assert!(
        quiet_out.stderr.is_empty(),
        "expected empty stderr under -q, got: {}",
        String::from_utf8_lossy(&quiet_out.stderr)
    );

    let parsed: Value = serde_json::from_str(&fs::read_to_string(&out_json).unwrap()).unwrap();
    let outcomes = parsed["target_outcomes"].as_array().unwrap();
    let targets: Vec<&str> = outcomes
        .iter()
        .map(|o| o["target"].as_str().unwrap())
        .collect();

    // 127.0.0.0/30:8443 -> 127.0.0.1:8443, 127.0.0.2:8443
    // ssh://127.0.0.5/32 -> ssh://127.0.0.5
    // [3fff:0abc::]/126:9443 -> 4 IPv6 addresses: [3fff:abc::]:9443 .. [3fff:abc::3]:9443
    assert_eq!(
        targets,
        vec![
            "127.0.0.1:8443",
            "127.0.0.2:8443",
            "ssh://127.0.0.5",
            "[3fff:abc::]:9443",
            "[3fff:abc::1]:9443",
            "[3fff:abc::2]:9443",
            "[3fff:abc::3]:9443",
        ]
    );

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn oversized_cidr_is_rejected_with_usage_exit_code_2() {
    // Default --max-hosts is 256: a /20 (4,094 hosts) or /16 (65,534 hosts) must fail fast with exit code 2
    let out_v4 = Command::new(popspqc_bin())
        .args(["scan", "-t", "10.0.0.0/16", "--allow-private"])
        .output()
        .unwrap();
    assert_eq!(out_v4.status.code(), Some(2));
    let stderr_v4 = String::from_utf8_lossy(&out_v4.stderr);
    assert!(
        stderr_v4.contains("--max-hosts"),
        "expected actionable --max-hosts hint, got: {stderr_v4}"
    );

    // IPv6 /64 (2^64 addresses) must never overflow or allocate — rejected with exit code 2
    let out_v6 = Command::new(popspqc_bin())
        .args(["scan", "-t", "3fff:0abc::/64", "--allow-private"])
        .output()
        .unwrap();
    assert_eq!(out_v6.status.code(), Some(2));
}

#[test]
fn targets_file_handles_windows_utf8_bom_and_crlf() {
    let tmp_dir = std::env::temp_dir().join(format!("popspqc_bom_crlf_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();

    let targets_path = tmp_dir.join("targets_bom.txt");
    // Simulate PowerShell 5.1 `Out-File -Encoding utf8` (UTF-8 BOM + CRLF line endings)
    fs::write(
        &targets_path,
        b"\xef\xbb\xbf127.0.0.0/30:8443\r\nssh://127.0.0.5/32\r\n",
    )
    .unwrap();

    let out_json = tmp_dir.join("bom_out.json");
    let out = Command::new(popspqc_bin())
        .args([
            "scan",
            "-T",
            targets_path.to_str().unwrap(),
            "-f",
            "json",
            "-o",
            out_json.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    // All 3 targets are loopback (blocked without --allow-loopback), so exit code is 3 (not usage error 2!)
    assert_eq!(
        out.status.code(),
        Some(3),
        "BOM targets file should parse cleanly, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_str(&fs::read_to_string(&out_json).unwrap()).unwrap();
    let targets: Vec<&str> = parsed["target_outcomes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["target"].as_str().unwrap())
        .collect();
    assert_eq!(
        targets,
        vec!["127.0.0.1:8443", "127.0.0.2:8443", "ssh://127.0.0.5"]
    );

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn config_file_rejects_unknown_keys_and_resolves_relative_paths_from_config_dir() {
    let tmp_dir = std::env::temp_dir().join(format!("popspqc_cfg_rel_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    let cfg_dir = tmp_dir.join("nested_cfg");
    fs::create_dir_all(&cfg_dir).unwrap();

    // 1. Typo in TOML config MUST fail fast with exit code 2 (not silently ignored)
    let bad_cfg = cfg_dir.join("bad.toml");
    fs::write(&bad_cfg, "mode = \"fast\"\nallow_privates = true\n").unwrap();
    let bad_out = Command::new(popspqc_bin())
        .args(["scan", "-c", bad_cfg.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        bad_out.status.code(),
        Some(2),
        "unknown TOML field should return exit 2, stderr: {}",
        String::from_utf8_lossy(&bad_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&bad_out.stderr).contains("unknown field"),
        "expected unknown field error message, got: {}",
        String::from_utf8_lossy(&bad_out.stderr)
    );

    // 2. Relative `targets_file` and `local_paths` in TOML resolve relative to config file's directory
    //    even when `popspqc` is invoked from a completely different working directory!
    fs::write(cfg_dir.join("targets.txt"), "127.0.0.1:443\n").unwrap();
    let key_dir = cfg_dir.join("keys");
    fs::create_dir_all(&key_dir).unwrap();
    fs::write(
        key_dir.join("authorized_keys"),
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@test\n",
    )
    .unwrap();
    let rel_cfg = cfg_dir.join("scan.toml");
    fs::write(
        &rel_cfg,
        "mode = \"fast\"\ntargets_file = \"targets.txt\"\nlocal_paths = [\"keys\"]\n",
    )
    .unwrap();

    let out_json = tmp_dir.join("rel_out.json");
    let ok_out = Command::new(popspqc_bin())
        .current_dir(std::env::temp_dir())
        .args([
            "scan",
            "-c",
            rel_cfg.to_str().unwrap(),
            "-f",
            "json",
            "-o",
            out_json.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        ok_out.status.code(),
        Some(0),
        "relative paths in config should resolve from config dir, stderr: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let parsed: Value = serde_json::from_str(&fs::read_to_string(&out_json).unwrap()).unwrap();
    assert_eq!(parsed["target_outcomes"].as_array().unwrap().len(), 1);
    assert_eq!(parsed["local_discoveries"].as_array().unwrap().len(), 1);

    let _ = fs::remove_dir_all(&tmp_dir);
}
