// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

#![allow(clippy::disallowed_types)]

use std::fs;
use std::path::PathBuf;

use base64::Engine;
use sentinel_scanner::engine::{execute_scan, ScanJobConfig};
use sentinel_verified::permits::ScanMode;

/// Constructs a synthetic OpenSSH `ssh-rsa` public key line with an exact `bits` modulus
/// to verify end-to-end local scanning, RSA-1024 CRITICAL detection, and RSA-2048 separation.
fn make_synthetic_ssh_rsa_pub(bits: usize, comment: &str) -> String {
    let mut blob = Vec::new();
    let ktype = b"ssh-rsa";
    blob.extend_from_slice(&(ktype.len() as u32).to_be_bytes());
    blob.extend_from_slice(ktype);

    let exp = [0x01u8, 0x00, 0x01]; // 65537
    blob.extend_from_slice(&(exp.len() as u32).to_be_bytes());
    blob.extend_from_slice(&exp);

    let byte_len = bits / 8;
    let mut modulus = vec![0u8; byte_len + 1]; // leading 0x00 positive mpint sign byte
    modulus[1] = 0x80; // MSB set -> exact `bits` bit-length!
    modulus[byte_len] = 0x01;
    blob.extend_from_slice(&(modulus.len() as u32).to_be_bytes());
    blob.extend_from_slice(&modulus);

    let b64 = base64::engine::general_purpose::STANDARD.encode(&blob);
    format!("ssh-rsa {b64} {comment}")
}

#[test]
fn detects_local_rsa1024_and_blocks_ssrf_imds_targets() {
    let tmp_dir = std::env::temp_dir().join(format!("sentinel_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();

    let auth_keys_path = tmp_dir.join("authorized_keys");
    let content = format!(
        "{}\n{}\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl modern@admin\n",
        make_synthetic_ssh_rsa_pub(1024, "legacy-1024@host"),
        make_synthetic_ssh_rsa_pub(2048, "standard-2048@host"),
    );
    fs::write(&auth_keys_path, content).unwrap();

    let cfg = ScanJobConfig {
        targets: vec![
            "169.254.169.254:443".to_string(),
            "[::ffff:127.0.0.1]:443".to_string(),
        ],
        local_paths: vec![PathBuf::from(&tmp_dir)],
        mode: ScanMode::Audit,
        max_rps: 10,
        timeout_ms: 1000,
        // Even with allow_private=true, cloud IMDS and loopback MUST be blocked with 0 connections!
        allow_private: true,
        probe_ssh: false,
    };

    let report = execute_scan(&cfg).unwrap();
    let _ = fs::remove_dir_all(&tmp_dir);

    assert_eq!(report.target_outcomes.len(), 2);
    for outcome in &report.target_outcomes {
        assert_eq!(outcome.connections_used, 0);
        assert!(outcome
            .skipped_or_error
            .as_deref()
            .unwrap_or_default()
            .contains("Blocked by provable IP safety policy"));
    }

    assert_eq!(report.local_discoveries.len(), 3);
    assert!(report
        .findings
        .iter()
        .any(|f| f.finding_id == "RSA-1024-KEY-OR-CERT" && f.severity == "CRITICAL"));
    assert!(report
        .findings
        .iter()
        .any(|f| f.finding_id == "RSA-CERT-ECDSA-MIGRATION"));
}
