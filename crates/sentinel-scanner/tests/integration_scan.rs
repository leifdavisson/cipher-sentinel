// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

#![allow(clippy::disallowed_types)]

use std::fs;
use std::path::PathBuf;

use sentinel_rules::Severity;
use sentinel_scanner::engine::{execute_scan, ScanJobConfig};
use sentinel_testgen::{
    build_synthetic_x509_der, make_synthetic_pkcs1_rsa_pem, make_synthetic_ssh_rsa_pub,
    wrap_der_cert_pem, SyntheticCertSpec,
};
use sentinel_verified::permits::ScanMode;

#[test]
fn detects_local_pkcs1_combined_pem_and_symlinks_and_blocks_ssrf_imds() {
    let tmp_dir = std::env::temp_dir().join(format!("sentinel_test_{}", std::process::id()));
    let sym_root = std::env::temp_dir().join(format!("sentinel_sym_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    let _ = fs::remove_file(&sym_root);
    fs::create_dir_all(&tmp_dir).unwrap();

    // 1. authorized_keys with 1024-bit RSA, 2048-bit RSA, and Ed25519
    fs::write(
        tmp_dir.join("authorized_keys"),
        format!(
            "{}\n{}\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl modern@admin\n",
            make_synthetic_ssh_rsa_pub(1024, "legacy-1024@host"),
            make_synthetic_ssh_rsa_pub(2048, "standard-2048@host"),
        ),
    )
    .unwrap();

    // 2. known_hosts with 2048-bit RSA (must NOT get Certbot recommendation!)
    fs::write(
        tmp_dir.join("known_hosts"),
        format!("10.0.0.42 {}\n", make_synthetic_ssh_rsa_pub(2048, "")),
    )
    .unwrap();

    // 3. PKCS#1 1024-bit PEM, PKCS#1 2048-bit PEM, encrypted PEM, and malformed PEM
    fs::write(
        tmp_dir.join("id_rsa_1024.key"),
        make_synthetic_pkcs1_rsa_pem(1024).as_slice(),
    )
    .unwrap();
    fs::write(
        tmp_dir.join("id_rsa_2048.key"),
        make_synthetic_pkcs1_rsa_pem(2048).as_slice(),
    )
    .unwrap();
    fs::write(
        tmp_dir.join("id_rsa_encrypted.key"),
        "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n",
    )
    .unwrap();
    fs::write(
        tmp_dir.join("id_rsa_malformed.key"),
        "-----BEGIN RSA PRIVATE KEY-----\nAQIDBA==\n-----END RSA PRIVATE KEY-----\n",
    )
    .unwrap();

    // 4. Combined PEM bundle containing BOTH an expired X.509 cert AND a 1024-bit PKCS#1 key!
    let expired_der = build_synthetic_x509_der(&SyntheticCertSpec {
        rsa_bits: 2048,
        subject_cn: "combined.internal",
        not_before_utc: b"180101000000Z",
        not_after_utc: b"190101000000Z",
        ..Default::default()
    });
    let combined_pem = format!(
        "{}{}",
        wrap_der_cert_pem(&expired_der),
        core::str::from_utf8(make_synthetic_pkcs1_rsa_pem(1024).as_slice()).unwrap()
    );
    fs::write(tmp_dir.join("haproxy_combined.pem"), combined_pem).unwrap();

    #[cfg(unix)]
    let scan_path = {
        std::os::unix::fs::symlink(&tmp_dir, &sym_root).unwrap();
        // Also create a directory symlink loop inside `tmp_dir` to verify cycle protection!
        std::os::unix::fs::symlink(&tmp_dir, tmp_dir.join("cycle_subdir")).unwrap();
        PathBuf::from(&sym_root)
    };
    #[cfg(not(unix))]
    let scan_path = PathBuf::from(&tmp_dir);

    let cfg = ScanJobConfig {
        targets: vec![
            "169.254.169.254:443".to_string(),
            "[::ffff:127.0.0.1]:443".to_string(),
        ],
        local_paths: vec![scan_path],
        mode: ScanMode::Audit,
        max_rps: 10,
        timeout_ms: 1000,
        concurrency: 2,
        allow_private: true,
        allow_loopback: false,
        probe_ssh: false,
        quiet: true,
        max_connections_per_ip: None,
    };

    let report = execute_scan(&cfg).unwrap();
    let _ = fs::remove_file(&sym_root);
    let _ = fs::remove_dir_all(&tmp_dir);

    for outcome in &report.target_outcomes {
        assert_eq!(outcome.connections_used, 0);
        assert!(outcome
            .skipped_or_error
            .as_deref()
            .unwrap_or_default()
            .contains("Blocked by provable IP safety policy"));
    }
    // With --allow-private already set, the hints must not suggest --allow-private again.
    let imds_note = report.target_outcomes[0]
        .skipped_or_error
        .as_deref()
        .unwrap();
    assert!(imds_note.contains("cloud metadata"), "{imds_note}");
    let loopback_note = report.target_outcomes[1]
        .skipped_or_error
        .as_deref()
        .unwrap();
    assert!(
        loopback_note.contains("--allow-loopback"),
        "{loopback_note}"
    );
    assert!(
        !loopback_note.contains("--allow-private"),
        "{loopback_note}"
    );

    // SSH 1024-bit + id_rsa_1024.key + haproxy_combined.pem's 1024-bit key = 3 CRITICAL RSA-1024 findings!
    let crit_1024: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.finding_id == "RSA-1024-KEY-OR-CERT" && f.severity == Severity::Critical)
        .collect();
    assert_eq!(crit_1024.len(), 3);

    // Combined PEM bundle's expired X.509 cert ALSO triggers CERT-EXPIRED!
    assert!(report
        .findings
        .iter()
        .any(|f| f.finding_id == "CERT-EXPIRED"));

    // Encrypted & malformed PKCS#1 keys remain size=None (`UNVERIFIED-KEY-SIZE-UNKNOWN`), never coerced to 2048!
    let unknown_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.finding_id == "UNVERIFIED-KEY-SIZE-UNKNOWN")
        .collect();
    assert_eq!(unknown_findings.len(), 2);
    for uf in &unknown_findings {
        assert_eq!(uf.key_size_bits, None);
        assert!(!uf.asset_name.contains("2048"));
    }

    assert!(report
        .findings
        .iter()
        .any(|f| f.finding_id == "SSH-RSA-KEY-ED25519-MIGRATION"));
    assert!(report
        .findings
        .iter()
        .any(|f| f.finding_id == "LOCAL-RSA-PRIVATE-KEY-MIGRATION"));
    assert!(report
        .findings
        .iter()
        .any(|f| f.finding_id == "SSH-KNOWN-HOSTS-RSA-ENTRY"));
}
