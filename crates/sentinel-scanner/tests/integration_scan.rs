// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

#![allow(clippy::disallowed_types)]

use std::fs;
use std::path::PathBuf;

use base64::Engine;
use sentinel_scanner::engine::{execute_scan, ScanJobConfig};
use sentinel_verified::permits::ScanMode;

/// Constructs a synthetic OpenSSH `ssh-rsa` public key line with an exact `bits` modulus.
fn make_synthetic_ssh_rsa_pub(bits: usize, comment: &str) -> String {
    let mut blob = Vec::new();
    let ktype = b"ssh-rsa";
    blob.extend_from_slice(&(ktype.len() as u32).to_be_bytes());
    blob.extend_from_slice(ktype);

    let exp = [0x01u8, 0x00, 0x01];
    blob.extend_from_slice(&(exp.len() as u32).to_be_bytes());
    blob.extend_from_slice(&exp);

    let byte_len = bits / 8;
    let mut modulus = vec![0u8; byte_len + 1];
    modulus[1] = 0x80;
    modulus[byte_len] = 0x01;
    blob.extend_from_slice(&(modulus.len() as u32).to_be_bytes());
    blob.extend_from_slice(&modulus);

    let b64 = base64::engine::general_purpose::STANDARD.encode(&blob);
    format!("ssh-rsa {b64} {comment}")
}

fn encode_der_len(len: usize) -> Vec<u8> {
    if len < 128 {
        vec![len as u8]
    } else if len <= 0xFF {
        vec![0x81, len as u8]
    } else {
        vec![0x82, ((len >> 8) & 0xFF) as u8, (len & 0xFF) as u8]
    }
}

fn encode_der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    v.extend_from_slice(&encode_der_len(body.len()));
    v.extend_from_slice(body);
    v
}

/// Synthesizes a minimal PKCS#1 `RSAPrivateKey` PEM structure containing ONLY a synthetic
/// non-prime `0x80..01` modulus of `bits` length (zero real private keys or primes).
fn make_synthetic_pkcs1_pem(bits: usize) -> String {
    let ver = encode_der_tlv(0x02, &[0x00]);
    let byte_len = bits / 8;
    let mut modulus = vec![0u8; byte_len + 1];
    modulus[1] = 0x80;
    modulus[byte_len] = 0x01;
    let mod_tlv = encode_der_tlv(0x02, &modulus);
    let pub_exp = encode_der_tlv(0x02, &[0x01, 0x00, 0x01]);

    let mut seq_body = Vec::new();
    seq_body.extend_from_slice(&ver);
    seq_body.extend_from_slice(&mod_tlv);
    seq_body.extend_from_slice(&pub_exp);
    let der = encode_der_tlv(0x30, &seq_body);
    let b64 = base64::engine::general_purpose::STANDARD.encode(&der);
    format!("-----BEGIN RSA PRIVATE KEY-----\n{b64}\n-----END RSA PRIVATE KEY-----\n")
}

#[test]
fn detects_local_pkcs1_and_ssh_keys_honestly_and_blocks_ssrf_imds() {
    let tmp_dir = std::env::temp_dir().join(format!("sentinel_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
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
        make_synthetic_pkcs1_pem(1024),
    )
    .unwrap();
    fs::write(
        tmp_dir.join("id_rsa_2048.key"),
        make_synthetic_pkcs1_pem(2048),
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

    let cfg = ScanJobConfig {
        targets: vec![
            "169.254.169.254:443".to_string(),
            "[::ffff:127.0.0.1]:443".to_string(),
        ],
        local_paths: vec![PathBuf::from(&tmp_dir)],
        mode: ScanMode::Audit,
        max_rps: 10,
        timeout_ms: 1000,
        allow_private: true,
        probe_ssh: false,
    };

    let report = execute_scan(&cfg).unwrap();
    let _ = fs::remove_dir_all(&tmp_dir);

    for outcome in &report.target_outcomes {
        assert_eq!(outcome.connections_used, 0);
        assert!(outcome
            .skipped_or_error
            .as_deref()
            .unwrap_or_default()
            .contains("Blocked by provable IP safety policy"));
    }

    // Both SSH 1024-bit and PKCS#1 1024-bit trigger CRITICAL RSA-1024-KEY-OR-CERT
    let crit_1024: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.finding_id == "RSA-1024-KEY-OR-CERT" && f.severity == "CRITICAL")
        .collect();
    assert_eq!(crit_1024.len(), 2);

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

    // SSH authorized_keys / PKCS#1 2048 get SSH migration, known_hosts gets known_hosts rule, ZERO Certbot commands!
    assert!(!report
        .findings
        .iter()
        .any(|f| f.finding_id == "RSA-CERT-ECDSA-MIGRATION"));
    assert!(report
        .findings
        .iter()
        .any(|f| f.finding_id == "SSH-RSA-KEY-ED25519-MIGRATION"));
    assert!(report
        .findings
        .iter()
        .any(|f| f.finding_id == "SSH-KNOWN-HOSTS-RSA-ENTRY"));
    for f in &report.findings {
        for b in &f.breadcrumbs {
            assert!(
                !b.command.contains("certbot"),
                "SSH/local key finding {} leaked certbot command!",
                f.finding_id
            );
        }
    }
}
