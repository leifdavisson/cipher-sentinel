// Copyright (C) 2026 PopsPQC Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//! Zero-dependency microbenchmarks (`harness = false`) for CycloneDX 1.6 CBOM and OASIS SARIF 2.1.0 rendering.

use std::hint::black_box;
use std::time::Instant;

use chrono::Utc;
use popspqc_core::cert_inspector::inspect_der_certificate_in_chain;
use popspqc_core::cipher_catalog::{lookup_cipher, PqcKexMode};
use popspqc_core::ssh_prober::SshProbeSummary;
use popspqc_core::tls_prober::{CertCollectionStatus, TlsProbeSummary};
use popspqc_output::cbom::render_cbom_json;
use popspqc_output::html::render_html_report;
use popspqc_output::sarif::render_sarif_json;
use popspqc_rules::RulesEngine;
use popspqc_scanner::engine::{ScanReport, TargetScanOutcome};
use popspqc_testgen::build_synthetic_x509_der_rsa2048;

fn bench_op<F: FnMut()>(label: &str, iterations: u64, mut f: F) {
    for _ in 0..100 {
        f();
    }
    let start = Instant::now();
    for _ in 0..iterations {
        f();
    }
    let elapsed = start.elapsed();
    let ns_per_op = elapsed.as_nanos() as f64 / iterations as f64;
    println!("{label:<48} {iterations:>7} iters | {ns_per_op:>8.1} ns/op ({elapsed:?})");
}

fn main() {
    let cert = inspect_der_certificate_in_chain(&build_synthetic_x509_der_rsa2048(), 0).unwrap();
    let probe_a = TlsProbeSummary {
        probe_label: "Primary TLS 1.3 (X25519MLKEM768) + TLS 1.2 Probe".to_string(),
        negotiated_version_code: 0x0304,
        negotiated_version: "TLS 1.3".to_string(),
        cipher: lookup_cipher(0x1301),
        negotiated_group: Some("X25519MLKEM768".to_string()),
        negotiated_group_code: Some(0x11EC),
        dhe_prime_bits: None,
        expected_sni: Some("test.popspqc.internal".to_string()),
        is_pqc_hybrid_kex: true,
        pqc_kex_mode: PqcKexMode::Hybrid,
        cert_status: CertCollectionStatus::Complete,
        certificates: vec![cert.clone()],
        tls13_cert_stub_note: None,
    };
    let probe_b = TlsProbeSummary {
        probe_label: "TLS 1.2 Static-RSA Key Transport (No Forward Secrecy)".to_string(),
        negotiated_version_code: 0x0303,
        negotiated_version: "TLS 1.2".to_string(),
        cipher: lookup_cipher(0x009C),
        negotiated_group: None,
        negotiated_group_code: None,
        dhe_prime_bits: None,
        expected_sni: Some("test.popspqc.internal".to_string()),
        is_pqc_hybrid_kex: false,
        pqc_kex_mode: PqcKexMode::None,
        cert_status: CertCollectionStatus::Complete,
        certificates: vec![cert],
        tls13_cert_stub_note: None,
    };

    let rules = RulesEngine::load_embedded().unwrap();
    let findings = rules.evaluate_target_tls_probes(
        "test.popspqc.internal:443",
        &[probe_a.clone(), probe_b.clone()],
    );

    let report = ScanReport {
        scanned_at: Utc::now(),
        mode: "extensive".to_string(),
        target_outcomes: vec![
            TargetScanOutcome {
                target: "test.popspqc.internal:443".to_string(),
                resolved_ip: Some("198.51.100.10".to_string()),
                answered_addr: Some("198.51.100.10:443".to_string()),
                connections_used: 2,
                max_connection_budget: 12,
                tls_probes: vec![probe_a, probe_b],
                ssh_probe: None,
                skipped_or_error: None,
            },
            TargetScanOutcome {
                target: "ssh://git.popspqc.internal:22".to_string(),
                resolved_ip: Some("198.51.100.11".to_string()),
                answered_addr: Some("198.51.100.11:22".to_string()),
                connections_used: 1,
                max_connection_budget: 3,
                tls_probes: Vec::new(),
                ssh_probe: Some(SshProbeSummary {
                    server_banner: "SSH-2.0-OpenSSH_10.0".to_string(),
                    supports_mlkem768x25519: true,
                    supports_sntrup761x25519: false,
                    supports_ed25519_hostkey: true,
                    offers_legacy_ssh_rsa: false,
                    offers_legacy_dsa_or_sha1_kex: false,
                    kex_algorithms: vec![
                        "mlkem768x25519-sha256".to_string(),
                        "curve25519-sha256".to_string(),
                    ],
                    host_key_algorithms: vec!["ssh-ed25519".to_string()],
                }),
                skipped_or_error: None,
            },
        ],
        local_discoveries: Vec::new(),
        local_skipped: Vec::new(),
        local_permission_denied_count: 0,
        local_oversized_count: 0,
        local_walk_limit_reached: false,
        findings,
    };

    println!("=== popspqc-output CycloneDX 1.6 CBOM & SARIF 2.1.0 Microbenchmarks ===");
    bench_op("render_cbom_json (CycloneDX 1.6, deduped)", 20_000, || {
        let _ = black_box(render_cbom_json(black_box(&report)));
    });
    bench_op("render_sarif_json (OASIS SARIF 2.1.0)", 20_000, || {
        let _ = black_box(render_sarif_json(black_box(&report)));
    });
    bench_op("render_html_report (Offline CSP HTML)", 20_000, || {
        let _ = black_box(render_html_report(black_box(&report)));
    });
}
