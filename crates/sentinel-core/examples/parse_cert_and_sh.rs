// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//! Runnable example (`cargo run -p sentinel-core --example parse_cert_and_sh`) demonstrating
//! zero-network Sans-I/O `ServerHello` parsing (`X25519MLKEM768`) and X.509 certificate chain
//! role classification (`Leaf` vs `RootCa`) + RFC 6125 wildcard SAN matching.

use sentinel_core::cert_inspector::{hostname_matches_cert, inspect_der_certificate_in_chain};
use sentinel_core::cipher_catalog::{format_named_group, format_tls_version, lookup_cipher};
use sentinel_testgen::{build_synthetic_x509_der, SyntheticCertSpec};
use sentinel_verified::tls_wire::{parse_server_hello_body, GROUP_X25519_MLKEM768};

fn main() {
    // 1. Parse a synthetic TLS 1.3 ServerHello negotiating hybrid X25519MLKEM768 (0x11EC)
    let mut sh_body = vec![0x03, 0x03];
    sh_body.extend_from_slice(&[0x42; 32]); // random
    sh_body.push(0); // empty legacy_session_id_echo
    sh_body.extend_from_slice(&0x1301_u16.to_be_bytes()); // TLS_AES_128_GCM_SHA256
    sh_body.push(0x00); // null compression
    let share_bytes = [0x99u8; 32 + 1088]; // X25519 (32B) + ML-KEM-768 ciphertext (1088B)
    let ks_ext_len = (4 + share_bytes.len()) as u16;
    let total_exts_len = 6 + 4 + ks_ext_len;
    sh_body.extend_from_slice(&total_exts_len.to_be_bytes());
    sh_body.extend_from_slice(&[0x00, 0x2B, 0x00, 0x02, 0x03, 0x04]); // supported_versions = TLS 1.3
    sh_body.extend_from_slice(&0x0033_u16.to_be_bytes()); // key_share
    sh_body.extend_from_slice(&ks_ext_len.to_be_bytes());
    sh_body.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
    sh_body.extend_from_slice(&(share_bytes.len() as u16).to_be_bytes());
    sh_body.extend_from_slice(&share_bytes);

    let sh = parse_server_hello_body(&sh_body).expect("parse synthetic TLS 1.3 ServerHello");
    let cipher = lookup_cipher(sh.cipher_suite);
    println!(
        "ServerHello : {} | {} ({:?}) | group={}",
        format_tls_version(sh.negotiated_version),
        cipher.iana_name,
        cipher.kex,
        sh.key_share_group.map(format_named_group).unwrap_or("none")
    );

    // 2. Inspect synthetic Leaf + Root CA X.509 certificates and RFC 6125 wildcard SAN matching
    let leaf_der = build_synthetic_x509_der(&SyntheticCertSpec {
        rsa_bits: 2048,
        subject_cn: "*.corp.example",
        issuer_cn: "Corp Root CA",
        is_ca: false,
        san_dns_names: &["*.corp.example", "corp.example"],
        ..Default::default()
    });
    let root_der = build_synthetic_x509_der(&SyntheticCertSpec {
        rsa_bits: 4096,
        subject_cn: "Corp Root CA",
        issuer_cn: "Corp Root CA",
        is_ca: true,
        san_dns_names: &[],
        ..Default::default()
    });

    let leaf = inspect_der_certificate_in_chain(&leaf_der, 0).expect("parse leaf cert");
    let root = inspect_der_certificate_in_chain(&root_der, 1).expect("parse root CA");

    println!(
        "Leaf Cert   : {}-{} | role={:?} | is_ca={} | valid_until={}",
        leaf.algorithm,
        leaf.key_size_bits.unwrap_or(0),
        leaf.chain_role,
        leaf.is_ca,
        leaf.not_after_rfc3339.as_deref().unwrap_or("unknown")
    );
    println!(
        "Root CA     : {}-{} | role={:?} | is_ca={}",
        root.algorithm,
        root.key_size_bits.unwrap_or(0),
        root.chain_role,
        root.is_ca,
    );
    println!(
        "SAN Match   : api.corp.example={} | deep.sub.corp.example={}",
        hostname_matches_cert("api.corp.example", &leaf),
        hostname_matches_cert("deep.sub.corp.example", &leaf)
    );
}
