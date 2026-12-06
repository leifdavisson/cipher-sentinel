// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//! Runnable library example demonstrating Sans-I/O X.509 chain-role classification
//! (`Leaf` vs `RootCa`) and RFC 6125 wildcard SAN matching (`cargo run -p sentinel-core --example inspect_cert_chain`).

use sentinel_core::cert_inspector::{hostname_matches_cert, inspect_der_certificate_in_chain};
use sentinel_testgen::{build_synthetic_x509_der, SyntheticCertSpec};

fn main() {
    let leaf_der = build_synthetic_x509_der(&SyntheticCertSpec {
        rsa_bits: 2048,
        subject_cn: "edge.sentinel.example",
        issuer_cn: "Sentinel Root CA",
        is_ca: false,
        san_dns_names: &["*.sentinel.example", "sentinel.example"],
        ..Default::default()
    });
    let root_der = build_synthetic_x509_der(&SyntheticCertSpec {
        rsa_bits: 4096,
        subject_cn: "Sentinel Root CA",
        issuer_cn: "Sentinel Root CA",
        is_ca: true,
        san_dns_names: &[],
        ..Default::default()
    });

    let leaf = inspect_der_certificate_in_chain(&leaf_der, 0, 2).expect("valid leaf DER");
    let root = inspect_der_certificate_in_chain(&root_der, 1, 2).expect("valid root DER");

    println!(
        "Leaf: {}-{:?} role={:?} matches(api.sentinel.example)={}",
        leaf.algorithm,
        leaf.key_size_bits,
        leaf.chain_role,
        hostname_matches_cert("api.sentinel.example", &leaf)
    );
    println!(
        "Root: {}-{:?} role={:?} is_ca={}",
        root.algorithm, root.key_size_bits, root.chain_role, root.is_ca
    );
}
