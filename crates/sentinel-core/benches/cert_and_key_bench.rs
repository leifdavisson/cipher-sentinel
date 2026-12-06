// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//! Zero-dependency microbenchmarks (`harness = false`) for X.509 DER certificate inspection
//! and PKCS#1 RSA modulus bit-length measurement inside `Zeroizing` buffers.

use std::hint::black_box;
use std::time::Instant;

use sentinel_core::cert_inspector::{
    inspect_der_certificate_in_chain, inspect_private_keys_zeroized, parse_pkcs1_rsa_modulus_bits,
};
use sentinel_testgen::{build_synthetic_x509_der_rsa2048, der_tlv, make_synthetic_pkcs1_rsa_pem};

fn bench_op<F: FnMut()>(label: &str, iterations: u64, mut f: F) {
    for _ in 0..200 {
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
    let cert_der = build_synthetic_x509_der_rsa2048();
    let pkcs1_pem = make_synthetic_pkcs1_rsa_pem(2048);

    let mut modulus = vec![0u8; 257];
    modulus[1] = 0x80;
    modulus[256] = 0x01;
    let mut seq = der_tlv(0x02, &[0x00]);
    seq.extend_from_slice(&der_tlv(0x02, &modulus));
    seq.extend_from_slice(&der_tlv(0x02, &[0x01, 0x00, 0x01]));
    let pkcs1_der = der_tlv(0x30, &seq);

    println!("=== sentinel-core X.509 & PKCS#1 Inspector Microbenchmarks ===");
    bench_op(
        "parse_pkcs1_rsa_modulus_bits (DER RSA-2048)",
        200_000,
        || {
            let _ = black_box(parse_pkcs1_rsa_modulus_bits(black_box(&pkcs1_der)));
        },
    );
    bench_op(
        "inspect_private_keys_zeroized (PEM RSA-2048)",
        20_000,
        || {
            let _ = black_box(inspect_private_keys_zeroized(black_box(pkcs1_pem.clone())));
        },
    );
    bench_op(
        "inspect_der_certificate_in_chain (X.509 RSA-2048)",
        20_000,
        || {
            let _ = black_box(inspect_der_certificate_in_chain(black_box(&cert_der), 0));
        },
    );
}
