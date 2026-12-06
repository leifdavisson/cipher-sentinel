// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//! Zero-dependency stable Rust microbenchmarks (`harness = false`) for `sentinel-verified` Sans-I/O parsers.

use std::hint::black_box;
use std::time::Instant;

use sentinel_verified::ssh_wire::{build_ssh_kexinit_packet, validate_ssh_kexinit_slices};
use sentinel_verified::tls_wire::{
    parse_certificate_message_der_list, parse_server_hello_body, parse_tls12_server_key_exchange,
    Tls12KeyExchangeAlg,
};

fn bench_op<F: FnMut()>(label: &str, iterations: u64, mut f: F) {
    for _ in 0..1_000 {
        f();
    }
    let start = Instant::now();
    for _ in 0..iterations {
        f();
    }
    let elapsed = start.elapsed();
    let ns_per_op = elapsed.as_nanos() as f64 / iterations as f64;
    println!("{label:<46} {iterations:>8} iters | {ns_per_op:>7.1} ns/op ({elapsed:?})");
}

fn main() {
    let mut sh_body = vec![0x03, 0x03];
    sh_body.extend_from_slice(&[0x42; 32]);
    sh_body.push(32);
    sh_body.extend_from_slice(&[0x11; 32]);
    sh_body.extend_from_slice(&[0x13, 0x01, 0x00]);
    sh_body.extend_from_slice(&[0x00, 0x2E, 0x00, 0x2B, 0x00, 0x02, 0x03, 0x04]);
    sh_body.extend_from_slice(&[0x00, 0x33, 0x00, 0x24, 0x00, 0x1D, 0x00, 0x20]);
    sh_body.extend_from_slice(&[0x77; 32]);

    let mut cert_msg = vec![0x00, 0x00, 0x01, 0x05, 0x00, 0x01, 0x00];
    cert_msg.extend_from_slice(&[0x30; 256]);
    cert_msg.extend_from_slice(&[0x00, 0x00]);

    let mut ske_ecdhe = vec![0x03, 0x00, 0x1D, 32];
    ske_ecdhe.extend_from_slice(&[0x55; 32]);

    let ssh_pkt = build_ssh_kexinit_packet([0x22; 16]);

    println!("=== sentinel-verified Sans-I/O Wire Parser Microbenchmarks ===");
    bench_op("parse_server_hello_body (TLS 1.3 X25519)", 200_000, || {
        let _ = black_box(parse_server_hello_body(black_box(&sh_body)));
    });
    bench_op(
        "parse_certificate_message_der_list (TLS 1.3)",
        200_000,
        || {
            let _ = black_box(parse_certificate_message_der_list(
                black_box(&cert_msg),
                true,
            ));
        },
    );
    bench_op("parse_tls12_server_key_exchange (ECDHE)", 500_000, || {
        let _ = black_box(parse_tls12_server_key_exchange(
            black_box(&ske_ecdhe),
            Tls12KeyExchangeAlg::Ecdhe,
        ));
    });
    bench_op("validate_ssh_kexinit_slices (RFC 4253)", 200_000, || {
        let _ = black_box(validate_ssh_kexinit_slices(black_box(&ssh_pkt)));
    });
}
