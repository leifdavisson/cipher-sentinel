// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//! Deterministic, zero-dependency structure-aware fuzzer (`SplitMix64`) exercising all
//! untrusted wire, ASN.1 DER, X.509, PKCS#1/PKCS#8/SEC1 PEM, and OpenSSH parsers.
//!
//! Run default CI pass (25,000 mutations):
//!   `cargo test -p sentinel-core --test parser_chaos_fuzzer`
//! Run 1,000,000-mutation Beta campaign:
//!   `SENTINEL_FUZZ_ITERS=1000000 cargo test --release -p sentinel-core --test parser_chaos_fuzzer -- --nocapture`

use std::time::Instant;

use sentinel_core::cert_inspector::{
    inspect_der_certificate_in_chain, inspect_openssh_public_key_line_with_context,
    inspect_pem_certificates, inspect_private_keys_zeroized, parse_pkcs1_rsa_modulus_bits,
    KeyContextKind, MAX_PEM_BLOCKS_PER_FILE,
};
use sentinel_core::ssh_prober::parse_ssh_probe_response;
use sentinel_core::tls_prober::PreparedTlsProbe;
use sentinel_testgen::{
    build_synthetic_x509_der_rsa2048, make_synthetic_pkcs1_rsa_pem, make_synthetic_ssh_rsa_pub,
    wrap_der_cert_pem,
};
use sentinel_verified::ssh_wire::{build_ssh_kexinit_packet, validate_ssh_kexinit_slices};
use sentinel_verified::tls_wire::{
    parse_certificate_message_der_list, parse_server_hello_body, parse_tls12_server_key_exchange,
    split_handshake_messages, Tls12KeyExchangeAlg, TlsRecordDeframer,
};
use zeroize::Zeroizing;

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, upper_exclusive: usize) -> usize {
        if upper_exclusive <= 1 {
            0
        } else {
            (self.next_u64() as usize) % upper_exclusive
        }
    }

    fn mutate_from_corpus(&mut self, corpus: &[Vec<u8>], buf: &mut Vec<u8>) {
        let base = &corpus[self.next_usize(corpus.len())];
        buf.clear();
        buf.extend_from_slice(base);

        let ops = 1 + self.next_usize(6);
        for _ in 0..ops {
            match self.next_usize(6) {
                0 if !buf.is_empty() => {
                    // Bit/byte flip
                    let idx = self.next_usize(buf.len());
                    buf[idx] ^= (self.next_u64() & 0xFF) as u8;
                }
                1 if !buf.is_empty() => {
                    // Random truncation
                    let new_len = self.next_usize(buf.len());
                    buf.truncate(new_len);
                }
                2 => {
                    // Inject ASN.1 / SSH / TLS 32-bit length-overflow bomb (`0x84 FF FF FF FF`)
                    let pos = self.next_usize(buf.len().saturating_add(1));
                    let bomb = [0x84, 0xFF, 0xFF, 0xFF, 0xFF];
                    if buf.len() + bomb.len() <= 8192 {
                        buf.splice(pos..pos, bomb);
                    }
                }
                3 if buf.len() >= 4 => {
                    // Overwrite 16-bit/24-bit wire length field with boundary values
                    let idx = self.next_usize(buf.len() - 3);
                    let vals: [[u8; 4]; 4] = [
                        [0x00, 0x00, 0x00, 0x00],
                        [0xFF, 0xFF, 0xFF, 0xFF],
                        [0x00, 0x00, 0x41, 0x00], // > MAX_TLS_RECORD_LEN (16640)
                        [0x7F, 0xFF, 0xFF, 0xFF],
                    ];
                    let chosen = vals[self.next_usize(vals.len())];
                    buf[idx..idx + 4].copy_from_slice(&chosen);
                }
                4 => {
                    // Splice random high-entropy bytes
                    let extra_len = 1 + self.next_usize(24);
                    if buf.len() + extra_len <= 8192 {
                        for _ in 0..extra_len {
                            buf.push((self.next_u64() & 0xFF) as u8);
                        }
                    }
                }
                _ if !buf.is_empty() => {
                    // Duplicate slice window
                    let start = self.next_usize(buf.len());
                    let end = (start + 1 + self.next_usize(16)).min(buf.len());
                    if buf.len() + (end - start) <= 8192 {
                        let slice = buf[start..end].to_vec();
                        buf.extend_from_slice(&slice);
                    }
                }
                _ => {}
            }
        }
    }
}

#[test]
fn pem_block_bomb_is_bounded_to_max_pem_blocks_per_file() {
    let mut bomb = Vec::with_capacity(200_000);
    for _ in 0..2_000 {
        bomb.extend_from_slice(
            b"-----BEGIN RSA PRIVATE KEY-----\nAQIDBA==\n-----END RSA PRIVATE KEY-----\n",
        );
    }
    let keys = inspect_private_keys_zeroized(Zeroizing::new(bomb));
    assert_eq!(keys.len(), MAX_PEM_BLOCKS_PER_FILE);
}

#[test]
fn deterministic_splitmix64_parser_fuzzer_never_panics() {
    let iters: usize = std::env::var("SENTINEL_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(25_000);

    let cert_der = build_synthetic_x509_der_rsa2048();
    let cert_pem = wrap_der_cert_pem(&cert_der).into_bytes();
    let pkcs1_pem = make_synthetic_pkcs1_rsa_pem(2048).to_vec();
    let ssh_pub = make_synthetic_ssh_rsa_pub(2048, "fuzz@test").into_bytes();
    let mut ssh_wire = b"SSH-2.0-OpenSSH_10.0\r\n".to_vec();
    ssh_wire.extend_from_slice(&build_ssh_kexinit_packet([0x5A; 16]));

    let probe = PreparedTlsProbe::new_primary_pqc_probe(Some("fuzz.example")).unwrap();
    let corpus = vec![
        cert_der,
        cert_pem,
        pkcs1_pem,
        ssh_pub,
        ssh_wire,
        probe.client_hello_record.clone(),
        b"-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIA==\n-----END PRIVATE KEY-----\n"
            .to_vec(),
        b"-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIA==\n-----END EC PRIVATE KEY-----\n".to_vec(),
        b"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA=\n-----END OPENSSH PRIVATE KEY-----\n".to_vec(),
        vec![0x16, 0x03, 0x03, 0x00, 0x30, 0x02, 0x00, 0x00, 0x2C, 0x03, 0x03],
    ];

    let mut rng = SplitMix64::new(0xC194_E25E_2026_BE7A);
    let mut buf = Vec::with_capacity(8192);
    let start = Instant::now();

    for i in 0..iters {
        rng.mutate_from_corpus(&corpus, &mut buf);

        match i % 10 {
            0 => {
                let mut deframer = TlsRecordDeframer::with_max_bytes(16_384);
                if deframer.push_bytes(&buf).is_ok() {
                    let mut recs = Vec::new();
                    while let Ok(Some(r)) = deframer.pop_record() {
                        recs.push(r);
                    }
                    let _ = probe.parse_server_records(&recs);
                }
            }
            1 => {
                let _ = parse_server_hello_body(&buf);
                let _ = split_handshake_messages(&buf);
            }
            2 => {
                let _ = parse_certificate_message_der_list(&buf, (i & 1) == 0);
            }
            3 => {
                let alg = if (i & 1) == 0 {
                    Tls12KeyExchangeAlg::Ecdhe
                } else {
                    Tls12KeyExchangeAlg::Dhe
                };
                let _ = parse_tls12_server_key_exchange(&buf, alg);
            }
            4 => {
                let _ = validate_ssh_kexinit_slices(&buf);
                let _ = parse_ssh_probe_response(&buf);
            }
            5 => {
                let _ = inspect_der_certificate_in_chain(&buf, i % 3);
            }
            6 => {
                let _ = inspect_pem_certificates(&buf);
            }
            7 => {
                let _ = parse_pkcs1_rsa_modulus_bits(&buf);
            }
            8 => {
                let _ = inspect_private_keys_zeroized(Zeroizing::new(buf.clone()));
            }
            _ => {
                if let Ok(s) = core::str::from_utf8(&buf) {
                    for line in s.lines().take(8) {
                        let _ = inspect_openssh_public_key_line_with_context(
                            line,
                            KeyContextKind::SshKnownHosts,
                        );
                    }
                }
            }
        }
    }

    let elapsed = start.elapsed();
    println!(
        "FUZZ OK: {iters} structure-aware mutations across 10 parsers completed with 0 panics in {elapsed:?}"
    );
}
