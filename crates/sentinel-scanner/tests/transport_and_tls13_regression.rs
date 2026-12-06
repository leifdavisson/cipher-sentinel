// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

#![allow(clippy::disallowed_types)]

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce as AesNonce};
use hkdf::Hkdf;
use ml_kem::kem::{Encapsulate, EncapsulationKey};
use ml_kem::{EncodedSizeUser, MlKem768Params};
use rand::rngs::OsRng;
use sentinel_core::tls_prober::CertCollectionStatus;
use sentinel_rules::RulesEngine;
use sentinel_scanner::engine::{
    scan_resolved_target_candidates, ScanRuntime, TargetScanRequest,
    MAX_CONNECT_TIMEOUT_ATTEMPTS_PER_TARGET,
};
use sentinel_testgen::{build_synthetic_x509_der, SyntheticCertSpec};
use sentinel_verified::ip_filter::IpPolicy;
use sentinel_verified::permits::ScanMode;
use sentinel_verified::rate_limiter::RateLimiter;
use sentinel_verified::tls_wire::{
    parse_server_hello_body, split_handshake_messages, MAX_HANDSHAKE_BYTES,
};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};

fn detect_local_private_ip() -> Option<IpAddr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("10.255.255.255:80").ok()?;
    let ip = sock.local_addr().ok()?.ip();
    if ip.is_loopback() || ip.is_unspecified() {
        None
    } else {
        Some(ip)
    }
}

fn build_synthetic_x509_der_rsa2048() -> Vec<u8> {
    build_synthetic_x509_der(&SyntheticCertSpec {
        subject_cn: "pqc-reassembly.internal",
        issuer_cn: "pqc-reassembly.internal",
        san_dns_names: &["pqc-reassembly.internal"],
        ..Default::default()
    })
}

fn build_tls12_record_with_cipher(cipher: u16, cert_der: &[u8]) -> Vec<u8> {
    let mut sh_body = Vec::new();
    sh_body.extend_from_slice(&[0x03, 0x03]);
    sh_body.extend_from_slice(&[0x33; 32]);
    sh_body.push(0x00);
    sh_body.extend_from_slice(&cipher.to_be_bytes());
    sh_body.push(0x00);

    let mut hs = Vec::new();
    hs.push(0x02);
    let sh_len = sh_body.len();
    hs.extend_from_slice(&[
        ((sh_len >> 16) & 0xFF) as u8,
        ((sh_len >> 8) & 0xFF) as u8,
        (sh_len & 0xFF) as u8,
    ]);
    hs.extend_from_slice(&sh_body);

    let clen = cert_der.len();
    let list_len = 3 + clen;
    let msg_len = 3 + list_len;
    hs.push(11);
    hs.extend_from_slice(&[
        ((msg_len >> 16) & 0xFF) as u8,
        ((msg_len >> 8) & 0xFF) as u8,
        (msg_len & 0xFF) as u8,
    ]);
    hs.extend_from_slice(&[
        ((list_len >> 16) & 0xFF) as u8,
        ((list_len >> 8) & 0xFF) as u8,
        (list_len & 0xFF) as u8,
    ]);
    hs.extend_from_slice(&[
        ((clen >> 16) & 0xFF) as u8,
        ((clen >> 8) & 0xFF) as u8,
        (clen & 0xFF) as u8,
    ]);
    hs.extend_from_slice(cert_der);
    hs.extend_from_slice(&[14, 0, 0, 0]);

    let mut rec = vec![0x16, 0x03, 0x03];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

#[test]
fn refused_connection_short_circuits_extensive_catalog() {
    let Some(ip) = detect_local_private_ip() else {
        return;
    };
    // Bind and immediately drop to obtain a guaranteed closed/refused local port
    let ephemeral = TcpListener::bind(SocketAddr::new(ip, 0)).unwrap();
    let closed_addr = ephemeral.local_addr().unwrap();
    drop(ephemeral);

    let rules = RulesEngine::load_embedded().unwrap();
    let mut limiter = RateLimiter::new(50);
    let mut findings = Vec::new();

    let raw_target = closed_addr.to_string();
    let addrs = [closed_addr];
    let outcome = scan_resolved_target_candidates(
        &TargetScanRequest {
            raw_target: &raw_target,
            sni_host: None,
            candidate_addrs: &addrs,
            mode: ScanMode::Extensive,
            ip_policy: IpPolicy::AllowEnterprisePrivate,
            force_ssh: false,
            // Use the 3000ms CLI default so Windows Winsock (~2s local SYN retry before WSAECONNREFUSED)
            // delivers ConnectionRefused instead of timing out prematurely at 500ms; Linux/macOS return in <1ms.
            timeout: Duration::from_millis(3000),
            max_handshake_bytes: MAX_HANDSHAKE_BYTES,
        },
        &mut ScanRuntime {
            limiter: &mut limiter,
            epoch: Instant::now(),
            rules: &rules,
            findings: &mut findings,
        },
    );

    // Must spend ONLY 1 slot on a refused port, NOT 9 slots!
    assert_eq!(outcome.connections_used, 1);
    assert!(outcome.answered_addr.is_none());
    assert!(outcome
        .skipped_or_error
        .as_deref()
        .unwrap_or_default()
        .contains("refused"));
}

#[test]
fn timeout_respects_documented_cap() {
    let rules = RulesEngine::load_embedded().unwrap();
    let mut limiter = RateLimiter::new(50);
    let mut findings = Vec::new();

    // Unroutable/unassigned TEST RFC 1918 / ULA addresses: either ConnectUnreachable (1 attempt)
    // or ConnectTimedOut (capped at MAX_CONNECT_TIMEOUT_ATTEMPTS_PER_TARGET = 2 attempts).
    let blackhole_a = SocketAddr::new(IpAddr::V6("fd99:dead:beef::1".parse().unwrap()), 65431);
    let blackhole_b = SocketAddr::new(IpAddr::V6("fd99:dead:beef::2".parse().unwrap()), 65431);
    let blackhole_c = SocketAddr::new(IpAddr::V6("fd99:dead:beef::3".parse().unwrap()), 65431);

    let addrs = [blackhole_a, blackhole_b, blackhole_c];
    let outcome = scan_resolved_target_candidates(
        &TargetScanRequest {
            raw_target: "blackhole.lab.internal:65431",
            sni_host: Some("blackhole.lab.internal"),
            candidate_addrs: &addrs,
            mode: ScanMode::Extensive,
            ip_policy: IpPolicy::AllowEnterprisePrivate,
            force_ssh: false,
            timeout: Duration::from_millis(120),
            max_handshake_bytes: MAX_HANDSHAKE_BYTES,
        },
        &mut ScanRuntime {
            limiter: &mut limiter,
            epoch: Instant::now(),
            rules: &rules,
            findings: &mut findings,
        },
    );

    assert!(outcome.answered_addr.is_none());
    // If timeouts occurred, capped at <= 2; if host kernel immediately returned ENETUNREACH on all 3, <= 3 (never 9..=12).
    assert!(outcome.connections_used <= 3);
    let _ = MAX_CONNECT_TIMEOUT_ATTEMPTS_PER_TARGET;
}

#[test]
fn protocol_rejection_does_not_short_circuit_remaining_probes() {
    let Some(ip) = detect_local_private_ip() else {
        return;
    };
    let listener = TcpListener::bind(SocketAddr::new(ip, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let cert_der = build_synthetic_x509_der_rsa2048();

    thread::spawn(move || {
        // Probe #1 (Primary): accept TCP, read ClientHello, send fatal protocol_version TLS Alert!
        if let Ok((mut s1, _)) = listener.accept() {
            let mut b = [0u8; 2048];
            let _ = s1.read(&mut b);
            let _ = s1.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46]);
            let _ = s1.flush();
        }
        // Probe #2 (Audit Static-RSA): accept TCP, read ClientHello, succeed with TLS 1.2 Static-RSA!
        if let Ok((mut s2, _)) = listener.accept() {
            let mut b = [0u8; 2048];
            let _ = s2.read(&mut b);
            let rec = build_tls12_record_with_cipher(0x009C, &cert_der);
            let _ = s2.write_all(&rec);
            let _ = s2.flush();
        }
    });

    let rules = RulesEngine::load_embedded().unwrap();
    let mut limiter = RateLimiter::new(50);
    let mut findings = Vec::new();

    let raw_target = addr.to_string();
    let addrs = [addr];
    let outcome = scan_resolved_target_candidates(
        &TargetScanRequest {
            raw_target: &raw_target,
            sni_host: None,
            candidate_addrs: &addrs,
            mode: ScanMode::Audit,
            ip_policy: IpPolicy::AllowEnterprisePrivate,
            force_ssh: false,
            timeout: Duration::from_secs(2),
            max_handshake_bytes: MAX_HANDSHAKE_BYTES,
        },
        &mut ScanRuntime {
            limiter: &mut limiter,
            epoch: Instant::now(),
            rules: &rules,
            findings: &mut findings,
        },
    );

    assert_eq!(outcome.connections_used, 2);
    assert_eq!(
        outcome.answered_addr.as_deref(),
        Some(addr.to_string().as_str())
    );
    assert_eq!(outcome.tls_probes.len(), 1);
    assert_eq!(
        outcome.tls_probes[0].cipher.iana_name,
        "TLS_RSA_WITH_AES_128_GCM_SHA256"
    );
    assert!(findings.iter().any(|f| f.finding_id == "STATIC-RSA-TLS12"));
}

#[test]
fn ipv6_failure_falls_back_to_ipv4_preserving_sni_and_recording_answered_addr() {
    let Some(ip_v4) = detect_local_private_ip() else {
        return;
    };
    let listener = TcpListener::bind(SocketAddr::new(ip_v4, 0)).unwrap();
    let v4_addr = listener.local_addr().unwrap();
    let cert_der = build_synthetic_x509_der_rsa2048();
    let captured_ch = Arc::new(Mutex::new(Vec::new()));
    let captured_clone = Arc::clone(&captured_ch);

    thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).unwrap_or(0);
            *captured_clone.lock().unwrap() = buf[..n].to_vec();
            let rec = build_tls12_record_with_cipher(0xC02F, &cert_der);
            let _ = stream.write_all(&rec);
            let _ = stream.flush();
        }
    });

    // Candidate 0: Unreachable/refused ULA IPv6 address; Candidate 1: Live IPv4 test listener
    let dead_v6 = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0xfd00, 0x1234, 0, 0, 0, 0, 0, 0x99)),
        v4_addr.port(),
    );

    let rules = RulesEngine::load_embedded().unwrap();
    let mut limiter = RateLimiter::new(50);
    let mut findings = Vec::new();

    let raw_target = format!("dualstack.lab.internal:{}", v4_addr.port());
    let addrs = [dead_v6, v4_addr];
    let outcome = scan_resolved_target_candidates(
        &TargetScanRequest {
            raw_target: &raw_target,
            sni_host: Some("dualstack.lab.internal"),
            candidate_addrs: &addrs,
            mode: ScanMode::Audit,
            ip_policy: IpPolicy::AllowEnterprisePrivate,
            force_ssh: false,
            timeout: Duration::from_millis(400),
            max_handshake_bytes: MAX_HANDSHAKE_BYTES,
        },
        &mut ScanRuntime {
            limiter: &mut limiter,
            epoch: Instant::now(),
            rules: &rules,
            findings: &mut findings,
        },
    );

    assert_eq!(
        outcome.answered_addr.as_deref(),
        Some(v4_addr.to_string().as_str())
    );
    assert!(!outcome.tls_probes.is_empty());

    // Verify original hostname was preserved in ClientHello SNI extension!
    let ch_bytes = captured_ch.lock().unwrap();
    assert!(
        ch_bytes
            .windows(b"dualstack.lab.internal".len())
            .any(|w| w == b"dualstack.lab.internal"),
        "SNI hostname missing from fallback IPv4 ClientHello"
    );
}

fn hkdf_expand_label_sha256(
    hkdf: &Hkdf<Sha256>,
    label: &[u8],
    ctx: &[u8],
    out_len: usize,
) -> Vec<u8> {
    let full_len = 6 + label.len();
    let mut info = Vec::with_capacity(4 + full_len + ctx.len());
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push(full_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(ctx.len() as u8);
    info.extend_from_slice(ctx);
    let mut okm = vec![0u8; out_len];
    hkdf.expand(&info, &mut okm).unwrap();
    okm
}

/// Spawns a real TLS 1.3 `X25519MLKEM768` (`0x11EC`) hybrid server that splits `EncryptedExtensions`
/// and `Certificate` across **5 separate `0x17` encrypted TLS records** and records any extra bytes
/// sent by the client after `ClientHello` (to verify zero plaintext `close_notify` injection!).
fn spawn_tls13_hybrid_five_record_server(bind_ip: IpAddr) -> (SocketAddr, Arc<Mutex<Vec<u8>>>) {
    spawn_tls13_hybrid_five_record_server_with_delay(bind_ip, 5)
}

fn spawn_tls13_hybrid_five_record_server_with_delay(
    bind_ip: IpAddr,
    inter_record_delay_ms: u64,
) -> (SocketAddr, Arc<Mutex<Vec<u8>>>) {
    let listener = TcpListener::bind(SocketAddr::new(bind_ip, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let cert_der = build_synthetic_x509_der_rsa2048();
    let trailing_client_bytes = Arc::new(Mutex::new(Vec::new()));
    let trailing_clone = Arc::clone(&trailing_client_bytes);

    thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));

        // Read full ClientHello record
        let mut hdr = [0u8; 5];
        if stream.read_exact(&mut hdr).is_err() {
            return;
        }
        let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        let mut ch_hs = vec![0u8; rlen];
        if stream.read_exact(&mut ch_hs).is_err() {
            return;
        }

        // Extract X25519MLKEM768 (0x11EC) 1216-byte client share from ClientHello
        let client_hybrid_share = extract_group_share_from_ch(&ch_hs, 0x11EC)
            .expect("client must offer 0x11EC X25519MLKEM768 share");
        assert_eq!(client_hybrid_share.len(), 1216);

        let ek_slice = &client_hybrid_share[..1184];
        let cli_x25519_bytes: [u8; 32] = client_hybrid_share[1184..1216].try_into().unwrap();

        let ek_arr = EncapsulationKey::<MlKem768Params>::from_bytes(ek_slice.try_into().unwrap());
        let mut rng = OsRng;
        let (ct, mlkem_ss) = ek_arr.encapsulate(&mut rng).unwrap();

        let srv_x25519_sec = X25519Secret::random();
        let srv_x25519_pub = X25519PublicKey::from(&srv_x25519_sec).to_bytes();
        let x25519_ss = srv_x25519_sec.diffie_hellman(&X25519PublicKey::from(cli_x25519_bytes));

        // Server share = ML-KEM ct (1088B) || X25519 pub (32B) = 1120B
        let mut srv_share = Vec::with_capacity(1120);
        srv_share.extend_from_slice(ct.as_slice());
        srv_share.extend_from_slice(&srv_x25519_pub);

        let mut combined_ss = Vec::with_capacity(64);
        combined_ss.extend_from_slice(mlkem_ss.as_slice());
        combined_ss.extend_from_slice(x25519_ss.as_bytes());

        // Build TLS 1.3 ServerHello (cipher 0x1301 = TLS_AES_128_GCM_SHA256, supported_versions=0x0304, key_share=0x11EC)
        let mut exts = Vec::new();
        exts.extend_from_slice(&0x002B_u16.to_be_bytes());
        exts.extend_from_slice(&2u16.to_be_bytes());
        exts.extend_from_slice(&0x0304_u16.to_be_bytes());

        exts.extend_from_slice(&0x0033_u16.to_be_bytes());
        exts.extend_from_slice(&((4 + srv_share.len()) as u16).to_be_bytes());
        exts.extend_from_slice(&0x11EC_u16.to_be_bytes());
        exts.extend_from_slice(&(srv_share.len() as u16).to_be_bytes());
        exts.extend_from_slice(&srv_share);

        let mut sh_body = Vec::new();
        sh_body.extend_from_slice(&[0x03, 0x03]);
        sh_body.extend_from_slice(&[0x44; 32]);
        sh_body.push(0x00); // empty session_id
        sh_body.extend_from_slice(&0x1301_u16.to_be_bytes());
        sh_body.push(0x00);
        sh_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        sh_body.extend_from_slice(&exts);

        assert!(parse_server_hello_body(&sh_body).is_ok());

        let mut sh_hs = vec![0x02];
        let sh_len = sh_body.len();
        sh_hs.extend_from_slice(&[
            ((sh_len >> 16) & 0xFF) as u8,
            ((sh_len >> 8) & 0xFF) as u8,
            (sh_len & 0xFF) as u8,
        ]);
        sh_hs.extend_from_slice(&sh_body);

        let mut sh_rec = vec![0x16, 0x03, 0x03];
        sh_rec.extend_from_slice(&(sh_hs.len() as u16).to_be_bytes());
        sh_rec.extend_from_slice(&sh_hs);

        // Derive server_handshake_traffic_secret
        let empty_hash = Sha256::digest([]);
        let (_, early) = Hkdf::<Sha256>::extract(Some(&[0u8; 32]), &[0u8; 32]);
        let derived = hkdf_expand_label_sha256(&early, b"derived", &empty_hash, 32);
        let (_, hs_sec) = Hkdf::<Sha256>::extract(Some(&derived), &combined_ss);
        let mut tr = Sha256::new();
        tr.update(&ch_hs);
        tr.update(&sh_hs);
        let ch_sh_hash = tr.finalize();
        let s_hs = hkdf_expand_label_sha256(&hs_sec, b"s hs traffic", &ch_sh_hash, 32);
        let s_hs_prk = Hkdf::<Sha256>::from_prk(&s_hs).unwrap();
        let key = hkdf_expand_label_sha256(&s_hs_prk, b"key", &[], 16);
        let iv: [u8; 12] = hkdf_expand_label_sha256(&s_hs_prk, b"iv", &[], 12)
            .try_into()
            .unwrap();

        // Build plaintext handshake stream: EncryptedExtensions (type 8) + Certificate (type 11)
        let mut hs_plain = Vec::new();
        // EncryptedExtensions: empty extensions list (2 zero bytes)
        hs_plain.extend_from_slice(&[8, 0, 0, 2, 0, 0]);

        // TLS 1.3 Certificate: context_len(1=0) + cert_list_len(3) + [cert_len(3) + cert_der + ext_len(2=0)]
        let clen = cert_der.len();
        let entry_len = 3 + clen + 2;
        let cert_msg_len = 1 + 3 + entry_len;
        hs_plain.push(11);
        hs_plain.extend_from_slice(&[
            ((cert_msg_len >> 16) & 0xFF) as u8,
            ((cert_msg_len >> 8) & 0xFF) as u8,
            (cert_msg_len & 0xFF) as u8,
        ]);
        hs_plain.push(0); // certificate_request_context len = 0
        hs_plain.extend_from_slice(&[
            ((entry_len >> 16) & 0xFF) as u8,
            ((entry_len >> 8) & 0xFF) as u8,
            (entry_len & 0xFF) as u8,
        ]);
        hs_plain.extend_from_slice(&[
            ((clen >> 16) & 0xFF) as u8,
            ((clen >> 8) & 0xFF) as u8,
            (clen & 0xFF) as u8,
        ]);
        hs_plain.extend_from_slice(&cert_der);
        hs_plain.extend_from_slice(&[0, 0]); // CertificateEntry extensions = 0

        // Split `hs_plain` across 5 separate AEAD TLS 1.3 records (>= 4 records!)
        let chunk_size = (hs_plain.len() / 5).max(1);
        let slices: Vec<&[u8]> = hs_plain.chunks(chunk_size).collect();
        assert!(
            slices.len() >= 5,
            "expected at least 5 encrypted TLS 1.3 records"
        );

        let _ = stream.write_all(&sh_rec);
        let cipher = Aes128Gcm::new_from_slice(&key).unwrap();
        for (seq, part) in slices.iter().enumerate() {
            let mut inner = part.to_vec();
            inner.push(0x16); // inner ContentType::Handshake
            let total_ct_len = inner.len() + 16;
            let aad = [
                0x17u8,
                0x03,
                0x03,
                ((total_ct_len >> 8) & 0xFF) as u8,
                (total_ct_len & 0xFF) as u8,
            ];
            let mut nonce = iv;
            let sb = (seq as u64).to_be_bytes();
            for i in 0..8 {
                nonce[4 + i] ^= sb[i];
            }
            let tag = cipher
                .encrypt_in_place_detached(AesNonce::from_slice(&nonce), &aad, &mut inner)
                .unwrap();
            inner.extend_from_slice(&tag);

            let mut rec = Vec::with_capacity(5 + inner.len());
            rec.extend_from_slice(&aad);
            rec.extend_from_slice(&inner);
            let _ = stream.write_all(&rec);
            let _ = stream.flush();
            thread::sleep(Duration::from_millis(inter_record_delay_ms)); // Force separate TCP reads!
        }

        // Read until client closes socket to verify ZERO plaintext close_notify bytes were sent!
        let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
        let mut extra = Vec::new();
        let _ = stream.read_to_end(&mut extra);
        *trailing_clone.lock().unwrap() = extra;
    });

    (addr, trailing_client_bytes)
}

fn extract_group_share_from_ch(ch_hs: &[u8], target_group: u16) -> Option<Vec<u8>> {
    let msgs = split_handshake_messages(ch_hs).ok()?;
    let (_, body, _) = msgs.first().copied()?;
    let sid_len = *body.get(34)? as usize;
    let mut pos = 35 + sid_len;
    let cs_len = u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]) as usize;
    pos += 2 + cs_len;
    let comp_len = *body.get(pos)? as usize;
    pos += 1 + comp_len;
    let exts_len = u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]) as usize;
    pos += 2;
    let end = pos + exts_len;
    while pos + 4 <= end {
        let etype = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let elen = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if etype == 0x0033 {
            let mut kpos = pos + 2; // skip client_shares outer length
            let kend = pos + elen;
            while kpos + 4 <= kend {
                let grp = u16::from_be_bytes([body[kpos], body[kpos + 1]]);
                let klen = u16::from_be_bytes([body[kpos + 2], body[kpos + 3]]) as usize;
                kpos += 4;
                if grp == target_group {
                    return Some(body[kpos..kpos + klen].to_vec());
                }
                kpos += klen;
            }
        }
        pos += elen;
    }
    None
}

#[test]
fn tls13_hybrid_five_record_certificate_reassembles_and_sends_no_plaintext_alert() {
    let Some(ip) = detect_local_private_ip() else {
        return;
    };
    let (addr, trailing_bytes) = spawn_tls13_hybrid_five_record_server(ip);

    let rules = RulesEngine::load_embedded().unwrap();
    let mut limiter = RateLimiter::new(50);
    let mut findings = Vec::new();

    let raw_target = addr.to_string();
    let addrs = [addr];
    let outcome = scan_resolved_target_candidates(
        &TargetScanRequest {
            raw_target: &raw_target,
            sni_host: None,
            candidate_addrs: &addrs,
            mode: ScanMode::Fast,
            ip_policy: IpPolicy::AllowEnterprisePrivate,
            force_ssh: false,
            timeout: Duration::from_secs(3),
            max_handshake_bytes: MAX_HANDSHAKE_BYTES,
        },
        &mut ScanRuntime {
            limiter: &mut limiter,
            epoch: Instant::now(),
            rules: &rules,
            findings: &mut findings,
        },
    );

    assert_eq!(outcome.connections_used, 1);
    assert_eq!(outcome.tls_probes.len(), 1);
    let p = &outcome.tls_probes[0];
    assert!(p.is_pqc_hybrid_kex);
    assert_eq!(p.negotiated_group.as_deref(), Some("X25519MLKEM768"));
    assert_eq!(p.cert_status, CertCollectionStatus::Complete);
    assert_eq!(p.certificates.len(), 1);
    assert!(p.certificates[0]
        .subject
        .as_deref()
        .unwrap_or_default()
        .contains("pqc-reassembly.internal"));

    // Verify zero plaintext close_notify alert bytes were injected after ServerHello!
    thread::sleep(Duration::from_millis(50));
    assert!(
        trailing_bytes.lock().unwrap().is_empty(),
        "scanner injected unexpected post-ClientHello bytes into TLS 1.3 connection!"
    );
}

#[test]
fn tls13_certificate_hitting_byte_limit_reports_incomplete_not_empty() {
    let Some(ip) = detect_local_private_ip() else {
        return;
    };
    let (addr, _) = spawn_tls13_hybrid_five_record_server(ip);

    let rules = RulesEngine::load_embedded().unwrap();
    let mut limiter = RateLimiter::new(50);
    let mut findings = Vec::new();

    // Set max_handshake_bytes = 1400: enough for 1200B ServerHello + 1st small encrypted record,
    // cutting off mid-Certificate so we verify `Incomplete` status is reported!
    let raw_target = addr.to_string();
    let addrs = [addr];
    let outcome = scan_resolved_target_candidates(
        &TargetScanRequest {
            raw_target: &raw_target,
            sni_host: None,
            candidate_addrs: &addrs,
            mode: ScanMode::Fast,
            ip_policy: IpPolicy::AllowEnterprisePrivate,
            force_ssh: false,
            timeout: Duration::from_secs(3),
            max_handshake_bytes: 1400,
        },
        &mut ScanRuntime {
            limiter: &mut limiter,
            epoch: Instant::now(),
            rules: &rules,
            findings: &mut findings,
        },
    );

    assert_eq!(outcome.tls_probes.len(), 1);
    let p = &outcome.tls_probes[0];
    assert!(p.is_pqc_hybrid_kex);
    assert!(
        matches!(p.cert_status, CertCollectionStatus::Incomplete { .. }),
        "expected Incomplete cert_status, got {:?}",
        p.cert_status
    );
    let note = p.tls13_cert_stub_note.as_deref().unwrap_or_default();
    assert!(
        note.contains("INCOMPLETE"),
        "missing INCOMPLETE marker in: {note}"
    );
    assert!(
        note.contains("byte limit"),
        "missing byte limit context in: {note}"
    );
}

#[test]
fn tls13_certificate_hitting_read_deadline_reports_incomplete_not_empty() {
    let Some(ip) = detect_local_private_ip() else {
        return;
    };
    // 5 encrypted records spaced 120ms apart (~600ms total) with a 250ms probe timeout
    let (addr, _) = spawn_tls13_hybrid_five_record_server_with_delay(ip, 120);

    let rules = RulesEngine::load_embedded().unwrap();
    let mut limiter = RateLimiter::new(50);
    let mut findings = Vec::new();

    let raw_target = addr.to_string();
    let addrs = [addr];
    let outcome = scan_resolved_target_candidates(
        &TargetScanRequest {
            raw_target: &raw_target,
            sni_host: None,
            candidate_addrs: &addrs,
            mode: ScanMode::Fast,
            ip_policy: IpPolicy::AllowEnterprisePrivate,
            force_ssh: false,
            timeout: Duration::from_millis(250),
            max_handshake_bytes: MAX_HANDSHAKE_BYTES,
        },
        &mut ScanRuntime {
            limiter: &mut limiter,
            epoch: Instant::now(),
            rules: &rules,
            findings: &mut findings,
        },
    );

    assert_eq!(outcome.tls_probes.len(), 1);
    let p = &outcome.tls_probes[0];
    assert!(p.is_pqc_hybrid_kex);
    assert!(
        matches!(p.cert_status, CertCollectionStatus::Incomplete { .. }),
        "expected Incomplete cert_status on read deadline, got {:?}",
        p.cert_status
    );
    let note = p.tls13_cert_stub_note.as_deref().unwrap_or_default();
    assert!(
        note.contains("INCOMPLETE"),
        "missing INCOMPLETE marker in: {note}"
    );
    assert!(
        note.contains("deadline"),
        "missing read deadline context in: {note}"
    );
}

#[test]
fn tls13_hello_retry_request_p256_completes_on_single_connection_and_decrypts_cert() {
    use p256::ecdh::EphemeralSecret as P256EphemeralSecret;
    use p256::elliptic_curve::sec1::ToSec1Point;
    use p256::elliptic_curve::Generate;
    use p256::PublicKey as P256PublicKey;
    use sentinel_verified::tls_wire::{GROUP_SECP256R1, HELLO_RETRY_REQUEST_RANDOM};

    let Some(ip) = detect_local_private_ip() else {
        return;
    };
    let listener = TcpListener::bind(SocketAddr::new(ip, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let cert_der = build_synthetic_x509_der_rsa2048();

    thread::spawn(move || {
        // Accept ONLY ONE TCP connection — HRR retry MUST occur on the same socket!
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));

        // 1. Read ClientHello1
        let mut hdr1 = [0u8; 5];
        if stream.read_exact(&mut hdr1).is_err() {
            return;
        }
        let len1 = u16::from_be_bytes([hdr1[3], hdr1[4]]) as usize;
        let mut ch1_hs = vec![0u8; len1];
        if stream.read_exact(&mut ch1_hs).is_err() {
            return;
        }
        // Extract legacy_session_id from ClientHello1 body (`ch1_hs[4..]`)
        let sid_len = ch1_hs[4 + 34] as usize;
        let sid = ch1_hs[4 + 35..4 + 35 + sid_len].to_vec();

        // 2. Build & send HelloRetryRequest asking for secp256r1 (0x0017) + cookie (0x002C)
        let cookie_val = b"fips-p256-hrr-cookie";
        let mut hrr_exts = Vec::new();
        // supported_versions = 0x0304
        hrr_exts.extend_from_slice(&[0x00, 0x2B, 0x00, 0x02, 0x03, 0x04]);
        // cookie (0x002C): ext_len = 2 + cookie_len, inner u16 cookie_len + bytes
        let cookie_ext_len = (2 + cookie_val.len()) as u16;
        hrr_exts.extend_from_slice(&0x002C_u16.to_be_bytes());
        hrr_exts.extend_from_slice(&cookie_ext_len.to_be_bytes());
        hrr_exts.extend_from_slice(&(cookie_val.len() as u16).to_be_bytes());
        hrr_exts.extend_from_slice(cookie_val);
        // key_share (0x0033) HRR format: 2-byte selected_group = 0x0017 (secp256r1)
        hrr_exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x02]);
        hrr_exts.extend_from_slice(&GROUP_SECP256R1.to_be_bytes());

        let mut hrr_body = Vec::new();
        hrr_body.extend_from_slice(&[0x03, 0x03]);
        hrr_body.extend_from_slice(&HELLO_RETRY_REQUEST_RANDOM);
        hrr_body.push(sid.len() as u8);
        hrr_body.extend_from_slice(&sid);
        hrr_body.extend_from_slice(&0x1301_u16.to_be_bytes());
        hrr_body.push(0x00);
        hrr_body.extend_from_slice(&(hrr_exts.len() as u16).to_be_bytes());
        hrr_body.extend_from_slice(&hrr_exts);

        let mut hrr_hs = vec![0x02];
        let hrr_blen = hrr_body.len();
        hrr_hs.extend_from_slice(&[
            ((hrr_blen >> 16) & 0xFF) as u8,
            ((hrr_blen >> 8) & 0xFF) as u8,
            (hrr_blen & 0xFF) as u8,
        ]);
        hrr_hs.extend_from_slice(&hrr_body);

        let mut hrr_wire = vec![0x16, 0x03, 0x03];
        hrr_wire.extend_from_slice(&(hrr_hs.len() as u16).to_be_bytes());
        hrr_wire.extend_from_slice(&hrr_hs);
        // Include middlebox compatibility ChangeCipherSpec record
        hrr_wire.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        if stream.write_all(&hrr_wire).is_err() || stream.flush().is_err() {
            return;
        }

        // 3. Read ClientHello2 on the SAME stream (skipping optional client middlebox CCS 0x14)
        let ch2_hs = loop {
            let mut hdr2 = [0u8; 5];
            if stream.read_exact(&mut hdr2).is_err() {
                return;
            }
            let rlen2 = u16::from_be_bytes([hdr2[3], hdr2[4]]) as usize;
            let mut payload2 = vec![0u8; rlen2];
            if stream.read_exact(&mut payload2).is_err() {
                return;
            }
            if hdr2[0] == 0x16 {
                break payload2;
            }
        };

        // Verify ClientHello2 echoed our cookie AND provided a 65-byte P-256 key_share!
        assert!(
            ch2_hs.windows(cookie_val.len()).any(|w| w == cookie_val),
            "ClientHello2 did not echo HRR cookie"
        );
        let Some(client_p256_bytes) = extract_group_share_from_ch(&ch2_hs, GROUP_SECP256R1) else {
            return;
        };
        let Ok(client_p256_pub) = P256PublicKey::from_sec1_bytes(&client_p256_bytes) else {
            return;
        };

        // 4. Generate server P-256 ephemeral keypair & ECDH shared secret
        let server_sk = P256EphemeralSecret::generate();
        let server_pk_sec1 = P256PublicKey::from(&server_sk)
            .to_sec1_point(false)
            .as_bytes()
            .to_vec();
        let shared_secret = server_sk.diffie_hellman(&client_p256_pub);

        // 5. Build ServerHello2
        let mut sh2_exts = Vec::new();
        sh2_exts.extend_from_slice(&[0x00, 0x2B, 0x00, 0x02, 0x03, 0x04]);
        let ks2_len = (4 + server_pk_sec1.len()) as u16;
        sh2_exts.extend_from_slice(&0x0033_u16.to_be_bytes());
        sh2_exts.extend_from_slice(&ks2_len.to_be_bytes());
        sh2_exts.extend_from_slice(&GROUP_SECP256R1.to_be_bytes());
        sh2_exts.extend_from_slice(&(server_pk_sec1.len() as u16).to_be_bytes());
        sh2_exts.extend_from_slice(&server_pk_sec1);

        let mut sh2_body = Vec::new();
        sh2_body.extend_from_slice(&[0x03, 0x03]);
        sh2_body.extend_from_slice(&[0x77; 32]);
        sh2_body.push(sid.len() as u8);
        sh2_body.extend_from_slice(&sid);
        sh2_body.extend_from_slice(&0x1301_u16.to_be_bytes());
        sh2_body.push(0x00);
        sh2_body.extend_from_slice(&(sh2_exts.len() as u16).to_be_bytes());
        sh2_body.extend_from_slice(&sh2_exts);

        let mut sh2_hs = vec![0x02];
        let sh2_blen = sh2_body.len();
        sh2_hs.extend_from_slice(&[
            ((sh2_blen >> 16) & 0xFF) as u8,
            ((sh2_blen >> 8) & 0xFF) as u8,
            (sh2_blen & 0xFF) as u8,
        ]);
        sh2_hs.extend_from_slice(&sh2_body);

        // 6. Compute RFC 8446 §4.4.1 synthetic `message_hash` transcript!
        let ch1_hash = Sha256::digest(&ch1_hs);
        let mut th = Sha256::new();
        th.update([0xFE, 0x00, 0x00, 32]);
        th.update(ch1_hash);
        th.update(&hrr_hs);
        th.update(&ch2_hs);
        th.update(&sh2_hs);
        let transcript_hash = th.finalize();

        let zeros = [0u8; 32];
        let (_, early_hkdf) = Hkdf::<Sha256>::extract(Some(&zeros), &zeros);
        let empty_hash = Sha256::digest([]);
        let derived = hkdf_expand_label_sha256(&early_hkdf, b"derived", &empty_hash, 32);
        let (_, hs_hkdf) =
            Hkdf::<Sha256>::extract(Some(&derived), shared_secret.raw_secret_bytes());
        let s_hs_traffic =
            hkdf_expand_label_sha256(&hs_hkdf, b"s hs traffic", &transcript_hash, 32);
        let s_hkdf = Hkdf::<Sha256>::from_prk(&s_hs_traffic).unwrap();
        let key = hkdf_expand_label_sha256(&s_hkdf, b"key", &[], 16);
        let iv = hkdf_expand_label_sha256(&s_hkdf, b"iv", &[], 12);
        let aead = Aes128Gcm::new_from_slice(&key).unwrap();

        // EncryptedExtensions (0x08) + Certificate (0x0B)
        let mut plain_hs = vec![0x08, 0x00, 0x00, 0x02, 0x00, 0x00];
        let clen = cert_der.len();
        let entry_len = 3 + clen + 2;
        let msg_len = 1 + 3 + entry_len;
        plain_hs.push(11);
        plain_hs.extend_from_slice(&[
            ((msg_len >> 16) & 0xFF) as u8,
            ((msg_len >> 8) & 0xFF) as u8,
            (msg_len & 0xFF) as u8,
        ]);
        plain_hs.push(0x00); // cert_request_context len = 0
        plain_hs.extend_from_slice(&[
            ((entry_len >> 16) & 0xFF) as u8,
            ((entry_len >> 8) & 0xFF) as u8,
            (entry_len & 0xFF) as u8,
        ]);
        plain_hs.extend_from_slice(&[
            ((clen >> 16) & 0xFF) as u8,
            ((clen >> 8) & 0xFF) as u8,
            (clen & 0xFF) as u8,
        ]);
        plain_hs.extend_from_slice(&cert_der);
        plain_hs.extend_from_slice(&[0x00, 0x00]); // cert entry extensions

        let mut inner = plain_hs;
        inner.push(0x16); // ContentType::Handshake
        let clen_total = (inner.len() + 16) as u16;
        let aad = [
            0x17u8,
            0x03,
            0x03,
            (clen_total >> 8) as u8,
            (clen_total & 0xFF) as u8,
        ];
        let nonce_arr: [u8; 12] = iv.try_into().unwrap();
        let tag = aead
            .encrypt_in_place_detached(AesNonce::from_slice(&nonce_arr), &aad, &mut inner)
            .unwrap();
        inner.extend_from_slice(&tag);

        let mut sh2_wire = vec![0x16, 0x03, 0x03];
        sh2_wire.extend_from_slice(&(sh2_hs.len() as u16).to_be_bytes());
        sh2_wire.extend_from_slice(&sh2_hs);
        sh2_wire.extend_from_slice(&aad);
        sh2_wire.extend_from_slice(&inner);
        let _ = stream.write_all(&sh2_wire);
        let _ = stream.flush();
    });

    let rules = RulesEngine::load_embedded().unwrap();
    let mut limiter = RateLimiter::new(50);
    let mut findings = Vec::new();
    let raw_target = addr.to_string();
    let addrs = [addr];

    let outcome = scan_resolved_target_candidates(
        &TargetScanRequest {
            raw_target: &raw_target,
            sni_host: Some("pqc-reassembly.internal"),
            candidate_addrs: &addrs,
            mode: ScanMode::Fast,
            ip_policy: IpPolicy::AllowEnterprisePrivate,
            force_ssh: false,
            timeout: Duration::from_secs(3),
            max_handshake_bytes: MAX_HANDSHAKE_BYTES,
        },
        &mut ScanRuntime {
            limiter: &mut limiter,
            epoch: Instant::now(),
            rules: &rules,
            findings: &mut findings,
        },
    );

    assert_eq!(outcome.connections_used, 1);
    assert_eq!(outcome.tls_probes.len(), 1);
    let p = &outcome.tls_probes[0];
    assert_eq!(p.negotiated_version, "TLS 1.3");
    assert_eq!(p.negotiated_group.as_deref(), Some("secp256r1"));
    assert_eq!(
        p.cert_status,
        CertCollectionStatus::Complete,
        "expected Complete after HRR retry, got {:?}",
        p.cert_status
    );
    assert_eq!(p.certificates.len(), 1);
}

fn hkdf_expand_label_sha384(
    hkdf: &Hkdf<sha2::Sha384>,
    label: &[u8],
    ctx: &[u8],
    out_len: usize,
) -> Vec<u8> {
    let full_len = 6 + label.len();
    let mut info = Vec::with_capacity(4 + full_len + ctx.len());
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push(full_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(ctx.len() as u8);
    info.extend_from_slice(ctx);
    let mut okm = vec![0u8; out_len];
    hkdf.expand(&info, &mut okm).unwrap();
    okm
}

#[test]
fn tls13_hello_retry_request_pqc_hybrids_mlkem_and_p384_decrypt_on_single_connection() {
    use aes_gcm::Aes256Gcm;
    use ml_kem::MlKem1024Params;
    use p256::ecdh::EphemeralSecret as P256EphemeralSecret;
    use p256::elliptic_curve::sec1::ToSec1Point as _;
    use p256::elliptic_curve::Generate;
    use p256::PublicKey as P256PublicKey;
    use p384::ecdh::EphemeralSecret as P384EphemeralSecret;
    use p384::PublicKey as P384PublicKey;
    use sentinel_core::cipher_catalog::PqcKexMode;
    use sentinel_verified::tls_wire::{
        GROUP_MLKEM768, GROUP_SECP256R1_MLKEM768, GROUP_SECP384R1, GROUP_SECP384R1_MLKEM1024,
        HELLO_RETRY_REQUEST_RANDOM,
    };
    use sha2::Sha384;

    let Some(ip) = detect_local_private_ip() else {
        return;
    };

    let cases: &[(u16, &str, u16, PqcKexMode, bool)] = &[
        (
            GROUP_SECP256R1_MLKEM768,
            "SecP256r1MLKEM768",
            0x1301,
            PqcKexMode::Hybrid,
            true,
        ),
        (
            GROUP_SECP384R1_MLKEM1024,
            "SecP384r1MLKEM1024",
            0x1302,
            PqcKexMode::Hybrid,
            true,
        ),
        (
            GROUP_MLKEM768,
            "MLKEM768",
            0x1301,
            PqcKexMode::PurePqc,
            true,
        ),
        (
            GROUP_SECP384R1,
            "secp384r1",
            0x1302,
            PqcKexMode::None,
            false,
        ),
    ];

    for &(group_code, expected_name, cipher_code, expected_mode, expected_pqc_ready) in cases {
        let listener = TcpListener::bind(SocketAddr::new(ip, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let cert_der = build_synthetic_x509_der_rsa2048();

        thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));

            let mut hdr1 = [0u8; 5];
            if stream.read_exact(&mut hdr1).is_err() {
                return;
            }
            let len1 = u16::from_be_bytes([hdr1[3], hdr1[4]]) as usize;
            let mut ch1_hs = vec![0u8; len1];
            if stream.read_exact(&mut ch1_hs).is_err() {
                return;
            }
            let sid_len = ch1_hs[4 + 34] as usize;
            let sid = ch1_hs[4 + 35..4 + 35 + sid_len].to_vec();

            let mut hrr_exts = Vec::new();
            hrr_exts.extend_from_slice(&[0x00, 0x2B, 0x00, 0x02, 0x03, 0x04]);
            hrr_exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x02]);
            hrr_exts.extend_from_slice(&group_code.to_be_bytes());

            let mut hrr_body = Vec::new();
            hrr_body.extend_from_slice(&[0x03, 0x03]);
            hrr_body.extend_from_slice(&HELLO_RETRY_REQUEST_RANDOM);
            hrr_body.push(sid.len() as u8);
            hrr_body.extend_from_slice(&sid);
            hrr_body.extend_from_slice(&cipher_code.to_be_bytes());
            hrr_body.push(0x00);
            hrr_body.extend_from_slice(&(hrr_exts.len() as u16).to_be_bytes());
            hrr_body.extend_from_slice(&hrr_exts);

            let mut hrr_hs = vec![0x02];
            let hrr_blen = hrr_body.len();
            hrr_hs.extend_from_slice(&[
                ((hrr_blen >> 16) & 0xFF) as u8,
                ((hrr_blen >> 8) & 0xFF) as u8,
                (hrr_blen & 0xFF) as u8,
            ]);
            hrr_hs.extend_from_slice(&hrr_body);

            let mut hrr_wire = vec![0x16, 0x03, 0x03];
            hrr_wire.extend_from_slice(&(hrr_hs.len() as u16).to_be_bytes());
            hrr_wire.extend_from_slice(&hrr_hs);
            if stream.write_all(&hrr_wire).is_err() || stream.flush().is_err() {
                return;
            }

            let ch2_hs = loop {
                let mut hdr2 = [0u8; 5];
                if stream.read_exact(&mut hdr2).is_err() {
                    return;
                }
                let rlen2 = u16::from_be_bytes([hdr2[3], hdr2[4]]) as usize;
                let mut payload2 = vec![0u8; rlen2];
                if stream.read_exact(&mut payload2).is_err() {
                    return;
                }
                if hdr2[0] == 0x16 {
                    break payload2;
                }
            };

            let Some(cli_share) = extract_group_share_from_ch(&ch2_hs, group_code) else {
                return;
            };

            let (srv_share, combined_ss) = match group_code {
                GROUP_SECP256R1_MLKEM768 => {
                    assert_eq!(cli_share.len(), 65 + 1184);
                    let cli_pub = P256PublicKey::from_sec1_bytes(&cli_share[..65]).unwrap();
                    let srv_sk = P256EphemeralSecret::generate();
                    let srv_pk = P256PublicKey::from(&srv_sk)
                        .to_sec1_point(false)
                        .as_bytes()
                        .to_vec();
                    let ecdh_ss = srv_sk.diffie_hellman(&cli_pub);

                    let ek = EncapsulationKey::<MlKem768Params>::from_bytes(
                        cli_share[65..].try_into().unwrap(),
                    );
                    let (ct, ml_ss) = ek.encapsulate(&mut OsRng).unwrap();
                    // RFC 10024 §3: NIST ECDH share/secret FIRST, ML-KEM SECOND
                    let mut sh = Vec::with_capacity(65 + 1088);
                    sh.extend_from_slice(&srv_pk);
                    sh.extend_from_slice(ct.as_slice());
                    let mut ss = Vec::with_capacity(64);
                    ss.extend_from_slice(ecdh_ss.raw_secret_bytes());
                    ss.extend_from_slice(ml_ss.as_slice());
                    (sh, ss)
                }
                GROUP_SECP384R1_MLKEM1024 => {
                    assert_eq!(cli_share.len(), 97 + 1568);
                    let cli_pub = P384PublicKey::from_sec1_bytes(&cli_share[..97]).unwrap();
                    let srv_sk = P384EphemeralSecret::generate();
                    let srv_pk = P384PublicKey::from(&srv_sk)
                        .to_sec1_point(false)
                        .as_bytes()
                        .to_vec();
                    let ecdh_ss = srv_sk.diffie_hellman(&cli_pub);

                    let ek = EncapsulationKey::<MlKem1024Params>::from_bytes(
                        cli_share[97..].try_into().unwrap(),
                    );
                    let (ct, ml_ss) = ek.encapsulate(&mut OsRng).unwrap();
                    // RFC 10024 §3: NIST ECDH share/secret FIRST, ML-KEM SECOND
                    let mut sh = Vec::with_capacity(97 + 1568);
                    sh.extend_from_slice(&srv_pk);
                    sh.extend_from_slice(ct.as_slice());
                    let mut ss = Vec::with_capacity(80);
                    ss.extend_from_slice(ecdh_ss.raw_secret_bytes());
                    ss.extend_from_slice(ml_ss.as_slice());
                    (sh, ss)
                }
                GROUP_MLKEM768 => {
                    assert_eq!(cli_share.len(), 1184);
                    let ek = EncapsulationKey::<MlKem768Params>::from_bytes(
                        cli_share.as_slice().try_into().unwrap(),
                    );
                    let (ct, ml_ss) = ek.encapsulate(&mut OsRng).unwrap();
                    (ct.as_slice().to_vec(), ml_ss.as_slice().to_vec())
                }
                GROUP_SECP384R1 => {
                    assert_eq!(cli_share.len(), 97);
                    let cli_pub = P384PublicKey::from_sec1_bytes(&cli_share).unwrap();
                    let srv_sk = P384EphemeralSecret::generate();
                    let srv_pk = P384PublicKey::from(&srv_sk)
                        .to_sec1_point(false)
                        .as_bytes()
                        .to_vec();
                    let ecdh_ss = srv_sk.diffie_hellman(&cli_pub);
                    (srv_pk, ecdh_ss.raw_secret_bytes().to_vec())
                }
                _ => unreachable!(),
            };

            let mut sh2_exts = Vec::new();
            sh2_exts.extend_from_slice(&[0x00, 0x2B, 0x00, 0x02, 0x03, 0x04]);
            let ks2_len = (4 + srv_share.len()) as u16;
            sh2_exts.extend_from_slice(&0x0033_u16.to_be_bytes());
            sh2_exts.extend_from_slice(&ks2_len.to_be_bytes());
            sh2_exts.extend_from_slice(&group_code.to_be_bytes());
            sh2_exts.extend_from_slice(&(srv_share.len() as u16).to_be_bytes());
            sh2_exts.extend_from_slice(&srv_share);

            let mut sh2_body = Vec::new();
            sh2_body.extend_from_slice(&[0x03, 0x03]);
            sh2_body.extend_from_slice(&[0x55; 32]);
            sh2_body.push(sid.len() as u8);
            sh2_body.extend_from_slice(&sid);
            sh2_body.extend_from_slice(&cipher_code.to_be_bytes());
            sh2_body.push(0x00);
            sh2_body.extend_from_slice(&(sh2_exts.len() as u16).to_be_bytes());
            sh2_body.extend_from_slice(&sh2_exts);

            let mut sh2_hs = vec![0x02];
            let sh2_blen = sh2_body.len();
            sh2_hs.extend_from_slice(&[
                ((sh2_blen >> 16) & 0xFF) as u8,
                ((sh2_blen >> 8) & 0xFF) as u8,
                (sh2_blen & 0xFF) as u8,
            ]);
            sh2_hs.extend_from_slice(&sh2_body);

            let mut plain_hs = vec![0x08, 0x00, 0x00, 0x02, 0x00, 0x00];
            let clen = cert_der.len();
            let entry_len = 3 + clen + 2;
            let msg_len = 1 + 3 + entry_len;
            plain_hs.push(11);
            plain_hs.extend_from_slice(&[
                ((msg_len >> 16) & 0xFF) as u8,
                ((msg_len >> 8) & 0xFF) as u8,
                (msg_len & 0xFF) as u8,
            ]);
            plain_hs.push(0x00);
            plain_hs.extend_from_slice(&[
                ((entry_len >> 16) & 0xFF) as u8,
                ((entry_len >> 8) & 0xFF) as u8,
                (entry_len & 0xFF) as u8,
            ]);
            plain_hs.extend_from_slice(&[
                ((clen >> 16) & 0xFF) as u8,
                ((clen >> 8) & 0xFF) as u8,
                (clen & 0xFF) as u8,
            ]);
            plain_hs.extend_from_slice(&cert_der);
            plain_hs.extend_from_slice(&[0x00, 0x00]);

            let mut inner = plain_hs;
            inner.push(0x16);
            let clen_total = (inner.len() + 16) as u16;
            let aad = [
                0x17u8,
                0x03,
                0x03,
                (clen_total >> 8) as u8,
                (clen_total & 0xFF) as u8,
            ];

            if cipher_code == 0x1302 {
                let ch1_hash = Sha384::digest(&ch1_hs);
                let mut th = Sha384::new();
                th.update([0xFE, 0x00, 0x00, 48]);
                th.update(ch1_hash);
                th.update(&hrr_hs);
                th.update(&ch2_hs);
                th.update(&sh2_hs);
                let transcript_hash = th.finalize();

                let zeros = [0u8; 48];
                let (_, early_hkdf) = Hkdf::<Sha384>::extract(Some(&zeros), &zeros);
                let empty_hash = Sha384::digest([]);
                let derived = hkdf_expand_label_sha384(&early_hkdf, b"derived", &empty_hash, 48);
                let (_, hs_hkdf) = Hkdf::<Sha384>::extract(Some(&derived), &combined_ss);
                let s_hs_traffic =
                    hkdf_expand_label_sha384(&hs_hkdf, b"s hs traffic", &transcript_hash, 48);
                let s_hkdf = Hkdf::<Sha384>::from_prk(&s_hs_traffic).unwrap();
                let key = hkdf_expand_label_sha384(&s_hkdf, b"key", &[], 32);
                let iv = hkdf_expand_label_sha384(&s_hkdf, b"iv", &[], 12);
                let aead = Aes256Gcm::new_from_slice(&key).unwrap();
                let nonce_arr: [u8; 12] = iv.try_into().unwrap();
                let tag = aead
                    .encrypt_in_place_detached(AesNonce::from_slice(&nonce_arr), &aad, &mut inner)
                    .unwrap();
                inner.extend_from_slice(&tag);
            } else {
                let ch1_hash = Sha256::digest(&ch1_hs);
                let mut th = Sha256::new();
                th.update([0xFE, 0x00, 0x00, 32]);
                th.update(ch1_hash);
                th.update(&hrr_hs);
                th.update(&ch2_hs);
                th.update(&sh2_hs);
                let transcript_hash = th.finalize();

                let zeros = [0u8; 32];
                let (_, early_hkdf) = Hkdf::<Sha256>::extract(Some(&zeros), &zeros);
                let empty_hash = Sha256::digest([]);
                let derived = hkdf_expand_label_sha256(&early_hkdf, b"derived", &empty_hash, 32);
                let (_, hs_hkdf) = Hkdf::<Sha256>::extract(Some(&derived), &combined_ss);
                let s_hs_traffic =
                    hkdf_expand_label_sha256(&hs_hkdf, b"s hs traffic", &transcript_hash, 32);
                let s_hkdf = Hkdf::<Sha256>::from_prk(&s_hs_traffic).unwrap();
                let key = hkdf_expand_label_sha256(&s_hkdf, b"key", &[], 16);
                let iv = hkdf_expand_label_sha256(&s_hkdf, b"iv", &[], 12);
                let aead = Aes128Gcm::new_from_slice(&key).unwrap();
                let nonce_arr: [u8; 12] = iv.try_into().unwrap();
                let tag = aead
                    .encrypt_in_place_detached(AesNonce::from_slice(&nonce_arr), &aad, &mut inner)
                    .unwrap();
                inner.extend_from_slice(&tag);
            }

            let mut sh2_wire = vec![0x16, 0x03, 0x03];
            sh2_wire.extend_from_slice(&(sh2_hs.len() as u16).to_be_bytes());
            sh2_wire.extend_from_slice(&sh2_hs);
            sh2_wire.extend_from_slice(&aad);
            sh2_wire.extend_from_slice(&inner);
            let _ = stream.write_all(&sh2_wire);
            let _ = stream.flush();
        });

        let rules = RulesEngine::load_embedded().unwrap();
        let mut limiter = RateLimiter::new(50);
        let mut findings = Vec::new();
        let raw_target = addr.to_string();
        let addrs = [addr];

        let outcome = scan_resolved_target_candidates(
            &TargetScanRequest {
                raw_target: &raw_target,
                sni_host: Some("pqc-reassembly.internal"),
                candidate_addrs: &addrs,
                mode: ScanMode::Fast,
                ip_policy: IpPolicy::AllowEnterprisePrivate,
                force_ssh: false,
                timeout: Duration::from_secs(3),
                max_handshake_bytes: MAX_HANDSHAKE_BYTES,
            },
            &mut ScanRuntime {
                limiter: &mut limiter,
                epoch: Instant::now(),
                rules: &rules,
                findings: &mut findings,
            },
        );

        assert_eq!(
            outcome.connections_used, 1,
            "{expected_name} HRR must reuse socket"
        );
        assert_eq!(outcome.tls_probes.len(), 1);
        let p = &outcome.tls_probes[0];
        assert_eq!(p.negotiated_version, "TLS 1.3");
        assert_eq!(p.negotiated_group.as_deref(), Some(expected_name));
        assert_eq!(p.pqc_kex_mode, expected_mode);
        assert_eq!(p.is_pqc_hybrid_kex, expected_pqc_ready);
        assert_eq!(
            p.cert_status,
            CertCollectionStatus::Complete,
            "expected Complete for {expected_name}, got {:?}",
            p.cert_status
        );
        assert_eq!(p.certificates.len(), 1);
    }
}

#[test]
fn real_tcp_listener_counts_accepted_connections_strictly_within_mode_budgets() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let Some(ip) = detect_local_private_ip() else {
        return;
    };

    for (mode, max_expected) in [
        (ScanMode::Fast, 1usize),
        (ScanMode::Audit, 3usize),
        (ScanMode::Extensive, 12usize),
    ] {
        let listener = TcpListener::bind(SocketAddr::new(ip, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_srv = Arc::clone(&accepted);
        let cert_der = build_synthetic_x509_der_rsa2048();

        thread::spawn(move || {
            let _ = listener.set_nonblocking(false);
            for stream_res in listener.incoming() {
                let Ok(mut stream) = stream_res else {
                    break;
                };
                accepted_srv.fetch_add(1, Ordering::SeqCst);
                let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let rec = build_tls12_record_with_cipher(0xC02F, &cert_der);
                let _ = stream.write_all(&rec);
                let _ = stream.flush();
            }
        });

        let rules = RulesEngine::load_embedded().unwrap();
        let mut limiter = RateLimiter::new(100);
        let mut findings = Vec::new();
        let raw_target = addr.to_string();
        let addrs = [addr];

        let outcome = scan_resolved_target_candidates(
            &TargetScanRequest {
                raw_target: &raw_target,
                sni_host: Some("budget-count.internal"),
                candidate_addrs: &addrs,
                mode,
                ip_policy: IpPolicy::AllowEnterprisePrivate,
                force_ssh: false,
                timeout: Duration::from_secs(2),
                max_handshake_bytes: MAX_HANDSHAKE_BYTES,
            },
            &mut ScanRuntime {
                limiter: &mut limiter,
                epoch: Instant::now(),
                rules: &rules,
                findings: &mut findings,
            },
        );

        let actual_tcp_conns = accepted.load(Ordering::SeqCst);
        assert!(
            actual_tcp_conns >= 1,
            "{mode:?} must have opened at least 1 real TCP connection"
        );
        assert!(
            actual_tcp_conns <= max_expected,
            "{mode:?} opened {actual_tcp_conns} real TCP connections, exceeding cap {max_expected}"
        );
        assert_eq!(
            actual_tcp_conns, outcome.connections_used as usize,
            "{mode:?} reported connections_used={} but listener accepted {actual_tcp_conns}",
            outcome.connections_used
        );
    }
}
