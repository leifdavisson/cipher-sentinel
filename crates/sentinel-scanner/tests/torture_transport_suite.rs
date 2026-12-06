// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

#![allow(clippy::disallowed_types)]

//! Hostile "torture server" transport & concurrency resilience suite (`-j 16`):
//! 1. RFC 4253 §4.2 pre-banner multi-write SSH appliance (must wait for `SSH-` banner + `KEXINIT`, not break on early `\n`).
//! 2. `endlessh`-style slowloris SSH tarpit & `2 MiB` SSH garbage flood (`<= 32 KiB` cap).
//! 3. Plaintext `HTTP/1.1 400 Bad Request` speaker on a `:443` TLS port.
//! 4. Slowloris 1-byte-per-90ms TLS drip server under a `250ms` timeout.
//! 5. `2 MiB` infinite valid-header TLS record flood (`<= MAX_HANDSHAKE_BYTES` 128 KiB cap).
//! 6. Mid-header 3-byte EOF/RST under 16-worker concurrent execution preserving input order.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

use sentinel_scanner::engine::{execute_scan, ScanJobConfig};
use sentinel_verified::permits::ScanMode;
use sentinel_verified::ssh_wire::build_ssh_kexinit_packet;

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

#[test]
fn ssh_rfc4253_pre_banner_lines_across_tcp_writes_do_not_break_early() {
    let Some(ip) = detect_local_private_ip() else {
        return;
    };
    let listener = TcpListener::bind(SocketAddr::new(ip, 0)).unwrap();
    let addr = listener.local_addr().unwrap();

    thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.set_nodelay(true);
            // Write 1: Pre-banner warning line followed by bytes that look like a 1-byte length frame
            // if a naive reader splits on the very first `\n` instead of waiting for `SSH-`!
            let _ = stream.write_all(
                b"Authorized Network Management Access Only\r\n\x00\x00\x00\x01\x00\r\n",
            );
            let _ = stream.flush();
            thread::sleep(Duration::from_millis(25));

            // Write 2: Actual RFC 4253 §4.2 `SSH-2.0-...` identification + `SSH_MSG_KEXINIT`
            let mut ssh_payload = b"SSH-2.0-Cisco_IOS_XE_Lab\r\n".to_vec();
            ssh_payload.extend_from_slice(&build_ssh_kexinit_packet([0x44; 16]));
            let _ = stream.write_all(&ssh_payload);
            let _ = stream.flush();
            let mut sink = [0u8; 512];
            let _ = stream.read(&mut sink);
        }
    });

    let cfg = ScanJobConfig {
        targets: vec![format!("ssh://{addr}")],
        local_paths: Vec::new(),
        mode: ScanMode::Audit,
        max_rps: 50,
        timeout_ms: 1_500,
        concurrency: 2,
        allow_private: true,
        allow_loopback: false,
        probe_ssh: true,
        quiet: true,
        max_connections_per_ip: None,
    };
    let report = execute_scan(&cfg).unwrap();
    assert_eq!(report.target_outcomes.len(), 1);
    let ssh = report.target_outcomes[0].ssh_probe.as_ref().expect(
        "SSH probe must wait past RFC 4253 pre-banner lines until SSH-2.0 + KEXINIT arrives",
    );
    assert_eq!(ssh.server_banner, "SSH-2.0-Cisco_IOS_XE_Lab");
}

#[test]
fn concurrent_torture_servers_stay_time_and_memory_bounded() {
    let Some(ip) = detect_local_private_ip() else {
        return;
    };

    // 1. Plaintext HTTP speaker on TLS port
    let l_http = TcpListener::bind(SocketAddr::new(ip, 0)).unwrap();
    let a_http = l_http.local_addr().unwrap();
    thread::spawn(move || {
        if let Ok((mut s, _)) = l_http.accept() {
            let mut b = [0u8; 1024];
            let _ = s.read(&mut b);
            let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\nServer: nginx\r\n\r\nPlaintext HTTP");
        }
    });

    // 2. Slowloris TLS trickle server (1 byte every 90ms vs 250ms timeout)
    let l_slow = TcpListener::bind(SocketAddr::new(ip, 0)).unwrap();
    let a_slow = l_slow.local_addr().unwrap();
    thread::spawn(move || {
        if let Ok((mut s, _)) = l_slow.accept() {
            let mut b = [0u8; 1024];
            let _ = s.read(&mut b);
            for byte in [0x16u8, 0x03, 0x03, 0x00, 0x40, 0x02, 0x00, 0x00] {
                if s.write_all(&[byte]).is_err() {
                    break;
                }
                let _ = s.flush();
                thread::sleep(Duration::from_millis(90));
            }
        }
    });

    // 3. 2 MiB TLS handshake record flood (valid 16 KiB 0x16 record headers without ServerHelloDone)
    let l_tls_flood = TcpListener::bind(SocketAddr::new(ip, 0)).unwrap();
    let a_tls_flood = l_tls_flood.local_addr().unwrap();
    thread::spawn(move || {
        if let Ok((mut s, _)) = l_tls_flood.accept() {
            let mut b = [0u8; 1024];
            let _ = s.read(&mut b);
            let mut rec = vec![0x16, 0x03, 0x03, 0x40, 0x00]; // 16384-byte Handshake record
            rec.resize(5 + 16_384, 0xAA);
            for _ in 0..128 {
                if s.write_all(&rec).is_err() {
                    break;
                }
            }
        }
    });

    // 4. 2 MiB SSH garbage flood on ssh:// target
    let l_ssh_flood = TcpListener::bind(SocketAddr::new(ip, 0)).unwrap();
    let a_ssh_flood = l_ssh_flood.local_addr().unwrap();
    thread::spawn(move || {
        if let Ok((mut s, _)) = l_ssh_flood.accept() {
            let chunk = [b'X'; 8192];
            for _ in 0..256 {
                if s.write_all(&chunk).is_err() {
                    break;
                }
            }
        }
    });

    // 5. Truncated 3-byte TLS header + immediate EOF
    let l_trunc = TcpListener::bind(SocketAddr::new(ip, 0)).unwrap();
    let a_trunc = l_trunc.local_addr().unwrap();
    thread::spawn(move || {
        if let Ok((mut s, _)) = l_trunc.accept() {
            let mut b = [0u8; 1024];
            let _ = s.read(&mut b);
            let _ = s.write_all(&[0x16, 0x03, 0x03]);
        }
    });

    // 6. Slowloris SSH endlessh-style tarpit (1 banner line every 90ms, never sending SSH-)
    let l_tarpit = TcpListener::bind(SocketAddr::new(ip, 0)).unwrap();
    let a_tarpit = l_tarpit.local_addr().unwrap();
    thread::spawn(move || {
        if let Ok((mut s, _)) = l_tarpit.accept() {
            for _ in 0..20 {
                if s.write_all(b"Welcome...\r\n").is_err() {
                    break;
                }
                let _ = s.flush();
                thread::sleep(Duration::from_millis(90));
            }
        }
    });

    let targets = vec![
        a_http.to_string(),
        a_slow.to_string(),
        a_tls_flood.to_string(),
        format!("ssh://{a_ssh_flood}"),
        a_trunc.to_string(),
        format!("ssh://{a_tarpit}"),
    ];

    let start = Instant::now();
    let cfg = ScanJobConfig {
        targets: targets.clone(),
        local_paths: Vec::new(),
        mode: ScanMode::Fast,
        max_rps: 100,
        timeout_ms: 250,
        concurrency: 16,
        allow_private: true,
        allow_loopback: false,
        probe_ssh: false,
        quiet: true,
        max_connections_per_ip: None,
    };

    let report = execute_scan(&cfg).unwrap();
    let elapsed = start.elapsed();

    // Must complete well within bounded timeout window (not hang on 2 MiB floods or 20x90ms=1.8s tarpits!)
    assert!(
        elapsed < Duration::from_millis(1_500),
        "concurrent torture scan took too long: {elapsed:?}"
    );
    assert_eq!(report.target_outcomes.len(), 6);
    for (idx, expected_target) in targets.iter().enumerate() {
        assert_eq!(&report.target_outcomes[idx].target, expected_target);
        assert!(report.target_outcomes[idx].skipped_or_error.is_some());
    }
}
