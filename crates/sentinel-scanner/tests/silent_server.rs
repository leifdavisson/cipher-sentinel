// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

#![allow(clippy::disallowed_types)]

//! A server that accepts TCP connections but never answers must cost one connection and one
//! timeout, not the whole per-target budget, and must be reported as a timeout.

use std::net::{IpAddr, SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use sentinel_scanner::engine::{execute_scan, ScanJobConfig};
use sentinel_verified::permits::ScanMode;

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

/// Accepts connections and holds them open without ever writing a byte.
fn spawn_silent_server(ip: IpAddr, accepted: Arc<AtomicUsize>) -> SocketAddr {
    let listener = TcpListener::bind(SocketAddr::new(ip, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        let mut held = Vec::new();
        for stream in listener.incoming().flatten() {
            accepted.fetch_add(1, Ordering::SeqCst);
            held.push(stream);
        }
    });
    addr
}

fn scan(target: String, mode: ScanMode) -> (sentinel_scanner::engine::ScanReport, Duration) {
    let cfg = ScanJobConfig {
        targets: vec![target],
        mode,
        max_rps: 100,
        timeout_ms: 400,
        allow_private: true,
        quiet: true,
        ..Default::default()
    };
    let start = Instant::now();
    let report = execute_scan(&cfg).unwrap();
    (report, start.elapsed())
}

#[test]
fn silent_tls_server_costs_one_connection_even_in_extensive_mode() {
    let Some(ip) = detect_local_private_ip() else {
        return;
    };
    let accepted = Arc::new(AtomicUsize::new(0));
    let addr = spawn_silent_server(ip, Arc::clone(&accepted));

    let (report, elapsed) = scan(addr.to_string(), ScanMode::Extensive);
    let t = &report.target_outcomes[0];
    assert_eq!(t.connections_used, 1);
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    assert!(elapsed < Duration::from_secs(3), "took {elapsed:?}");
    let err = t.skipped_or_error.as_deref().unwrap_or_default();
    assert!(err.starts_with("timed out:"), "{err}");
    assert!(err.contains("sent no reply within 400 ms"), "{err}");
    assert!(!err.contains("rejection"), "{err}");
}

#[test]
fn silent_ssh_server_is_reported_as_timeout() {
    let Some(ip) = detect_local_private_ip() else {
        return;
    };
    let accepted = Arc::new(AtomicUsize::new(0));
    let addr = spawn_silent_server(ip, Arc::clone(&accepted));

    let (report, _) = scan(format!("ssh://{addr}"), ScanMode::Audit);
    let t = &report.target_outcomes[0];
    assert_eq!(t.connections_used, 1);
    let err = t.skipped_or_error.as_deref().unwrap_or_default();
    assert!(err.contains("sent no reply within 400 ms"), "{err}");
}
