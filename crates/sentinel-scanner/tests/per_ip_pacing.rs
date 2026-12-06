// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

#![allow(clippy::disallowed_types)]

//! Several targets that point at one server must not multiply the load on it:
//! 1. Exact duplicate targets (`host`, `HOST:443`, `tls://host:443`) are merged and scanned once.
//! 2. At most one connection per IP address is open at any time, even with `-j 4`.
//! 3. The optional job-wide `max_connections_per_ip` cap holds across targets and ports.

use std::io::Read;
use std::net::{IpAddr, SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use sentinel_scanner::engine::{execute_scan, merge_duplicate_targets, ScanJobConfig};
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

/// Counts every accepted connection and the highest number open at the same time.
#[derive(Default)]
struct Counters {
    accepted: AtomicUsize,
    open: AtomicUsize,
    max_open: AtomicUsize,
}

/// A server that holds each connection for a while, reads the ClientHello and closes.
fn spawn_slow_closer(ip: IpAddr, counters: Arc<Counters>) -> SocketAddr {
    let listener = TcpListener::bind(SocketAddr::new(ip, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let c = Arc::clone(&counters);
            thread::spawn(move || {
                c.accepted.fetch_add(1, Ordering::SeqCst);
                let now_open = c.open.fetch_add(1, Ordering::SeqCst) + 1;
                c.max_open.fetch_max(now_open, Ordering::SeqCst);
                let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                thread::sleep(Duration::from_millis(150));
                c.open.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    addr
}

fn job(targets: Vec<String>, max_connections_per_ip: Option<u32>) -> ScanJobConfig {
    ScanJobConfig {
        targets,
        mode: ScanMode::Fast,
        max_rps: 100,
        timeout_ms: 2_500,
        concurrency: 4,
        allow_private: true,
        quiet: true,
        max_connections_per_ip,
        ..Default::default()
    }
}

#[test]
fn exact_duplicates_merge_but_distinct_endpoints_do_not() {
    let targets: Vec<String> = [
        "example.com",
        "EXAMPLE.com:443",
        "tls://example.com:443/",
        "example.com:8443",
        "ssh://example.com",
        "example.com:22",
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    let (kept, merged) = merge_duplicate_targets(&targets, false);
    assert_eq!(
        kept,
        vec!["example.com", "example.com:8443", "ssh://example.com"]
    );
    assert_eq!(merged.len(), 3);
    assert_eq!(merged[0], ("EXAMPLE.com:443".into(), "example.com".into()));
    // `example.com:22` is the SSH default port: same endpoint as `ssh://example.com`.
    assert_eq!(merged[2].1, "ssh://example.com");
}

#[test]
fn one_open_connection_per_ip_even_with_parallel_workers() {
    let Some(ip) = detect_local_private_ip() else {
        return;
    };
    let counters = Arc::new(Counters::default());
    let targets: Vec<String> = (0..4)
        .map(|_| spawn_slow_closer(ip, Arc::clone(&counters)).to_string())
        .collect();

    let report = execute_scan(&job(targets, None)).unwrap();
    assert_eq!(report.target_outcomes.len(), 4);
    assert_eq!(counters.accepted.load(Ordering::SeqCst), 4);
    assert_eq!(
        counters.max_open.load(Ordering::SeqCst),
        1,
        "two workers had connections open to the same IP at once"
    );
}

#[test]
fn job_wide_per_ip_cap_spans_targets_and_duplicates_scan_once() {
    let Some(ip) = detect_local_private_ip() else {
        return;
    };
    let counters = Arc::new(Counters::default());
    let a = spawn_slow_closer(ip, Arc::clone(&counters));
    let b = spawn_slow_closer(ip, Arc::clone(&counters));

    // `a` twice in different spellings: merged, so only `a` and `b` remain.
    let targets = vec![a.to_string(), format!("tls://{a}"), b.to_string()];
    let mut cfg = job(targets, Some(1));
    cfg.concurrency = 1;
    let report = execute_scan(&cfg).unwrap();

    assert_eq!(report.target_outcomes.len(), 2);
    assert_eq!(counters.accepted.load(Ordering::SeqCst), 1);
    let second = &report.target_outcomes[1];
    assert_eq!(second.connections_used, 0);
    assert!(second
        .skipped_or_error
        .as_deref()
        .unwrap_or_default()
        .contains("per-IP connection budget exhausted"));
}
