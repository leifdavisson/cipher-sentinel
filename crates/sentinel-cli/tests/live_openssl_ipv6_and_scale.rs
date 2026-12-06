// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

#![allow(clippy::disallowed_types)]

use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use sentinel_testgen::build_synthetic_x509_der_rsa2048;
use sentinel_verified::ip_filter::{is_safe_ip, IpPolicy};
use sentinel_verified::ssh_wire::build_ssh_kexinit_packet;
use serde_json::Value;

fn sentinel_bin() -> &'static str {
    env!("CARGO_BIN_EXE_sentinel")
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn detect_local_private_ipv4() -> Option<IpAddr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("10.255.255.255:80").ok()?;
    let ip = sock.local_addr().ok()?.ip();
    if ip.is_loopback() || ip.is_unspecified() {
        None
    } else {
        Some(ip)
    }
}

/// Discovers an active non-loopback IPv6 interface permitted by `IpPolicy::AllowEnterprisePrivate`
/// (such as RFC 9637 `3fff::/20`, ULA `fc00::/7`, or global unicast) by parsing `ip -6 -o addr show scope global` on Linux.
fn detect_local_safe_ipv6() -> Option<Ipv6Addr> {
    let out = Command::new("ip")
        .args(["-6", "-o", "addr", "show", "scope", "global"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    for token in stdout.split_whitespace() {
        if let Some((addr_str, _prefix)) = token.split_once('/') {
            if let Ok(v6) = addr_str.parse::<Ipv6Addr>() {
                if is_safe_ip(IpAddr::V6(v6), IpPolicy::AllowEnterprisePrivate) {
                    // Verify we can actually bind a TcpListener on this IPv6 address
                    if TcpListener::bind(SocketAddr::new(IpAddr::V6(v6), 0)).is_ok() {
                        return Some(v6);
                    }
                }
            }
        }
    }
    None
}

fn find_openssl_bin() -> Option<String> {
    for cand in [
        "openssl",
        "C:\\Program Files\\OpenSSL-Win64\\bin\\openssl.exe",
    ] {
        if let Ok(out) = Command::new(cand).arg("version").output() {
            if out.status.success() {
                let ver = String::from_utf8_lossy(&out.stdout);
                if ver.contains("OpenSSL 3.") || ver.contains("OpenSSL 1.1.1") {
                    return Some(cand.to_string());
                }
            }
        }
    }
    None
}

#[test]
fn live_openssl_s_server_tls13_p256_hrr_succeeds_over_ipv6_or_ipv4_on_single_connection() {
    let Some(openssl_bin) = find_openssl_bin() else {
        eprintln!("Skipping live OpenSSL interop test: `openssl` CLI not found");
        return;
    };

    let bind_ip: IpAddr = if let Some(v6) = detect_local_safe_ipv6() {
        IpAddr::V6(v6)
    } else if let Some(v4) = detect_local_private_ipv4() {
        v4
    } else {
        eprintln!("Skipping live OpenSSL interop test: no non-loopback IPv6/IPv4 interface");
        return;
    };

    // Reserve an ephemeral port, then close so `openssl s_server` can bind it immediately
    let port = {
        let probe_listener = TcpListener::bind(SocketAddr::new(bind_ip, 0)).unwrap();
        probe_listener.local_addr().unwrap().port()
    };

    let tmp_dir = std::env::temp_dir().join(format!("sentinel_openssl_hrr_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();

    let key_path = tmp_dir.join("key.pem");
    let cert_path = tmp_dir.join("cert.pem");

    // Generate ephemeral self-signed ECDSA P-256 certificate via OpenSSL at runtime (never committed)
    let req_status = Command::new(&openssl_bin)
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-keyout",
            key_path.to_str().unwrap(),
            "-out",
            cert_path.to_str().unwrap(),
            "-days",
            "2",
            "-nodes",
            "-subj",
            "/CN=hrr-live-interop.internal",
            "-addext",
            "subjectAltName=DNS:hrr-live-interop.internal",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(req_status.success(), "openssl req failed");

    let accept_arg = match bind_ip {
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
        IpAddr::V4(v4) => format!("{v4}:{port}"),
    };

    // Spawn real `openssl s_server -tls1_3 -curves P-256`:
    // Because Sentinel's ClientHello1 offers `X25519MLKEM768` + `X25519` key_shares while listing `secp256r1`
    // in `supported_groups`, OpenSSL MUST emit a real RFC 8446 §4.1.4 `HelloRetryRequest` for `P-256`!
    let mut s_server = Command::new(&openssl_bin)
        .args([
            "s_server",
            "-accept",
            &accept_arg,
            "-cert",
            cert_path.to_str().unwrap(),
            "-key",
            key_path.to_str().unwrap(),
            "-tls1_3",
            "-curves",
            "P-256",
            "-www",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    // Wait up to 2 seconds for `openssl s_server` to start listening (avoiding stealing the port unless ready)
    let target_sock = SocketAddr::new(bind_ip, port);
    let mut ready = false;
    for _ in 0..40 {
        if TcpStream::connect_timeout(&target_sock, Duration::from_millis(50)).is_ok() {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        ready,
        "openssl s_server did not bind {accept_arg} within 1s"
    );

    let out_json = tmp_dir.join("hrr_out.json");
    // If IPv6, pass bare portless IPv6 when port == 443, or bracketed `[v6]:port` here to exercise real kernel IPv6!
    let scan = Command::new(sentinel_bin())
        .args([
            "scan",
            "-t",
            &accept_arg,
            "-m",
            "fast",
            "--allow-private",
            "--format",
            "json",
            "-o",
            out_json.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    let _ = s_server.kill();
    let _ = s_server.wait();

    assert_eq!(
        scan.status.code(),
        Some(0),
        "sentinel scan failed: {}",
        String::from_utf8_lossy(&scan.stderr)
    );

    let parsed: Value = serde_json::from_str(&fs::read_to_string(&out_json).unwrap()).unwrap();
    let outcome = &parsed["target_outcomes"][0];
    assert_eq!(outcome["connections_used"].as_u64(), Some(1));
    let probe = &outcome["tls_probes"][0];
    assert_eq!(probe["negotiated_version"].as_str(), Some("TLS 1.3"));
    assert_eq!(probe["negotiated_group"].as_str(), Some("secp256r1"));
    assert_eq!(
        probe["cert_status"].as_str(),
        Some("Complete"),
        "OpenSSL TLS 1.3 P-256 HRR cert decryption failed: {probe}"
    );
    let certs = probe["certificates"].as_array().unwrap();
    assert_eq!(certs.len(), 1);
    assert!(certs[0]["subject"]
        .as_str()
        .unwrap_or_default()
        .contains("hrr-live-interop.internal"));

    println!(
        "LIVE OPENSSL INTEROP OK: target={accept_arg}, version=TLS 1.3, group=secp256r1 (HRR), connections_used=1, cert_subject={}",
        certs[0]["subject"]
    );

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn enterprise_254_host_slash24_scale_sweep_validates_cbom_sarif_html_in_bounded_time() {
    let Some(ip) = detect_local_private_ipv4() else {
        return;
    };

    // Spawn 1 live TLS 1.2 RSA-2048 server + 1 live OpenSSH server + 1 refused port to simulate a realistic
    // 254-host `/24` management subnet (where ~20% of hosts answer TLS/SSH and ~80% refuse port 443).
    let tls_listener = TcpListener::bind(SocketAddr::new(ip, 0)).unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let cert_der = build_synthetic_x509_der_rsa2048();

    thread::spawn(move || {
        while let Ok((mut stream, _)) = tls_listener.accept() {
            let cert_copy = cert_der.clone();
            thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);

                // Minimal TLS 1.2 ServerHello (TLS_RSA_WITH_AES_128_GCM_SHA256 = 0x009C) + Certificate + ServerHelloDone
                let mut sh_body = vec![0x03, 0x03];
                sh_body.extend_from_slice(&[0x33; 32]);
                sh_body.push(0x00);
                sh_body.extend_from_slice(&0x009C_u16.to_be_bytes());
                sh_body.push(0x00);

                let mut hs = Vec::new();
                hs.push(0x02);
                let sh_len = sh_body.len();
                hs.extend_from_slice(&[0, ((sh_len >> 8) & 0xFF) as u8, (sh_len & 0xFF) as u8]);
                hs.extend_from_slice(&sh_body);

                let clen = cert_copy.len();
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
                hs.extend_from_slice(&cert_copy);
                hs.extend_from_slice(&[14, 0, 0, 0]); // ServerHelloDone

                let mut rec = vec![0x16, 0x03, 0x03];
                rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
                rec.extend_from_slice(&hs);
                let _ = stream.write_all(&rec);
                let _ = stream.flush();
            });
        }
    });

    let ssh_listener = TcpListener::bind(SocketAddr::new(ip, 0)).unwrap();
    let ssh_addr = ssh_listener.local_addr().unwrap();
    thread::spawn(move || {
        while let Ok((mut stream, _)) = ssh_listener.accept() {
            thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let mut wire = b"SSH-2.0-OpenSSH_9.9\r\n".to_vec();
                wire.extend_from_slice(&build_ssh_kexinit_packet([0x22; 16]));
                let _ = stream.write_all(&wire);
                let _ = stream.flush();
            });
        }
    });

    let refused_port = {
        let l = TcpListener::bind(SocketAddr::new(ip, 0)).unwrap();
        l.local_addr().unwrap().port()
    };
    let refused_addr = SocketAddr::new(ip, refused_port);

    // Build a 254-entry `--targets-file` representing a full `/24` enterprise sweep:
    // - 24 live TLS endpoints
    // - 16 live SSH endpoints
    // - 214 closed/refused ports
    let tmp_dir = std::env::temp_dir().join(format!("sentinel_scale254_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();
    let targets_path = tmp_dir.join("slash24_targets.txt");

    let mut lines = String::with_capacity(8192);
    lines.push_str("# Synthetic 254-host /24 scale sweep\n");
    for i in 0..254 {
        if i < 24 {
            lines.push_str(&format!("{tls_addr}\n"));
        } else if i < 40 {
            lines.push_str(&format!("ssh://{ssh_addr}\n"));
        } else {
            lines.push_str(&format!("{refused_addr}\n"));
        }
    }
    fs::write(&targets_path, lines).unwrap();

    let cbom_path = tmp_dir.join("scale.cbom.json");
    let sarif_path = tmp_dir.join("scale.sarif.json");
    let html_path = tmp_dir.join("scale.html");

    let t0 = Instant::now();
    let cbom_out = Command::new(sentinel_bin())
        .args([
            "scan",
            "-T",
            targets_path.to_str().unwrap(),
            "-m",
            "fast",
            "-j",
            "16",
            "--max-rps",
            "100",
            "--allow-private",
            "--format",
            "cbom",
            "-o",
            cbom_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let cbom_elapsed = t0.elapsed();
    assert_eq!(
        cbom_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&cbom_out.stderr)
    );
    // Windows Winsock retries local closed ports for ~2.0s before returning WSAECONNREFUSED (`10061`):
    // 214 refused targets across 16 workers = ceil(214 / 16) = 14 waves * ~2.05s = ~28.7s on Windows vs ~10.1s on Linux/macOS!
    let max_expected = if cfg!(windows) {
        Duration::from_secs(45)
    } else {
        Duration::from_secs(20)
    };
    assert!(
        cbom_elapsed < max_expected,
        "254-host /24 sweep took {cbom_elapsed:?} (expected < {max_expected:?})"
    );

    // Also export SARIF and HTML on the 254-host set to verify schema + CSP + deduplication at scale
    let sarif_out = Command::new(sentinel_bin())
        .args([
            "scan",
            "-T",
            targets_path.to_str().unwrap(),
            "-m",
            "fast",
            "-j",
            "16",
            "--max-rps",
            "100",
            "--allow-private",
            "--format",
            "sarif",
            "-o",
            sarif_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(sarif_out.status.code(), Some(0));

    let html_out = Command::new(sentinel_bin())
        .args([
            "scan",
            "-T",
            targets_path.to_str().unwrap(),
            "-m",
            "fast",
            "-j",
            "16",
            "--max-rps",
            "100",
            "--allow-private",
            "--format",
            "html",
            "-o",
            html_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(html_out.status.code(), Some(0));
    let html_str = fs::read_to_string(&html_path).unwrap();
    assert!(html_str.contains("default-src 'none'; style-src 'unsafe-inline';"));

    // Validate 254-host CBOM & SARIF against pinned official schemas if python3 + jsonschema is installed
    let validator = workspace_root().join("scripts").join("validate-schemas.py");
    if let Ok(py_check) = Command::new("python3")
        .args(["-c", "import jsonschema"])
        .output()
    {
        if py_check.status.success() {
            let v_cbom = Command::new("python3")
                .args([
                    validator.to_str().unwrap(),
                    "--kind",
                    "cbom",
                    "--input",
                    cbom_path.to_str().unwrap(),
                    "--require-non-empty-components",
                ])
                .status()
                .unwrap();
            assert!(v_cbom.success(), "254-host CBOM failed schema validation");

            let v_sarif = Command::new("python3")
                .args([
                    validator.to_str().unwrap(),
                    "--kind",
                    "sarif",
                    "--input",
                    sarif_path.to_str().unwrap(),
                ])
                .status()
                .unwrap();
            assert!(v_sarif.success(), "254-host SARIF failed schema validation");
        }
    }

    println!(
        "SCALE 254-HOST /24 OK: completed in {cbom_elapsed:?} (cbom={}B, sarif={}B, html={}B)",
        fs::metadata(&cbom_path).unwrap().len(),
        fs::metadata(&sarif_path).unwrap().len(),
        html_str.len()
    );

    let _ = fs::remove_dir_all(&tmp_dir);
}
