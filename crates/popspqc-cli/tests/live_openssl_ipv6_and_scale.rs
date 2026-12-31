// Copyright (C) 2026 PopsPQC Contributors
// SPDX-License-Identifier: AGPL-3.0-only

#![allow(clippy::disallowed_types)]

use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use popspqc_testgen::build_synthetic_x509_der_rsa2048;
use popspqc_verified::ip_filter::{is_safe_ip, IpPolicy};
use popspqc_verified::ssh_wire::build_ssh_kexinit_packet;
use serde_json::Value;

fn popspqc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_popspqc")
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

fn find_openssl_3_5_pqc_bin() -> Option<String> {
    let bin = find_openssl_bin()?;
    let out = Command::new(&bin)
        .args(["list", "-tls-signature-algorithms"])
        .output()
        .ok()?;
    if out.status.success() && String::from_utf8_lossy(&out.stdout).contains("mldsa65") {
        Some(bin)
    } else {
        None
    }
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

    let tmp_dir = std::env::temp_dir().join(format!("popspqc_openssl_hrr_{}", std::process::id()));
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
    // Because PopsPQC's ClientHello1 offers `X25519MLKEM768` + `X25519` key_shares while listing `secp256r1`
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
    let scan = Command::new(popspqc_bin())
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
        "popspqc scan failed: {}",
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

fn spawn_scale_tls12_listener(bind_ip: IpAddr, cert_der: Vec<u8>) -> SocketAddr {
    let listener = TcpListener::bind(SocketAddr::new(bind_ip, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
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
    addr
}

fn spawn_scale_ssh_listener(bind_ip: IpAddr) -> SocketAddr {
    let listener = TcpListener::bind(SocketAddr::new(bind_ip, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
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
    addr
}

#[test]
fn enterprise_254_host_slash24_scale_sweep_validates_cbom_sarif_html_in_bounded_time() {
    use std::net::Ipv4Addr;

    // Build 254 genuinely DISTINCT endpoints (24 TLS + 16 SSH + 214 refused) so
    // `merge_duplicate_targets` never collapses the scale sweep.
    // On Linux/Windows where `127.0.0.0/8` aliases bind natively, use 254 distinct `/24` IPs
    // (`127.0.0.1`..`127.0.0.254`) so all 16 workers run in parallel without per-IP serialization.
    // On macOS (where only `127.0.0.1` is bound on `lo0`), bind 254 distinct ephemeral ports.
    let multi_loopback = TcpListener::bind("127.0.0.2:0").is_ok();
    let fallback_ip = detect_local_private_ipv4().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let cert_der = build_synthetic_x509_der_rsa2048();

    let mut target_lines = Vec::with_capacity(254);
    if multi_loopback {
        for octet in 1u8..=24 {
            let ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, octet));
            let addr = spawn_scale_tls12_listener(ip, cert_der.clone());
            target_lines.push(addr.to_string());
        }
        for octet in 25u8..=40 {
            let ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, octet));
            let addr = spawn_scale_ssh_listener(ip);
            target_lines.push(format!("ssh://{addr}"));
        }
        // Reserve one ephemeral port on 127.0.0.41 and drop it; every `127.0.0.41..=254` IP is distinct.
        let closed_port = {
            let l = TcpListener::bind("127.0.0.41:0").unwrap();
            l.local_addr().unwrap().port()
        };
        for octet in 41u8..=254 {
            target_lines.push(format!("127.0.0.{octet}:{closed_port}"));
        }
    } else {
        for _ in 0..24 {
            let addr = spawn_scale_tls12_listener(fallback_ip, cert_der.clone());
            target_lines.push(addr.to_string());
        }
        for _ in 0..16 {
            let addr = spawn_scale_ssh_listener(fallback_ip);
            target_lines.push(format!("ssh://{addr}"));
        }
        // Hold all 214 ephemeral listeners open until collected so every refused port is unique.
        let reserved: Vec<TcpListener> = (0..214)
            .map(|_| TcpListener::bind(SocketAddr::new(fallback_ip, 0)).unwrap())
            .collect();
        let refused_addrs: Vec<SocketAddr> =
            reserved.iter().map(|l| l.local_addr().unwrap()).collect();
        drop(reserved);
        for addr in refused_addrs {
            target_lines.push(addr.to_string());
        }
    }
    assert_eq!(target_lines.len(), 254);

    let tmp_dir = std::env::temp_dir().join(format!("popspqc_scale254_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();
    let targets_path = tmp_dir.join("slash24_targets.txt");

    let mut lines = String::with_capacity(8192);
    lines.push_str("# Synthetic 254-host /24 scale sweep (254 distinct endpoints)\n");
    for entry in &target_lines {
        lines.push_str(entry);
        lines.push('\n');
    }
    fs::write(&targets_path, lines).unwrap();

    let json_path = tmp_dir.join("scale.json");
    let cbom_path = tmp_dir.join("scale.cbom.json");
    let sarif_path = tmp_dir.join("scale.sarif.json");
    let html_path = tmp_dir.join("scale.html");

    let t0 = Instant::now();
    let json_out = Command::new(popspqc_bin())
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
            "--allow-loopback",
            "--format",
            "json",
            "-o",
            json_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let sweep_elapsed = t0.elapsed();
    assert_eq!(
        json_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );

    // Assert every single one of the 254 distinct endpoints was actually scanned (no silent dedup collapse).
    let parsed_json: Value =
        serde_json::from_str(&fs::read_to_string(&json_path).unwrap()).unwrap();
    let outcomes = parsed_json["target_outcomes"].as_array().unwrap();
    assert_eq!(
        outcomes.len(),
        254,
        "254-host scale sweep must scan all 254 distinct endpoints"
    );
    let tls_ok = outcomes
        .iter()
        .filter(|o| !o["tls_probes"].as_array().unwrap().is_empty())
        .count();
    let ssh_ok = outcomes
        .iter()
        .filter(|o| o["ssh_probe"].is_object())
        .count();
    assert_eq!(tls_ok, 24, "expected 24 live TLS endpoints scanned");
    assert_eq!(ssh_ok, 16, "expected 16 live SSH endpoints scanned");

    // Windows Winsock retries closed ports for ~2.0s before returning WSAECONNREFUSED (`10061`):
    // 214 refused targets across 16 workers = ceil(214 / 16) = 14 waves * ~2.05s = ~28.7s on Windows.
    // On macOS (`!multi_loopback`), all 254 distinct ports share one IP and serialize through the
    // per-IP `40ms` pacer + `ip_in_flight` guard (~10-25s depending on runner timer coalescing).
    let max_expected = if cfg!(windows) {
        Duration::from_secs(45)
    } else if !multi_loopback {
        Duration::from_secs(35)
    } else {
        Duration::from_secs(20)
    };
    assert!(
        sweep_elapsed < max_expected,
        "254-host /24 sweep took {sweep_elapsed:?} (expected < {max_expected:?})"
    );

    let cbom_out = Command::new(popspqc_bin())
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
            "--allow-loopback",
            "--format",
            "cbom",
            "-o",
            cbom_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        cbom_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&cbom_out.stderr)
    );

    // Also export SARIF and HTML on the 254-host set to verify schema + CSP + deduplication at scale
    let sarif_out = Command::new(popspqc_bin())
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
            "--allow-loopback",
            "--format",
            "sarif",
            "-o",
            sarif_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(sarif_out.status.code(), Some(0));

    let html_out = Command::new(popspqc_bin())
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
            "--allow-loopback",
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
        "SCALE 254-HOST /24 OK: 254 distinct endpoints completed in {sweep_elapsed:?} (cbom={}B, sarif={}B, html={}B)",
        fs::metadata(&cbom_path).unwrap().len(),
        fs::metadata(&sarif_path).unwrap().len(),
        html_str.len()
    );

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn live_openssl_3_5_pqc_hrr_mldsa_slhdsa_mlkem_matrix() {
    let Some(openssl_bin) = find_openssl_3_5_pqc_bin() else {
        eprintln!(
            "Skipping live OpenSSL 3.5+ PQC matrix test: OpenSSL < 3.5 without native mldsa65"
        );
        return;
    };

    let bind_ip: IpAddr = if let Some(v6) = detect_local_safe_ipv6() {
        IpAddr::V6(v6)
    } else if let Some(v4) = detect_local_private_ipv4() {
        v4
    } else {
        eprintln!("Skipping live OpenSSL 3.5+ PQC matrix test: no non-loopback IP interface");
        return;
    };

    let tmp_dir =
        std::env::temp_dir().join(format!("popspqc_openssl35_pqc_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();

    let gen_self_signed = |alg: &str, cn: &str, prefix: &str| -> (PathBuf, PathBuf) {
        let key = tmp_dir.join(format!("{prefix}.key"));
        let cert = tmp_dir.join(format!("{prefix}.crt"));
        let st = Command::new(&openssl_bin)
            .args([
                "req",
                "-x509",
                "-newkey",
                alg,
                "-keyout",
                key.to_str().unwrap(),
                "-out",
                cert.to_str().unwrap(),
                "-days",
                "60",
                "-nodes",
                "-subj",
                &format!("/CN={cn}"),
                "-addext",
                &format!("subjectAltName=DNS:{cn}"),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(st.success(), "openssl req -newkey {alg} failed");
        (key, cert)
    };

    // Build an SLH-DSA-SHA2-128f offline Root CA signing an ML-DSA-65 TLS Leaf certificate!
    let slh_root_key = tmp_dir.join("slh_root.key");
    let slh_root_cert = tmp_dir.join("slh_root.crt");
    assert!(
        Command::new(&openssl_bin)
            .args([
                "req",
                "-x509",
                "-newkey",
                "SLH-DSA-SHA2-128f",
                "-keyout",
                slh_root_key.to_str().unwrap(),
                "-out",
                slh_root_cert.to_str().unwrap(),
                "-days",
                "60",
                "-nodes",
                "-subj",
                "/CN=SLH-DSA PQC Root CA",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success(),
        "SLH-DSA Root CA generation failed"
    );

    let leaf65_key = tmp_dir.join("leaf_mldsa65.key");
    let leaf65_csr = tmp_dir.join("leaf_mldsa65.csr");
    let leaf65_cert = tmp_dir.join("leaf_mldsa65.crt");
    let leaf_ext = tmp_dir.join("leaf_ext.cnf");
    fs::write(
        &leaf_ext,
        "basicConstraints=CA:FALSE\nsubjectAltName=DNS:pqc-chain.internal\n",
    )
    .unwrap();
    assert!(Command::new(&openssl_bin)
        .args([
            "req",
            "-new",
            "-newkey",
            "ML-DSA-65",
            "-keyout",
            leaf65_key.to_str().unwrap(),
            "-out",
            leaf65_csr.to_str().unwrap(),
            "-nodes",
            "-subj",
            "/CN=pqc-chain.internal",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success());
    assert!(Command::new(&openssl_bin)
        .args([
            "x509",
            "-req",
            "-in",
            leaf65_csr.to_str().unwrap(),
            "-CA",
            slh_root_cert.to_str().unwrap(),
            "-CAkey",
            slh_root_key.to_str().unwrap(),
            "-CAcreateserial",
            "-out",
            leaf65_cert.to_str().unwrap(),
            "-days",
            "2",
            "-extfile",
            leaf_ext.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success());

    let (mldsa65_key, mldsa65_cert) = gen_self_signed("ML-DSA-65", "mldsa65.internal", "mldsa65");
    let (mldsa87_key, mldsa87_cert) = gen_self_signed("ML-DSA-87", "mldsa87.internal", "mldsa87");
    let (mldsa44_key, mldsa44_cert) = gen_self_signed("ML-DSA-44", "mldsa44.internal", "mldsa44");

    struct LiveCase<'a> {
        groups_arg: &'a str,
        expected_group: &'a str,
        expected_mode: &'a str,
        cert: &'a Path,
        key: &'a Path,
        chain: Option<&'a Path>,
        expected_leaf_alg: &'a str,
        expected_leaf_bits: u64,
        fail_on: Option<&'a str>,
        expected_exit: i32,
    }

    let cases = [
        // 1. SecP256r1MLKEM768 HRR + ML-DSA-65 cert with `--fail-on high` -> exit 0 (not 3!)
        LiveCase {
            groups_arg: "SecP256r1MLKEM768",
            expected_group: "SecP256r1MLKEM768",
            expected_mode: "hybrid",
            cert: &mldsa65_cert,
            key: &mldsa65_key,
            chain: None,
            expected_leaf_alg: "ML-DSA-65",
            expected_leaf_bits: 15616,
            fail_on: Some("high"),
            expected_exit: 0,
        },
        // 2. SecP384r1MLKEM1024 HRR + ML-DSA-65 leaf signed by SLH-DSA-SHA2-128f Root CA!
        LiveCase {
            groups_arg: "SecP384r1MLKEM1024",
            expected_group: "SecP384r1MLKEM1024",
            expected_mode: "hybrid",
            cert: &leaf65_cert,
            key: &leaf65_key,
            chain: Some(&slh_root_cert),
            expected_leaf_alg: "ML-DSA-65",
            expected_leaf_bits: 15616,
            fail_on: Some("high"),
            expected_exit: 0,
        },
        // 3. Pure MLKEM768 HRR + ML-DSA-87 CNSA 2.0 cert!
        LiveCase {
            groups_arg: "MLKEM768",
            expected_group: "MLKEM768",
            expected_mode: "pure_pqc",
            cert: &mldsa87_cert,
            key: &mldsa87_key,
            chain: None,
            expected_leaf_alg: "ML-DSA-87",
            expected_leaf_bits: 20736,
            fail_on: Some("low"),
            expected_exit: 0,
        },
        // 4. Pure MLKEM512 HRR + ML-DSA-44 cert -> emits TLS-PQC-LEVEL1-MLKEM512 (LOW -> exit 1 under --fail-on low!)
        LiveCase {
            groups_arg: "MLKEM512",
            expected_group: "MLKEM512",
            expected_mode: "pure_pqc",
            cert: &mldsa44_cert,
            key: &mldsa44_key,
            chain: None,
            expected_leaf_alg: "ML-DSA-44",
            expected_leaf_bits: 10496,
            fail_on: Some("low"),
            expected_exit: 1,
        },
        // 5. Classical NIST P-384 (secp384r1) HRR -> Complete cert decryption on 1 connection!
        LiveCase {
            groups_arg: "P-384",
            expected_group: "secp384r1",
            expected_mode: "none",
            cert: &mldsa65_cert,
            key: &mldsa65_key,
            chain: None,
            expected_leaf_alg: "ML-DSA-65",
            expected_leaf_bits: 15616,
            fail_on: None,
            expected_exit: 0,
        },
    ];

    for (idx, c) in cases.iter().enumerate() {
        let port = {
            let l = TcpListener::bind(SocketAddr::new(bind_ip, 0)).unwrap();
            l.local_addr().unwrap().port()
        };
        let accept_arg = match bind_ip {
            IpAddr::V6(v6) => format!("[{v6}]:{port}"),
            IpAddr::V4(v4) => format!("{v4}:{port}"),
        };

        let mut srv_cmd = Command::new(&openssl_bin);
        srv_cmd.args([
            "s_server",
            "-accept",
            &accept_arg,
            "-cert",
            c.cert.to_str().unwrap(),
            "-key",
            c.key.to_str().unwrap(),
            "-tls1_3",
            "-groups",
            c.groups_arg,
            "-www",
        ]);
        if let Some(ch) = c.chain {
            srv_cmd.args(["-cert_chain", ch.to_str().unwrap()]);
        }
        let mut s_server = srv_cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();

        let sock = SocketAddr::new(bind_ip, port);
        let mut ready = false;
        for _ in 0..40 {
            if TcpStream::connect_timeout(&sock, Duration::from_millis(50)).is_ok() {
                ready = true;
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            ready,
            "openssl s_server case #{idx} ({}) did not start",
            c.groups_arg
        );

        let out_json = tmp_dir.join(format!("case_{idx}.json"));
        let mut cli = Command::new(popspqc_bin());
        cli.args([
            "scan",
            "-t",
            &accept_arg,
            "-m",
            "fast",
            "--allow-private",
            "-f",
            "json",
            "-o",
            out_json.to_str().unwrap(),
        ]);
        if let Some(fo) = c.fail_on {
            cli.args(["--fail-on", fo]);
        }
        let res = cli.output().unwrap();

        // For Case #2 (Pure MLKEM768 + ML-DSA-87), also export CBOM while s_server is up and validate schema!
        if c.groups_arg == "MLKEM768" {
            let cbom_file = tmp_dir.join("pure_mlkem768.cbom.json");
            let cbom_res = Command::new(popspqc_bin())
                .args([
                    "scan",
                    "-t",
                    &accept_arg,
                    "-m",
                    "fast",
                    "--allow-private",
                    "-f",
                    "cbom",
                    "-o",
                    cbom_file.to_str().unwrap(),
                ])
                .output()
                .unwrap();
            assert_eq!(cbom_res.status.code(), Some(0));
            let cbom_val: Value =
                serde_json::from_str(&fs::read_to_string(&cbom_file).unwrap()).unwrap();
            let comps = cbom_val["components"].as_array().unwrap();
            let mlkem_comp = comps
                .iter()
                .find(|x| x["name"] == "MLKEM768")
                .expect("CBOM missing MLKEM768");
            assert_eq!(
                mlkem_comp["cryptoProperties"]["algorithmProperties"]["primitive"],
                "kem"
            );
            assert_eq!(
                mlkem_comp["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"],
                3
            );

            let validator = workspace_root().join("scripts").join("validate-schemas.py");
            if Command::new("python3")
                .args(["-c", "import jsonschema"])
                .output()
                .is_ok_and(|o| o.status.success())
            {
                assert!(Command::new("python3")
                    .args([
                        validator.to_str().unwrap(),
                        "--kind",
                        "cbom",
                        "--input",
                        cbom_file.to_str().unwrap(),
                        "--require-non-empty-components",
                    ])
                    .status()
                    .unwrap()
                    .success());
            }
        }

        let _ = s_server.kill();
        let _ = s_server.wait();

        assert_eq!(
            res.status.code(),
            Some(c.expected_exit),
            "case #{idx} ({}) unexpected exit code; stderr={}",
            c.groups_arg,
            String::from_utf8_lossy(&res.stderr)
        );
        let parsed: Value = serde_json::from_str(&fs::read_to_string(&out_json).unwrap()).unwrap();
        let outcome = &parsed["target_outcomes"][0];
        assert_eq!(outcome["connections_used"].as_u64(), Some(1));
        let probe = &outcome["tls_probes"][0];
        assert_eq!(probe["negotiated_version"].as_str(), Some("TLS 1.3"));
        assert_eq!(probe["negotiated_group"].as_str(), Some(c.expected_group));
        assert_eq!(probe["pqc_kex_mode"].as_str(), Some(c.expected_mode));
        assert_eq!(
            probe["cert_status"].as_str(),
            Some("Complete"),
            "case #{idx} ({}) cert decryption was not Complete: {probe}",
            c.groups_arg
        );
        let certs = probe["certificates"].as_array().unwrap();
        assert_eq!(certs[0]["algorithm"].as_str(), Some(c.expected_leaf_alg));
        assert_eq!(
            certs[0]["key_size_bits"].as_u64(),
            Some(c.expected_leaf_bits)
        );
        if c.chain.is_some() {
            assert_eq!(certs.len(), 2, "expected Leaf + SLH-DSA Root CA in chain");
            assert_eq!(
                certs[0]["signature_algorithm"].as_str(),
                Some("SLH-DSA-SHA2-128f")
            );
            assert_eq!(certs[1]["algorithm"].as_str(), Some("SLH-DSA-SHA2-128f"));
            assert_eq!(certs[1]["key_size_bits"].as_u64(), Some(256));
        }
        if c.groups_arg == "MLKEM512" {
            let findings = parsed["findings"].as_array().unwrap();
            assert!(
                findings
                    .iter()
                    .any(|f| f["finding_id"] == "TLS-PQC-LEVEL1-MLKEM512"),
                "expected TLS-PQC-LEVEL1-MLKEM512 finding, got {findings:?}"
            );
        }
    }

    // 6. Local `--local` scan of OpenSSL 3.5-generated ML-DSA-65, SLH-DSA-SHA2-128s, and ML-KEM-768 PKCS#8 keys!
    let local_dir = tmp_dir.join("local_pqc_keys");
    fs::create_dir_all(&local_dir).unwrap();
    for (alg, fname) in [
        ("ML-DSA-65", "mldsa65_pkcs8.key"),
        ("SLH-DSA-SHA2-128s", "slhdsa128s_pkcs8.key"),
        ("ML-KEM-768", "mlkem768_pkcs8.key"),
    ] {
        assert!(
            Command::new(&openssl_bin)
                .args([
                    "genpkey",
                    "-algorithm",
                    alg,
                    "-out",
                    local_dir.join(fname).to_str().unwrap(),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .unwrap()
                .success(),
            "openssl genpkey -algorithm {alg} failed"
        );
    }

    let local_json_path = tmp_dir.join("local_pqc.json");
    let local_res = Command::new(popspqc_bin())
        .args([
            "scan",
            "--local",
            local_dir.to_str().unwrap(),
            "-f",
            "json",
            "-o",
            local_json_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(local_res.status.code(), Some(0));
    let local_parsed: Value =
        serde_json::from_str(&fs::read_to_string(&local_json_path).unwrap()).unwrap();
    let discoveries = local_parsed["local_discoveries"].as_array().unwrap();
    assert_eq!(discoveries.len(), 3, "got {discoveries:?}");
    for (expected_alg, expected_bits) in [
        ("ML-DSA-65", 15616u64),
        ("SLH-DSA-SHA2-128s", 256u64),
        ("ML-KEM-768", 9472u64),
    ] {
        let hit = discoveries
            .iter()
            .find(|d| d["key_info"]["algorithm"] == expected_alg)
            .unwrap_or_else(|| {
                panic!("missing local PKCS#8 discovery for {expected_alg}: {discoveries:?}")
            });
        assert_eq!(
            hit["key_info"]["key_size_bits"].as_u64(),
            Some(expected_bits)
        );
    }
    assert!(
        local_parsed["findings"].as_array().unwrap().is_empty(),
        "expected 0 findings on PQC PKCS#8 keys, got {:?}",
        local_parsed["findings"]
    );

    let _ = fs::remove_dir_all(&tmp_dir);
}
