// Copyright (C) 2026 PopsPQC Contributors
// SPDX-License-Identifier: AGPL-3.0-only

#![allow(clippy::disallowed_types)]

use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;

use base64::Engine;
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

/// Discovers the host's primary non-loopback RFC 1918 / CGNAT IPv4 address so tests exercise
/// the real CLI binary with `--allow-private` while keeping `127.0.0.1` blocked in production code.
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

fn der_len(len: usize) -> Vec<u8> {
    if len < 128 {
        vec![len as u8]
    } else if len <= 0xFF {
        vec![0x81, len as u8]
    } else {
        vec![0x82, ((len >> 8) & 0xFF) as u8, (len & 0xFF) as u8]
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(body.len()));
    out.extend_from_slice(body);
    out
}

/// Synthesizes a minimal, deterministic DER X.509 v3 certificate with an exact 2048-bit RSA public modulus
/// (`0x80..01`, non-prime synthetic integer — zero real private keys) and UTC validity `2025-01-01T00:00:00Z`
/// through `2027-11-21T02:19:13Z`.
fn build_synthetic_x509_der_rsa2048() -> Vec<u8> {
    let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02])); // v3
    let serial = der_tlv(0x02, &[0x01]);
    // sha256WithRSAEncryption (1.2.840.113549.1.1.11) + NULL
    let sig_alg_oid = der_tlv(
        0x06,
        &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B],
    );
    let null_tlv = der_tlv(0x05, &[]);
    let mut sig_alg_inner = sig_alg_oid.clone();
    sig_alg_inner.extend_from_slice(&null_tlv);
    let sig_alg = der_tlv(0x30, &sig_alg_inner);

    // CN=tls-test.internal (OID 2.5.4.3)
    let cn_oid = der_tlv(0x06, &[0x55, 0x04, 0x03]);
    let cn_val = der_tlv(0x0C, b"tls-test.internal");
    let mut atv_inner = cn_oid;
    atv_inner.extend_from_slice(&cn_val);
    let rdn = der_tlv(0x31, &der_tlv(0x30, &atv_inner));
    let name = der_tlv(0x30, &rdn);

    // Validity: UTCTime "250101000000Z" .. "271121021913Z"
    let not_before = der_tlv(0x17, b"250101000000Z");
    let not_after = der_tlv(0x17, b"271121021913Z");
    let mut val_inner = not_before;
    val_inner.extend_from_slice(&not_after);
    let validity = der_tlv(0x30, &val_inner);

    // SubjectPublicKeyInfo: rsaEncryption (1.2.840.113549.1.1.1)
    let rsa_oid = der_tlv(
        0x06,
        &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01],
    );
    let mut rsa_alg_inner = rsa_oid;
    rsa_alg_inner.extend_from_slice(&null_tlv);
    let rsa_alg = der_tlv(0x30, &rsa_alg_inner);

    let mut modulus = vec![0u8; 257]; // leading 0x00 sign byte + 256 bytes = 2048 bits
    modulus[1] = 0x80;
    modulus[256] = 0x01;
    let mod_int = der_tlv(0x02, &modulus);
    let exp_int = der_tlv(0x02, &[0x01, 0x00, 0x01]);
    let mut rsa_pub_seq_inner = mod_int;
    rsa_pub_seq_inner.extend_from_slice(&exp_int);
    let rsa_pub_der = der_tlv(0x30, &rsa_pub_seq_inner);

    let mut bit_string_body = vec![0x00]; // 0 unused bits
    bit_string_body.extend_from_slice(&rsa_pub_der);
    let spk_bits = der_tlv(0x03, &bit_string_body);

    let mut spki_inner = rsa_alg;
    spki_inner.extend_from_slice(&spk_bits);
    let spki = der_tlv(0x30, &spki_inner);

    let mut tbs_inner = Vec::new();
    tbs_inner.extend_from_slice(&version);
    tbs_inner.extend_from_slice(&serial);
    tbs_inner.extend_from_slice(&sig_alg);
    tbs_inner.extend_from_slice(&name);
    tbs_inner.extend_from_slice(&validity);
    tbs_inner.extend_from_slice(&name);
    tbs_inner.extend_from_slice(&spki);
    let tbs = der_tlv(0x30, &tbs_inner);

    let dummy_sig = der_tlv(0x03, &[0x00, 0xDE, 0xAD, 0xBE, 0xEF]);
    let mut cert_inner = tbs;
    cert_inner.extend_from_slice(&sig_alg);
    cert_inner.extend_from_slice(&dummy_sig);
    der_tlv(0x30, &cert_inner)
}

/// Spawns a single-shot synthetic TLS 1.2 server returning `ServerHello` (`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`)
/// + `Certificate` + `ServerHelloDone`.
fn spawn_synthetic_tls12_server(bind_ip: IpAddr) -> SocketAddr {
    let listener = TcpListener::bind(SocketAddr::new(bind_ip, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let cert_der = build_synthetic_x509_der_rsa2048();

    thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);

            // ServerHello body: TLS 1.2 (0x0303) + 32B random + 0B session_id + cipher 0xC02F + comp 0x00
            let mut sh_body = Vec::new();
            sh_body.extend_from_slice(&[0x03, 0x03]);
            sh_body.extend_from_slice(&[0x22; 32]);
            sh_body.push(0x00);
            sh_body.extend_from_slice(&0xC02F_u16.to_be_bytes());
            sh_body.push(0x00);

            let mut hs = Vec::new();
            hs.push(0x02); // ServerHello
            let sh_len = sh_body.len();
            hs.extend_from_slice(&[
                ((sh_len >> 16) & 0xFF) as u8,
                ((sh_len >> 8) & 0xFF) as u8,
                (sh_len & 0xFF) as u8,
            ]);
            hs.extend_from_slice(&sh_body);

            // Certificate message (type 11)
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
            hs.extend_from_slice(&cert_der);

            // ServerHelloDone (type 14, len 0)
            hs.extend_from_slice(&[14, 0, 0, 0]);

            let mut record = vec![0x16, 0x03, 0x03];
            record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
            record.extend_from_slice(&hs);
            let _ = stream.write_all(&record);
            let _ = stream.flush();
        }
    });
    addr
}

/// Spawns a single-shot synthetic SSH-2.0 server sending banner + `SSH_MSG_KEXINIT`.
fn spawn_synthetic_ssh_server(bind_ip: IpAddr) -> SocketAddr {
    let listener = TcpListener::bind(SocketAddr::new(bind_ip, 0)).unwrap();
    let addr = listener.local_addr().unwrap();

    thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut payload = b"SSH-2.0-OpenSSH_10.0_Test\r\n".to_vec();
            payload.extend_from_slice(&build_ssh_kexinit_packet([0x77; 16]));
            let _ = stream.write_all(&payload);
            let _ = stream.flush();
            let mut sink = [0u8; 512];
            let _ = stream.read(&mut sink);
        }
    });
    addr
}

fn make_synthetic_ssh_rsa_1024_line() -> String {
    let mut blob = Vec::new();
    blob.extend_from_slice(&7u32.to_be_bytes());
    blob.extend_from_slice(b"ssh-rsa");
    blob.extend_from_slice(&3u32.to_be_bytes());
    blob.extend_from_slice(&[0x01, 0x00, 0x01]);
    let mut modulus = vec![0u8; 129]; // 1024 bits
    modulus[1] = 0x80;
    modulus[128] = 0x01;
    blob.extend_from_slice(&(modulus.len() as u32).to_be_bytes());
    blob.extend_from_slice(&modulus);
    format!(
        "ssh-rsa {} legacy-1024@test",
        base64::engine::general_purpose::STANDARD.encode(&blob)
    )
}

fn is_rfc3339_utc(s: &str) -> bool {
    // Format: YYYY-MM-DDTHH:MM:SSZ
    let b = s.as_bytes();
    b.len() >= 20
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && *b.last().unwrap() == b'Z'
        && b[..4].iter().all(|c| c.is_ascii_digit())
        && b[5..7].iter().all(|c| c.is_ascii_digit())
        && b[8..10].iter().all(|c| c.is_ascii_digit())
        && b[11..13].iter().all(|c| c.is_ascii_digit())
        && b[14..16].iter().all(|c| c.is_ascii_digit())
        && b[17..19].iter().all(|c| c.is_ascii_digit())
}

/// Validates a CBOM JSON file against the pinned `schemas/bom-1.6.schema.json` rules
/// (both natively in Rust AND via `scripts/validate-schemas.py` when Python + `jsonschema` is present).
fn assert_valid_pinned_cbom_1_6(cbom_path: &Path) -> Value {
    let root = workspace_root();
    let schema_text = fs::read_to_string(root.join("schemas/bom-1.6.schema.json")).unwrap();
    let schema: Value = serde_json::from_str(&schema_text).unwrap();

    let allowed_primitives: HashSet<String> = schema["definitions"]["cryptoProperties"]
        ["properties"]["algorithmProperties"]["properties"]["primitive"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();

    let allowed_proto_types: HashSet<String> = schema["definitions"]["cryptoProperties"]
        ["properties"]["protocolProperties"]["properties"]["type"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();

    let doc_text = fs::read_to_string(cbom_path).unwrap();
    let doc: Value = serde_json::from_str(&doc_text).unwrap();

    assert_eq!(doc["bomFormat"], "CycloneDX");
    assert_eq!(doc["specVersion"], "1.6");
    assert!(is_rfc3339_utc(
        doc["metadata"]["timestamp"].as_str().unwrap()
    ));

    let comps = doc["components"].as_array().unwrap();
    let all_bom_refs: HashSet<String> = comps
        .iter()
        .map(|c| {
            c["bom-ref"]
                .as_str()
                .expect("every component needs bom-ref")
                .to_string()
        })
        .collect();
    assert_eq!(
        all_bom_refs.len(),
        comps.len(),
        "bom-ref IDs must be unique"
    );

    for c in comps {
        assert_eq!(c["type"], "cryptographic-asset");
        let cp = &c["cryptoProperties"];
        let asset_type = cp["assetType"].as_str().unwrap();
        match asset_type {
            "algorithm" => {
                let prim = cp["algorithmProperties"]["primitive"].as_str().unwrap();
                assert_ne!(prim, "kex", "internal label 'kex' leaked into CBOM export");
                assert!(
                    allowed_primitives.contains(prim),
                    "primitive '{prim}' is invalid in CycloneDX 1.6 schema"
                );
            }
            "certificate" => {
                let certp = &cp["certificateProperties"];
                if let Some(nb) = certp.get("notValidBefore").and_then(|v| v.as_str()) {
                    assert!(
                        is_rfc3339_utc(nb),
                        "notValidBefore '{nb}' is not RFC 3339 UTC"
                    );
                }
                if let Some(na) = certp.get("notValidAfter").and_then(|v| v.as_str()) {
                    assert!(
                        is_rfc3339_utc(na),
                        "notValidAfter '{na}' is not RFC 3339 UTC"
                    );
                }
                if let Some(sref) = certp.get("signatureAlgorithmRef").and_then(|v| v.as_str()) {
                    assert!(
                        all_bom_refs.contains(sref),
                        "dangling signatureAlgorithmRef '{sref}'"
                    );
                }
                if let Some(pkref) = certp.get("subjectPublicKeyRef").and_then(|v| v.as_str()) {
                    assert!(
                        all_bom_refs.contains(pkref),
                        "dangling subjectPublicKeyRef '{pkref}'"
                    );
                }
            }
            "protocol" => {
                let protop = &cp["protocolProperties"];
                let ptype = protop["type"].as_str().unwrap();
                assert!(
                    allowed_proto_types.contains(ptype),
                    "invalid protocol type '{ptype}'"
                );
                if let Some(arr) = protop.get("cryptoRefArray").and_then(|v| v.as_array()) {
                    for r in arr {
                        let rstr = r.as_str().unwrap();
                        assert!(
                            all_bom_refs.contains(rstr),
                            "dangling cryptoRefArray ref '{rstr}'"
                        );
                    }
                }
            }
            "related-crypto-material" => {
                let matp = &cp["relatedCryptoMaterialProperties"];
                if let Some(aref) = matp.get("algorithmRef").and_then(|v| v.as_str()) {
                    assert!(
                        all_bom_refs.contains(aref),
                        "dangling algorithmRef '{aref}'"
                    );
                }
            }
            other => panic!("unexpected assetType: {other}"),
        }
    }

    // Also run the full Python jsonschema validator when python3 + jsonschema are installed on the runner
    if Command::new("python3")
        .args(["-c", "import jsonschema"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        let status = Command::new("python3")
            .arg(root.join("scripts/validate-schemas.py"))
            .args([
                "--kind",
                "cbom",
                "--input",
                cbom_path.to_str().unwrap(),
                "--require-non-empty-components",
            ])
            .status()
            .unwrap();
        assert!(
            status.success(),
            "scripts/validate-schemas.py rejected CBOM"
        );
    }

    doc
}

#[test]
fn cbom_cli_tls_only_validates_rfc3339_and_primitives() {
    let Some(ip) = detect_local_private_ip() else {
        return; // Air-gapped container with only loopback
    };
    let tls_addr = spawn_synthetic_tls12_server(ip);
    let out_file =
        std::env::temp_dir().join(format!("popspqc_cbom_tls_{}.json", std::process::id()));

    let status = Command::new(popspqc_bin())
        .args([
            "scan",
            "--allow-private",
            "--mode",
            "fast",
            "-t",
            &tls_addr.to_string(),
            "--format",
            "cbom",
            "-o",
            out_file.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());

    let doc = assert_valid_pinned_cbom_1_6(&out_file);
    let _ = fs::remove_file(&out_file);

    let comps = doc["components"].as_array().unwrap();
    assert!(comps.iter().any(|c| {
        c["cryptoProperties"]["assetType"] == "certificate"
            && c["cryptoProperties"]["certificateProperties"]["notValidAfter"]
                == "2027-11-21T02:19:13Z"
    }));
    assert!(comps.iter().any(|c| {
        c["cryptoProperties"]["assetType"] == "protocol"
            && c["cryptoProperties"]["protocolProperties"]["type"] == "tls"
    }));
}

#[test]
fn cbom_cli_ssh_only_contains_expected_observations() {
    let Some(ip) = detect_local_private_ip() else {
        return;
    };
    let ssh_addr = spawn_synthetic_ssh_server(ip);
    let out_file =
        std::env::temp_dir().join(format!("popspqc_cbom_ssh_{}.json", std::process::id()));

    let status = Command::new(popspqc_bin())
        .args([
            "scan",
            "--allow-private",
            "--mode",
            "fast",
            "--ssh",
            "-t",
            &ssh_addr.to_string(),
            "--format",
            "cbom",
            "-o",
            out_file.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());

    let doc = assert_valid_pinned_cbom_1_6(&out_file);
    let _ = fs::remove_file(&out_file);

    let comps = doc["components"].as_array().unwrap();
    assert!(
        !comps.is_empty(),
        "SSH-only CBOM must not have empty components"
    );

    // Assert SSH protocol component + hybrid combiner + constituent kem & key-agree + hostkey signature
    assert!(comps.iter().any(|c| {
        c["cryptoProperties"]["assetType"] == "protocol"
            && c["cryptoProperties"]["protocolProperties"]["type"] == "ssh"
            && c["cryptoProperties"]["protocolProperties"]["version"] == "2.0"
    }));
    assert!(comps.iter().any(|c| {
        c["name"] == "mlkem768x25519-sha256"
            && c["cryptoProperties"]["algorithmProperties"]["primitive"] == "combiner"
    }));
    assert!(comps.iter().any(|c| {
        c["name"] == "ML-KEM-768"
            && c["cryptoProperties"]["algorithmProperties"]["primitive"] == "kem"
    }));
    assert!(comps.iter().any(|c| {
        c["name"] == "X25519"
            && c["cryptoProperties"]["algorithmProperties"]["primitive"] == "key-agree"
    }));
    assert!(comps.iter().any(|c| {
        c["name"] == "ssh-ed25519"
            && c["cryptoProperties"]["algorithmProperties"]["primitive"] == "signature"
    }));
}

#[test]
fn cbom_cli_local_only_and_mixed_inputs_validate() {
    let tmp_dir = std::env::temp_dir().join(format!("popspqc_cbom_local_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();
    fs::write(
        tmp_dir.join("authorized_keys"),
        format!(
            "{}\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl admin@test\n",
            make_synthetic_ssh_rsa_1024_line()
        ),
    )
    .unwrap();

    // 1. Local-only CLI CBOM
    let local_cbom = tmp_dir.join("out_local_cbom.txt");
    let st = Command::new(popspqc_bin())
        .args([
            "scan",
            "--local",
            tmp_dir.to_str().unwrap(),
            "--format",
            "cbom",
            "-o",
            local_cbom.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success());
    let local_doc = assert_valid_pinned_cbom_1_6(&local_cbom);
    let local_comps = local_doc["components"].as_array().unwrap();
    assert!(local_comps.iter().any(|c| c["name"] == "RSA-1024"));
    assert!(local_comps.iter().any(|c| c["name"] == "Ed25519-256"));

    // 2. Mixed (TLS + SSH + Local) CLI CBOM in a single CLI invocation
    if let Some(ip) = detect_local_private_ip() {
        let tls_addr = spawn_synthetic_tls12_server(ip);
        let ssh_addr = spawn_synthetic_ssh_server(ip);
        let ssh_uri = format!("ssh://{ssh_addr}");
        let mixed_cbom = tmp_dir.join("out_mixed_cbom.txt");
        let st_mix = Command::new(popspqc_bin())
            .args([
                "scan",
                "--allow-private",
                "--mode",
                "fast",
                "-t",
                &tls_addr.to_string(),
                "-t",
                &ssh_uri,
                "--local",
                tmp_dir.to_str().unwrap(),
                "--format",
                "cbom",
                "-o",
                mixed_cbom.to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(st_mix.success());
        let mix_doc = assert_valid_pinned_cbom_1_6(&mixed_cbom);
        let mix_comps = mix_doc["components"].as_array().unwrap();
        assert!(mix_comps
            .iter()
            .any(|c| c["cryptoProperties"]["assetType"] == "certificate"));
        assert!(mix_comps.iter().any(|c| {
            c["cryptoProperties"]["assetType"] == "protocol"
                && c["cryptoProperties"]["protocolProperties"]["type"] == "ssh"
        }));
        assert!(mix_comps.iter().any(|c| c["name"] == "RSA-1024"));
    }

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn sarif_cli_output_validates_against_pinned_schema() {
    let root = workspace_root();
    let sarif_schema_text =
        fs::read_to_string(root.join("schemas/sarif-2.1.0.schema.json")).unwrap();
    let _sarif_schema: Value = serde_json::from_str(&sarif_schema_text).unwrap();

    let tmp_dir = std::env::temp_dir().join(format!("popspqc_sarif_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();
    fs::write(
        tmp_dir.join("authorized_keys"),
        format!("{}\n", make_synthetic_ssh_rsa_1024_line()),
    )
    .unwrap();

    let sarif_out = tmp_dir.join("out_sarif.txt");
    let st = Command::new(popspqc_bin())
        .args([
            "scan",
            "--local",
            tmp_dir.to_str().unwrap(),
            "--format",
            "sarif",
            "-o",
            sarif_out.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success());

    let doc: Value = serde_json::from_str(&fs::read_to_string(&sarif_out).unwrap()).unwrap();
    assert_eq!(doc["version"], "2.1.0");
    let rules = doc["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .expect("SARIF driver.rules must be populated");
    assert!(rules.iter().any(|r| {
        r["id"] == "RSA-1024-KEY-OR-CERT" && r["properties"]["security-severity"] == "9.0"
    }));
    let results = doc["runs"][0]["results"].as_array().unwrap();
    assert!(results.iter().any(|r| {
        r["ruleId"] == "RSA-1024-KEY-OR-CERT"
            && r["level"] == "error"
            && r["locations"][0]["physicalLocation"]["region"]["startLine"] == 1
    }));

    if Command::new("python3")
        .args(["-c", "import jsonschema"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        let py_st = Command::new("python3")
            .arg(root.join("scripts/validate-schemas.py"))
            .args(["--kind", "sarif", "--input", sarif_out.to_str().unwrap()])
            .status()
            .unwrap();
        assert!(
            py_st.success(),
            "scripts/validate-schemas.py rejected SARIF"
        );
    }

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn sarif_cli_bare_local_filename_and_spaces_validate_against_pinned_schema() {
    let root = workspace_root();
    let tmp_dir = std::env::temp_dir().join(format!(
        "popspqc_sarif_bare_and_space_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp_dir);
    let space_dir = tmp_dir.join("My Keys");
    fs::create_dir_all(&space_dir).unwrap();

    let key_line = format!("{}\n", make_synthetic_ssh_rsa_1024_line());
    fs::write(tmp_dir.join("authorized_keys"), &key_line).unwrap();
    fs::write(space_dir.join("authorized_keys"), &key_line).unwrap();

    // 1. Bare relative filename from its parent directory MUST NOT emit `tls://authorized_keys`
    let bare_sarif = tmp_dir.join("bare.sarif.json");
    let st_bare = Command::new(popspqc_bin())
        .current_dir(&tmp_dir)
        .args([
            "scan",
            "-l",
            "authorized_keys",
            "-f",
            "sarif",
            "-o",
            bare_sarif.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st_bare.success());
    let bare_doc: Value = serde_json::from_str(&fs::read_to_string(&bare_sarif).unwrap()).unwrap();
    let bare_uri = bare_doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
        ["artifactLocation"]["uri"]
        .as_str()
        .unwrap();
    assert_eq!(bare_uri, "authorized_keys");

    // 2. Path containing spaces MUST percent-encode `%20` in `file://` URI
    let space_sarif = tmp_dir.join("space.sarif.json");
    let st_space = Command::new(popspqc_bin())
        .args([
            "scan",
            "-l",
            space_dir.join("authorized_keys").to_str().unwrap(),
            "-f",
            "sarif",
            "-o",
            space_sarif.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st_space.success());
    let space_doc: Value =
        serde_json::from_str(&fs::read_to_string(&space_sarif).unwrap()).unwrap();
    let space_uri = space_doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
        ["artifactLocation"]["uri"]
        .as_str()
        .unwrap();
    assert!(
        space_uri.contains("My%20Keys/authorized_keys") && !space_uri.contains(' '),
        "expected percent-encoded URI without raw spaces, got: {space_uri}"
    );

    if Command::new("python3")
        .args(["-c", "import jsonschema"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        for p in [&bare_sarif, &space_sarif] {
            let py_st = Command::new("python3")
                .arg(root.join("scripts/validate-schemas.py"))
                .args(["--kind", "sarif", "--input", p.to_str().unwrap()])
                .status()
                .unwrap();
            assert!(py_st.success(), "validate-schemas.py rejected {p:?}");
        }
    }

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn release_workflow_and_build_script_have_no_stale_branding_timeouts_or_duplicate_checksum_globs() {
    let root = workspace_root();

    let release_yml = root.join(".github/workflows/release.yml");
    if release_yml.exists() {
        let content = fs::read_to_string(&release_yml).unwrap();
        assert!(
            !content.contains("`sentinel "),
            "release.yml still contains stale `sentinel` CLI branding"
        );
        assert!(
            content.contains("popspqc {ver}"),
            "release.yml must stamp verified `popspqc <ver>` CLI version"
        );
        assert!(
            !content.contains("urlopen(req)"),
            "release.yml urllib.request.urlopen must specify an explicit timeout"
        );
        assert!(
            content.contains("urlopen(req, timeout="),
            "release.yml must pass timeout= to urllib.request.urlopen"
        );
    }

    let build_sh = root.join("scripts/build-binaries.sh");
    if build_sh.exists() {
        let content = fs::read_to_string(&build_sh).unwrap();
        assert!(
            !content.contains("popspqc-linux-*"),
            "scripts/build-binaries.sh must not use `popspqc-linux-*` glob that duplicates .tar.gz entries in SHA256SUMS"
        );
        assert!(
            !content.as_bytes().contains(&b'\r'),
            "scripts/build-binaries.sh must remain LF-only"
        );
    }
}
