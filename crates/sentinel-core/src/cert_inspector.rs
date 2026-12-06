// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::fmt::Write as _;

use base64::Engine;
use chrono::{DateTime, SecondsFormat, Utc};
use sentinel_verified::tls_wire::compute_unsigned_be_bits;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x509_parser::prelude::*;
use zeroize::Zeroizing;

/// Provenance of a discovered public key or private-key header so rules separate
/// TLS X.509 certificate remediation from SSH host/user keys and `known_hosts` entries.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyContextKind {
    #[default]
    X509Certificate,
    SshHostOrAuthorizedKey,
    SshKnownHosts,
    PrivateKeyFile,
}

/// Role of an X.509 certificate within a TLS chain or local trust bundle so remediation rules
/// never recommend leaf ACME (`certbot renew`) actions on upstream Intermediate or Root CAs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum CertChainRole {
    #[default]
    NotApplicable,
    Leaf,
    IntermediateCa,
    RootCa,
}

/// Public-key metadata extracted from an X.509 certificate, SSH public key, or private-key header.
///
/// Never stores raw private key bytes. When a key's bit size cannot be measured (for example,
/// an encrypted PEM private key or malformed ASN.1 structure), `key_size_bits` remains `None`
/// and `parse_note` records the exact reason—never inferring a default like `2048`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PublicKeyInventory {
    pub algorithm: String,
    pub key_size_bits: Option<u32>,
    pub context_kind: KeyContextKind,
    #[serde(default)]
    pub is_ca: bool,
    #[serde(default)]
    pub chain_role: CertChainRole,
    pub sha256_fingerprint: Option<String>,
    /// SHA-256 digest of the public-key structure (`SubjectPublicKeyInfo`, SSH public blob, or RSA modulus `n`)
    /// used to deduplicate `related-crypto-material` entries across renewed certificates and local keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_sha256: Option<String>,
    pub parse_note: Option<String>,
    pub signature_algorithm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub common_name: Option<String>,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub not_before_rfc3339: Option<String>,
    pub not_after_rfc3339: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after_unix: Option<i64>,
    pub san_dns_names: Vec<String>,
}

impl PublicKeyInventory {
    /// Stable deduplication key across certificate/key findings and CycloneDX CBOM export.
    pub fn dedup_key(&self) -> String {
        if let Some(fp) = &self.sha256_fingerprint {
            fp.clone()
        } else {
            format!(
                "{}:{}:{}:{}",
                self.algorithm,
                self.key_size_bits.unwrap_or(0),
                self.subject.as_deref().unwrap_or(""),
                self.not_after_rfc3339.as_deref().unwrap_or("")
            )
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum InspectError {
    #[error("failed to parse X.509 certificate: {0}")]
    X509Parse(String),
    #[error("unrecognized or malformed key format")]
    UnrecognizedKeyFormat,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut s = String::with_capacity(64);
    for b in digest {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Looks up NIST CSOR post-quantum OIDs ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) ML-KEM,
/// [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) ML-DSA, and
/// [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) SLH-DSA) by dotted OID string.
/// Returns `(canonical_name, public_key_bits, is_signature_alg)`.
fn lookup_nist_pqc_oid_str(oid: &str) -> Option<(&'static str, u32, bool)> {
    match oid {
        "2.16.840.1.101.3.4.3.17" => Some(("ML-DSA-44", 1312 * 8, true)),
        "2.16.840.1.101.3.4.3.18" => Some(("ML-DSA-65", 1952 * 8, true)),
        "2.16.840.1.101.3.4.3.19" => Some(("ML-DSA-87", 2592 * 8, true)),
        "2.16.840.1.101.3.4.3.20" => Some(("SLH-DSA-SHA2-128s", 256, true)),
        "2.16.840.1.101.3.4.3.21" => Some(("SLH-DSA-SHA2-128f", 256, true)),
        "2.16.840.1.101.3.4.3.22" => Some(("SLH-DSA-SHA2-192s", 384, true)),
        "2.16.840.1.101.3.4.3.23" => Some(("SLH-DSA-SHA2-192f", 384, true)),
        "2.16.840.1.101.3.4.3.24" => Some(("SLH-DSA-SHA2-256s", 512, true)),
        "2.16.840.1.101.3.4.3.25" => Some(("SLH-DSA-SHA2-256f", 512, true)),
        "2.16.840.1.101.3.4.3.26" => Some(("SLH-DSA-SHAKE-128s", 256, true)),
        "2.16.840.1.101.3.4.3.27" => Some(("SLH-DSA-SHAKE-128f", 256, true)),
        "2.16.840.1.101.3.4.3.28" => Some(("SLH-DSA-SHAKE-192s", 384, true)),
        "2.16.840.1.101.3.4.3.29" => Some(("SLH-DSA-SHAKE-192f", 384, true)),
        "2.16.840.1.101.3.4.3.30" => Some(("SLH-DSA-SHAKE-256s", 512, true)),
        "2.16.840.1.101.3.4.3.31" => Some(("SLH-DSA-SHAKE-256f", 512, true)),
        "2.16.840.1.101.3.4.4.1" => Some(("ML-KEM-512", 800 * 8, false)),
        "2.16.840.1.101.3.4.4.2" => Some(("ML-KEM-768", 1184 * 8, false)),
        "2.16.840.1.101.3.4.4.3" => Some(("ML-KEM-1024", 1568 * 8, false)),
        _ => None,
    }
}

/// Looks up DER-encoded NIST CSOR post-quantum OIDs (`2.16.840.1.101.3.4.{3,4}.*` ->
/// `60 86 48 01 65 03 04 {03|04} <arc>`) in unencrypted PKCS#8 `PrivateKeyInfo` headers.
fn lookup_nist_pqc_der_oid(oid_bytes: &[u8]) -> Option<(&'static str, u32)> {
    const PREFIX: [u8; 7] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04];
    if oid_bytes.len() != 9 || oid_bytes[..7] != PREFIX {
        return None;
    }
    match (oid_bytes[7], oid_bytes[8]) {
        (0x03, 0x11) => Some(("ML-DSA-44", 1312 * 8)),
        (0x03, 0x12) => Some(("ML-DSA-65", 1952 * 8)),
        (0x03, 0x13) => Some(("ML-DSA-87", 2592 * 8)),
        (0x03, 0x14) => Some(("SLH-DSA-SHA2-128s", 256)),
        (0x03, 0x15) => Some(("SLH-DSA-SHA2-128f", 256)),
        (0x03, 0x16) => Some(("SLH-DSA-SHA2-192s", 384)),
        (0x03, 0x17) => Some(("SLH-DSA-SHA2-192f", 384)),
        (0x03, 0x18) => Some(("SLH-DSA-SHA2-256s", 512)),
        (0x03, 0x19) => Some(("SLH-DSA-SHA2-256f", 512)),
        (0x03, 0x1A) => Some(("SLH-DSA-SHAKE-128s", 256)),
        (0x03, 0x1B) => Some(("SLH-DSA-SHAKE-128f", 256)),
        (0x03, 0x1C) => Some(("SLH-DSA-SHAKE-192s", 384)),
        (0x03, 0x1D) => Some(("SLH-DSA-SHAKE-192f", 384)),
        (0x03, 0x1E) => Some(("SLH-DSA-SHAKE-256s", 512)),
        (0x03, 0x1F) => Some(("SLH-DSA-SHAKE-256f", 512)),
        (0x04, 0x01) => Some(("ML-KEM-512", 800 * 8)),
        (0x04, 0x02) => Some(("ML-KEM-768", 1184 * 8)),
        (0x04, 0x03) => Some(("ML-KEM-1024", 1568 * 8)),
        _ => None,
    }
}

/// Parses a single DER-encoded X.509 certificate (standalone or local file).
///
/// Without chain context the role comes from the certificate itself: a `CA:TRUE` certificate
/// in a local trust bundle is classified as `RootCa` / `IntermediateCa`, anything else as `Leaf`.
pub fn inspect_der_certificate(der: &[u8]) -> Result<PublicKeyInventory, InspectError> {
    inspect_der_certificate_with_position(der, None)
}

/// Parses a DER-encoded X.509 certificate with its `chain_index` in a server-presented chain
/// to classify `Leaf` vs `IntermediateCa` vs `RootCa`.
///
/// Index `0` is the end-entity certificate the server authenticates with, so it is always
/// `Leaf`, even when it is self-signed or carries `CA:TRUE`. Otherwise a misconfigured server
/// that presents a CA certificate as its own would skip the leaf checks (hostname, expiry,
/// SHA-1 signature, RSA < 2048).
pub fn inspect_der_certificate_in_chain(
    der: &[u8],
    chain_index: usize,
) -> Result<PublicKeyInventory, InspectError> {
    inspect_der_certificate_with_position(der, Some(chain_index))
}

fn classify_chain_role(
    is_ca: bool,
    self_issued: bool,
    chain_index: Option<usize>,
) -> CertChainRole {
    match chain_index {
        Some(0) => CertChainRole::Leaf,
        Some(_) if self_issued => CertChainRole::RootCa,
        Some(_) => CertChainRole::IntermediateCa,
        None if is_ca && self_issued => CertChainRole::RootCa,
        None if is_ca => CertChainRole::IntermediateCa,
        None => CertChainRole::Leaf,
    }
}

fn inspect_der_certificate_with_position(
    der: &[u8],
    chain_index: Option<usize>,
) -> Result<PublicKeyInventory, InspectError> {
    let (_, cert) =
        X509Certificate::from_der(der).map_err(|e| InspectError::X509Parse(e.to_string()))?;

    let fingerprint = sha256_hex(der);
    let spki = cert.public_key();
    let spki_fp = sha256_hex(spki.raw);
    let oid_str = spki.algorithm.algorithm.to_id_string();

    let (algorithm, key_size_bits, parse_note) = match spki.parsed() {
        Ok(x509_parser::public_key::PublicKey::RSA(rsa)) => {
            match compute_unsigned_be_bits(rsa.modulus) {
                Some(bits) => ("RSA".to_string(), Some(bits), None),
                None => (
                    "RSA".to_string(),
                    None,
                    Some("X.509 RSA modulus is zero or empty".to_string()),
                ),
            }
        }
        Ok(x509_parser::public_key::PublicKey::EC(ec)) => {
            let curve_oid = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|a| a.as_oid().ok())
                .map(|o| o.to_id_string())
                .unwrap_or_default();
            let (name, bits) = match curve_oid.as_str() {
                "1.2.840.10045.3.1.7" => ("ECDSA-P256", Some(256)),
                "1.3.132.0.34" => ("ECDSA-P384", Some(384)),
                "1.3.132.0.35" => ("ECDSA-P521", Some(521)),
                _ => {
                    let est = (ec.data().len().saturating_sub(1) * 4) as u32;
                    ("ECDSA", if est > 0 { Some(est) } else { None })
                }
            };
            (name.to_string(), bits, None)
        }
        _ => match oid_str.as_str() {
            "1.3.101.110" => ("X25519".to_string(), Some(256), None),
            "1.3.101.111" => ("X448".to_string(), Some(448), None),
            "1.3.101.112" => ("Ed25519".to_string(), Some(256), None),
            "1.3.101.113" => ("Ed448".to_string(), Some(456), None),
            _ => match lookup_nist_pqc_oid_str(&oid_str) {
                Some((name, bits, _)) => (name.to_string(), Some(bits), None),
                None => (
                    format!("OID:{oid_str}"),
                    None,
                    Some(format!("Unrecognized SubjectPublicKeyInfo OID {oid_str}")),
                ),
            },
        },
    };

    let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
    let signature_algorithm = Some(match sig_oid.as_str() {
        "1.2.840.113549.1.1.5" => "SHA1withRSA".to_string(),
        "1.2.840.113549.1.1.10" => "RSASSA-PSS".to_string(),
        "1.2.840.113549.1.1.11" => "SHA256withRSA".to_string(),
        "1.2.840.113549.1.1.12" => "SHA384withRSA".to_string(),
        "1.2.840.113549.1.1.13" => "SHA512withRSA".to_string(),
        "1.2.840.10045.4.3.2" => "ECDSAwithSHA256".to_string(),
        "1.2.840.10045.4.3.3" => "ECDSAwithSHA384".to_string(),
        "1.2.840.10045.4.3.4" => "ECDSAwithSHA512".to_string(),
        "1.3.101.112" => "Ed25519".to_string(),
        "1.3.101.113" => "Ed448".to_string(),
        _ => match lookup_nist_pqc_oid_str(&sig_oid) {
            Some((name, _, true)) => name.to_string(),
            _ => sig_oid,
        },
    });

    let mut san_dns_names = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            if let GeneralName::DNSName(dns) = name {
                san_dns_names.push((*dns).to_string());
            }
        }
    }

    let not_before_ts = cert.validity().not_before.timestamp();
    let not_after_ts = cert.validity().not_after.timestamp();
    let not_before_rfc3339 = DateTime::<Utc>::from_timestamp(not_before_ts, 0)
        .map(|dt| dt.to_rfc3339_opts(SecondsFormat::Secs, true));
    let not_after_rfc3339 = DateTime::<Utc>::from_timestamp(not_after_ts, 0)
        .map(|dt| dt.to_rfc3339_opts(SecondsFormat::Secs, true));

    let is_ca = cert.is_ca();
    let subject_str = cert.subject().to_string();
    let issuer_str = cert.issuer().to_string();
    let common_name = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map(String::from);

    let chain_role = classify_chain_role(is_ca, subject_str == issuer_str, chain_index);

    Ok(PublicKeyInventory {
        algorithm,
        key_size_bits,
        context_kind: KeyContextKind::X509Certificate,
        is_ca,
        chain_role,
        sha256_fingerprint: Some(fingerprint),
        public_key_sha256: Some(spki_fp),
        parse_note,
        signature_algorithm,
        common_name,
        subject: Some(subject_str),
        issuer: Some(issuer_str),
        not_before_rfc3339,
        not_after_rfc3339,
        not_before_unix: Some(not_before_ts),
        not_after_unix: Some(not_after_ts),
        san_dns_names,
    })
}

/// Checks RFC 6125 DNS identity matching (`SAN` DNS names, or fallback `CN` when SAN is absent),
/// supporting exact ASCII case-insensitive matches and single-label leftmost wildcards (`*.example.com`).
pub fn hostname_matches_cert(hostname: &str, cert: &PublicKeyInventory) -> bool {
    let host = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }

    let matches_pattern = |pat: &str| -> bool {
        let p = pat.trim().trim_end_matches('.').to_ascii_lowercase();
        if p == host {
            return true;
        }
        if let Some(suffix) = p.strip_prefix("*.") {
            // Must have at least two labels in suffix (`example.com`) and match exactly ONE leftmost label
            if suffix.contains('.') && host.len() > suffix.len() + 1 && host.ends_with(suffix) {
                let prefix = &host[..host.len() - suffix.len()];
                if let Some(label) = prefix.strip_suffix('.') {
                    return !label.is_empty() && !label.contains('.');
                }
            }
        }
        false
    };

    if !cert.san_dns_names.is_empty() {
        cert.san_dns_names.iter().any(|san| matches_pattern(san))
    } else if let Some(cn) = &cert.common_name {
        matches_pattern(cn)
    } else {
        false
    }
}

/// Maximum PEM blocks parsed from a single file (`512` covers full OS CA bundles while preventing
/// CPU amplification on crafted multi-thousand-block PEM bombs).
pub const MAX_PEM_BLOCKS_PER_FILE: usize = 512;

/// Parses PEM-encoded X.509 certificate(s) from bytes (bounded to `MAX_PEM_BLOCKS_PER_FILE`).
pub fn inspect_pem_certificates(pem_bytes: &[u8]) -> Result<Vec<PublicKeyInventory>, InspectError> {
    let mut results = Vec::new();
    for pem_res in Pem::iter_from_buffer(pem_bytes) {
        if results.len() >= MAX_PEM_BLOCKS_PER_FILE {
            break;
        }
        let pem = pem_res.map_err(|e| InspectError::X509Parse(e.to_string()))?;
        if pem.label == "CERTIFICATE" {
            results.push(inspect_der_certificate(&pem.contents)?);
        }
    }
    if results.is_empty() {
        return Err(InspectError::UnrecognizedKeyFormat);
    }
    Ok(results)
}

/// Inspects an OpenSSH public key line (`ssh-rsa AAAA...`, `ssh-ed25519 AAAA...`, `ecdsa-sha2-* AAAA...`).
pub fn inspect_openssh_public_key_line(line: &str) -> Result<PublicKeyInventory, InspectError> {
    inspect_openssh_public_key_line_with_context(line, KeyContextKind::SshHostOrAuthorizedKey)
}

/// Inspects an OpenSSH public key line tagged with its file provenance (`authorized_keys`/`*.pub` vs `known_hosts`).
pub fn inspect_openssh_public_key_line_with_context(
    line: &str,
    context_kind: KeyContextKind,
) -> Result<PublicKeyInventory, InspectError> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Err(InspectError::UnrecognizedKeyFormat);
    }
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    let key_idx = tokens
        .iter()
        .position(|t| {
            matches!(
                *t,
                "ssh-rsa"
                    | "ssh-dss"
                    | "ssh-ed25519"
                    | "sk-ssh-ed25519@openssh.com"
                    | "ecdsa-sha2-nistp256"
                    | "ecdsa-sha2-nistp384"
                    | "ecdsa-sha2-nistp521"
            )
        })
        .ok_or(InspectError::UnrecognizedKeyFormat)?;

    if tokens.len() <= key_idx + 1 {
        return Err(InspectError::UnrecognizedKeyFormat);
    }
    let key_type = tokens[key_idx];
    let b64_blob = tokens[key_idx + 1];
    let comment = if tokens.len() > key_idx + 2 {
        Some(tokens[key_idx + 2..].join(" "))
    } else if context_kind == KeyContextKind::SshKnownHosts && key_idx > 0 {
        Some(format!("known_hosts peer {}", tokens[0]))
    } else {
        None
    };

    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64_blob)
        .map_err(|_| InspectError::UnrecognizedKeyFormat)?;
    let fp = sha256_hex(&raw);

    let (algorithm, key_size_bits, parse_note) = match key_type {
        "ssh-ed25519" | "sk-ssh-ed25519@openssh.com" => ("Ed25519".to_string(), Some(256), None),
        "ecdsa-sha2-nistp256" => ("ECDSA-P256".to_string(), Some(256), None),
        "ecdsa-sha2-nistp384" => ("ECDSA-P384".to_string(), Some(384), None),
        "ecdsa-sha2-nistp521" => ("ECDSA-P521".to_string(), Some(521), None),
        "ssh-dss" => ("DSA".to_string(), Some(1024), None),
        "ssh-rsa" => match parse_ssh_rsa_blob_bits(&raw) {
            Some(bits) => ("RSA".to_string(), Some(bits), None),
            None => (
                "RSA".to_string(),
                None,
                Some("Malformed OpenSSH ssh-rsa public key wire blob".to_string()),
            ),
        },
        _ => return Err(InspectError::UnrecognizedKeyFormat),
    };

    Ok(PublicKeyInventory {
        algorithm,
        key_size_bits,
        context_kind,
        sha256_fingerprint: Some(fp.clone()),
        public_key_sha256: Some(fp),
        parse_note,
        subject: comment,
        ..Default::default()
    })
}

/// Inspects all private-key PEM blocks (or a single binary PKCS#1 DER key) inside a `Zeroizing` buffer,
/// measuring exact PKCS#1 / PKCS#8 / OpenSSH public modulus bit lengths when unencrypted and leaving
/// `key_size_bits: None` with an explicit diagnostic note if encrypted or malformed.
/// Never retains or emits private key material.
pub fn inspect_private_keys_zeroized(raw_bytes: Zeroizing<Vec<u8>>) -> Vec<PublicKeyInventory> {
    let text = match core::str::from_utf8(&raw_bytes) {
        Ok(s) => s,
        Err(_) => {
            return match parse_pkcs1_rsa_modulus_info(&raw_bytes) {
                Ok((bits, mod_fp)) => vec![PublicKeyInventory {
                    algorithm: "RSA".to_string(),
                    key_size_bits: Some(bits),
                    context_kind: KeyContextKind::PrivateKeyFile,
                    sha256_fingerprint: Some(mod_fp.clone()),
                    public_key_sha256: Some(mod_fp),
                    subject: Some("DER PKCS#1 RSA Private Key".to_string()),
                    ..Default::default()
                }],
                Err(_) => Vec::new(),
            };
        }
    };

    let mut out = Vec::new();
    let mut current_label: Option<String> = None;
    let mut current_block = Zeroizing::new(String::new());

    for line in text.lines() {
        let trimmed = line.trim();
        if current_label.is_none() {
            if let Some(rest) = trimmed.strip_prefix("-----BEGIN ") {
                if let Some(label) = rest.strip_suffix("-----") {
                    if label.ends_with("PRIVATE KEY") {
                        current_label = Some(label.to_string());
                        current_block.clear();
                        current_block.push_str(trimmed);
                        current_block.push('\n');
                    }
                }
            }
        } else if let Some(lbl) = current_label.as_deref() {
            current_block.push_str(trimmed);
            current_block.push('\n');
            let end_line = format!("-----END {lbl}-----");
            if trimmed == end_line {
                if let Some(inv) = inspect_single_pem_private_key_block(lbl, &current_block) {
                    out.push(inv);
                }
                current_label = None;
                current_block.clear();
                if out.len() >= MAX_PEM_BLOCKS_PER_FILE {
                    break;
                }
            }
        }
    }

    // Handle truncated PEM block where BEGIN ... PRIVATE KEY had no matching END marker
    if out.len() < MAX_PEM_BLOCKS_PER_FILE {
        if let Some(lbl) = current_label {
            if let Some(inv) = inspect_single_pem_private_key_block(&lbl, &current_block) {
                out.push(inv);
            }
        }
    }

    out
}

/// Single-key convenience wrapper around [`inspect_private_keys_zeroized`].
pub fn inspect_private_key_header_zeroized(
    raw_bytes: Zeroizing<Vec<u8>>,
) -> Option<PublicKeyInventory> {
    inspect_private_keys_zeroized(raw_bytes).into_iter().next()
}

fn inspect_single_pem_private_key_block(label: &str, block: &str) -> Option<PublicKeyInventory> {
    match label {
        "OPENSSH PRIVATE KEY" => {
            let body: String = block.lines().filter(|l| !l.starts_with("-----")).collect();
            let decoded = match base64::engine::general_purpose::STANDARD.decode(body) {
                Ok(d) => Zeroizing::new(d),
                Err(_) => {
                    return Some(unknown_private_key(
                        "OpenSSH-Private-Key",
                        "Malformed base64 body in OpenSSH private key",
                    ));
                }
            };
            Some(
                parse_openssh_privkey_public_section(&decoded).unwrap_or_else(|| {
                    unknown_private_key(
                        "OpenSSH-Private-Key",
                        "Truncated or unsupported OpenSSH private key public header",
                    )
                }),
            )
        }
        "ENCRYPTED PRIVATE KEY" => Some(unknown_private_key(
            "PKCS8-Encrypted",
            "PKCS#8 private key is encrypted; algorithm and key size cannot be measured without passphrase",
        )),
        "RSA PRIVATE KEY" => {
            if block.contains("ENCRYPTED") || block.contains("DEK-Info:") {
                return Some(unknown_private_key(
                    "RSA",
                    "PEM RSA private key is encrypted (Proc-Type: ENCRYPTED); modulus bit length cannot be measured without passphrase",
                ));
            }
            Some(
                match decode_pem_body_zeroized(block, "BEGIN RSA PRIVATE KEY", "END RSA PRIVATE KEY")
                {
                    Ok(der) => match parse_pkcs1_rsa_modulus_info(&der) {
                        Ok((bits, mod_fp)) => PublicKeyInventory {
                            algorithm: "RSA".to_string(),
                            key_size_bits: Some(bits),
                            context_kind: KeyContextKind::PrivateKeyFile,
                            sha256_fingerprint: Some(mod_fp.clone()),
                            public_key_sha256: Some(mod_fp),
                            subject: Some("PEM PKCS#1 RSA Private Key (modulus measured)".to_string()),
                            ..Default::default()
                        },
                        Err(reason) => unknown_private_key(
                            "RSA",
                            &format!("PKCS#1 RSA private key ASN.1 modulus parse failed: {reason}"),
                        ),
                    },
                    Err(reason) => unknown_private_key("RSA", &reason),
                },
            )
        }
        "PRIVATE KEY" => Some(
            match decode_pem_body_zeroized(block, "BEGIN PRIVATE KEY", "END PRIVATE KEY") {
                Ok(der) => parse_pkcs8_unencrypted_private_key(&der),
                Err(reason) => unknown_private_key("PKCS8-Private-Key", &reason),
            },
        ),
        "EC PRIVATE KEY" => {
            if block.contains("ENCRYPTED") || block.contains("DEK-Info:") {
                return Some(unknown_private_key(
                    "ECDSA",
                    "PEM EC private key is encrypted; curve size cannot be measured without passphrase",
                ));
            }
            Some(
                match decode_pem_body_zeroized(block, "BEGIN EC PRIVATE KEY", "END EC PRIVATE KEY")
                {
                    Ok(der) => parse_sec1_ec_private_key(&der),
                    Err(reason) => unknown_private_key("ECDSA", &reason),
                },
            )
        }
        _ => None,
    }
}

fn unknown_private_key(algorithm: &str, reason: &str) -> PublicKeyInventory {
    PublicKeyInventory {
        algorithm: algorithm.to_string(),
        key_size_bits: None,
        context_kind: KeyContextKind::PrivateKeyFile,
        parse_note: Some(reason.to_string()),
        subject: Some("Unmeasured Private Key".to_string()),
        ..Default::default()
    }
}

fn decode_pem_body_zeroized(
    text: &str,
    begin_marker: &str,
    end_marker: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut in_block = false;
    let mut b64 = Zeroizing::new(String::new());
    let mut saw_end = false;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.contains(begin_marker) && trimmed.starts_with("-----BEGIN ") {
            in_block = true;
            continue;
        }
        if in_block && trimmed.contains(end_marker) && trimmed.starts_with("-----END ") {
            saw_end = true;
            break;
        }
        if in_block && !trimmed.is_empty() && !trimmed.contains(':') {
            b64.push_str(trimmed);
        }
    }

    if !in_block || !saw_end || b64.is_empty() {
        return Err("Incomplete or missing PEM armor boundaries".to_string());
    }
    base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .map(Zeroizing::new)
        .map_err(|_| "Invalid base64 encoding in PEM private key body".to_string())
}

/// Reads an ASN.1 DER TLV (`tag`, `value_slice`, `remaining_slice`) safely without panics.
fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), &'static str> {
    if input.len() < 2 {
        return Err("truncated ASN.1 header");
    }
    let tag = input[0];
    let first_len = input[1] as usize;
    let (header_len, content_len) = if (first_len & 0x80) == 0 {
        (2usize, first_len)
    } else {
        let num_octets = first_len & 0x7F;
        if num_octets == 0 || num_octets > 4 {
            return Err("unsupported or indefinite ASN.1 length");
        }
        if input.len() < 2 + num_octets {
            return Err("truncated ASN.1 multi-byte length");
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | (b as usize);
        }
        (2 + num_octets, len)
    };

    if input.len() < header_len + content_len {
        return Err("ASN.1 value exceeds buffer length");
    }
    Ok((
        tag,
        &input[header_len..header_len + content_len],
        &input[header_len + content_len..],
    ))
}

/// Parses RFC 8017 PKCS#1 `RSAPrivateKey ::= SEQUENCE { version INTEGER, modulus INTEGER, ... }`
/// and computes the exact bit length of `modulus` without reading private exponents or primes.
pub fn parse_pkcs1_rsa_modulus_bits(der: &[u8]) -> Result<u32, &'static str> {
    parse_pkcs1_rsa_modulus_info(der).map(|(bits, _)| bits)
}

fn parse_pkcs1_rsa_modulus_info(der: &[u8]) -> Result<(u32, String), &'static str> {
    let (seq_tag, seq_body, _) = read_der_tlv(der)?;
    if seq_tag != 0x30 {
        return Err("expected outer ASN.1 SEQUENCE (0x30)");
    }
    let (ver_tag, _ver_bytes, rest) = read_der_tlv(seq_body)?;
    if ver_tag != 0x02 {
        return Err("expected version INTEGER (0x02)");
    }
    let (mod_tag, mod_bytes, _after_mod) = read_der_tlv(rest)?;
    if mod_tag != 0x02 {
        return Err("expected modulus INTEGER (0x02)");
    }
    let bits = compute_unsigned_be_bits(mod_bytes).ok_or("RSA modulus INTEGER is zero or empty")?;
    if bits < 128 {
        return Err("RSA modulus implausibly small (< 128 bits)");
    }
    let nz_idx = mod_bytes.iter().position(|&b| b != 0).unwrap_or(0);
    Ok((bits, sha256_hex(&mod_bytes[nz_idx..])))
}

/// Parses RFC 5208 unencrypted PKCS#8 `PrivateKeyInfo` to extract RSA modulus bit length or Ed25519/ECDSA metadata.
fn parse_pkcs8_unencrypted_private_key(der: &[u8]) -> PublicKeyInventory {
    let parsed = (|| -> Result<PublicKeyInventory, &'static str> {
        let (seq_tag, seq_body, _) = read_der_tlv(der)?;
        if seq_tag != 0x30 {
            return Err("expected PKCS#8 outer SEQUENCE");
        }
        let (ver_tag, _, rest) = read_der_tlv(seq_body)?;
        if ver_tag != 0x02 {
            return Err("expected PKCS#8 version INTEGER");
        }
        let (alg_tag, alg_body, rest2) = read_der_tlv(rest)?;
        if alg_tag != 0x30 {
            return Err("expected PKCS#8 AlgorithmIdentifier SEQUENCE");
        }
        let (oid_tag, oid_bytes, alg_params) = read_der_tlv(alg_body)?;
        if oid_tag != 0x06 {
            return Err("expected AlgorithmIdentifier OID");
        }
        let (pk_tag, pk_octet, _) = read_der_tlv(rest2)?;
        if pk_tag != 0x04 {
            return Err("expected PKCS#8 privateKey OCTET STRING");
        }

        // rsaEncryption OID: 1.2.840.113549.1.1.1 -> 2A 86 48 86 F7 0D 01 01 01
        if oid_bytes == OID_RSA_ENCRYPTION {
            let (bits, mod_fp) = parse_pkcs1_rsa_modulus_info(pk_octet)?;
            return Ok(PublicKeyInventory {
                algorithm: "RSA".to_string(),
                key_size_bits: Some(bits),
                context_kind: KeyContextKind::PrivateKeyFile,
                sha256_fingerprint: Some(mod_fp.clone()),
                public_key_sha256: Some(mod_fp),
                subject: Some("PEM PKCS#8 RSA Private Key (modulus measured)".to_string()),
                ..Default::default()
            });
        }
        // RFC 8410 SafeCurves OIDs: 1.3.101.{110=X25519, 111=X448, 112=Ed25519, 113=Ed448}
        if let [0x2B, 0x65, arc @ (0x6E..=0x71)] = oid_bytes {
            let (name, bits) = match arc {
                0x6E => ("X25519", 256),
                0x6F => ("X448", 448),
                0x70 => ("Ed25519", 256),
                0x71 => ("Ed448", 456),
                _ => unreachable!(),
            };
            return Ok(PublicKeyInventory {
                algorithm: name.to_string(),
                key_size_bits: Some(bits),
                context_kind: KeyContextKind::PrivateKeyFile,
                subject: Some(format!("PEM PKCS#8 {name} Private Key")),
                ..Default::default()
            });
        }
        // NIST CSOR FIPS 203/204/205 ML-DSA, SLH-DSA, and ML-KEM OIDs
        if let Some((pqc_name, pqc_bits)) = lookup_nist_pqc_der_oid(oid_bytes) {
            return Ok(PublicKeyInventory {
                algorithm: pqc_name.to_string(),
                key_size_bits: Some(pqc_bits),
                context_kind: KeyContextKind::PrivateKeyFile,
                subject: Some(format!("PEM PKCS#8 {pqc_name} Private Key")),
                ..Default::default()
            });
        }
        // id-ecPublicKey OID: 1.2.840.10045.2.1 -> 2A 86 48 CE 3D 02 01
        if oid_bytes == [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01] {
            if let Ok((0x06, curve_oid, _)) = read_der_tlv(alg_params) {
                let (name, bits) = match curve_oid {
                    [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07] => ("ECDSA-P256", Some(256)),
                    [0x2B, 0x81, 0x04, 0x00, 0x22] => ("ECDSA-P384", Some(384)),
                    [0x2B, 0x81, 0x04, 0x00, 0x23] => ("ECDSA-P521", Some(521)),
                    _ => ("ECDSA", None),
                };
                return Ok(PublicKeyInventory {
                    algorithm: name.to_string(),
                    key_size_bits: bits,
                    context_kind: KeyContextKind::PrivateKeyFile,
                    parse_note: if bits.is_none() {
                        Some("Unrecognized EC curve OID in PKCS#8 header".to_string())
                    } else {
                        None
                    },
                    subject: Some("PEM PKCS#8 EC Private Key".to_string()),
                    ..Default::default()
                });
            }
        }
        Err("unrecognized PKCS#8 algorithm OID")
    })();

    parsed.unwrap_or_else(|e| {
        unknown_private_key(
            "PKCS8-Private-Key",
            &format!("PKCS#8 ASN.1 header parse failed: {e}"),
        )
    })
}

const OID_RSA_ENCRYPTION: [u8; 9] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];

/// Parses RFC 5915 SEC1 `ECPrivateKey ::= SEQUENCE { version INTEGER, privateKey OCTET STRING, [0] EXPLICIT OID OPTIONAL, ... }`.
fn parse_sec1_ec_private_key(der: &[u8]) -> PublicKeyInventory {
    let parsed = (|| -> Result<PublicKeyInventory, &'static str> {
        let (seq_tag, seq_body, _) = read_der_tlv(der)?;
        if seq_tag != 0x30 {
            return Err("expected SEC1 outer SEQUENCE");
        }
        let (ver_tag, _, rest) = read_der_tlv(seq_body)?;
        if ver_tag != 0x02 {
            return Err("expected SEC1 version INTEGER");
        }
        let (pk_tag, pk_octets, mut rest2) = read_der_tlv(rest)?;
        if pk_tag != 0x04 {
            return Err("expected SEC1 privateKey OCTET STRING");
        }
        while !rest2.is_empty() {
            let (tag, val, next) = read_der_tlv(rest2)?;
            if tag == 0xA0 {
                let (oid_tag, curve_oid, _) = read_der_tlv(val)?;
                if oid_tag == 0x06 {
                    let (name, bits) = match curve_oid {
                        [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07] => {
                            ("ECDSA-P256", Some(256))
                        }
                        [0x2B, 0x81, 0x04, 0x00, 0x22] => ("ECDSA-P384", Some(384)),
                        [0x2B, 0x81, 0x04, 0x00, 0x23] => ("ECDSA-P521", Some(521)),
                        _ => ("ECDSA", None),
                    };
                    return Ok(PublicKeyInventory {
                        algorithm: name.to_string(),
                        key_size_bits: bits,
                        context_kind: KeyContextKind::PrivateKeyFile,
                        parse_note: if bits.is_none() {
                            Some("Unrecognized EC curve OID in SEC1 header".to_string())
                        } else {
                            None
                        },
                        subject: Some("PEM SEC1 EC Private Key".to_string()),
                        ..Default::default()
                    });
                }
            }
            rest2 = next;
        }
        // Fallback to private scalar octet length (32B=P-256, 48B=P-384, 66B=P-521) when [0] parameters omitted
        let (name, bits) = match pk_octets.len() {
            32 => ("ECDSA-P256", Some(256)),
            48 => ("ECDSA-P384", Some(384)),
            65 | 66 => ("ECDSA-P521", Some(521)),
            _ => ("ECDSA", None),
        };
        Ok(PublicKeyInventory {
            algorithm: name.to_string(),
            key_size_bits: bits,
            context_kind: KeyContextKind::PrivateKeyFile,
            parse_note: if bits.is_none() {
                Some(
                    "SEC1 EC private key omits namedCurve OID and has non-standard scalar length"
                        .to_string(),
                )
            } else {
                None
            },
            subject: Some("PEM SEC1 EC Private Key".to_string()),
            ..Default::default()
        })
    })();

    parsed.unwrap_or_else(|e| {
        unknown_private_key("ECDSA", &format!("SEC1 EC ASN.1 header parse failed: {e}"))
    })
}

fn parse_openssh_privkey_public_section(decoded: &[u8]) -> Option<PublicKeyInventory> {
    const MAGIC: &[u8] = b"openssh-key-v1\0";
    if !decoded.starts_with(MAGIC) {
        return None;
    }
    let mut pos = MAGIC.len();
    let _ciphername = read_ssh_bytes(decoded, &mut pos)?;
    let _kdfname = read_ssh_bytes(decoded, &mut pos)?;
    let _kdfoptions = read_ssh_bytes(decoded, &mut pos)?;
    if decoded.len() < pos + 4 {
        return None;
    }
    let num_keys = u32::from_be_bytes(decoded[pos..pos + 4].try_into().ok()?);
    pos += 4;
    if num_keys == 0 {
        return None;
    }
    let pub_blob = read_ssh_bytes(decoded, &mut pos)?;
    let fp = sha256_hex(pub_blob);
    let mut blob_pos = 0;
    let ktype = core::str::from_utf8(read_ssh_bytes(pub_blob, &mut blob_pos)?).ok()?;
    let (alg, bits, note) = match ktype {
        "ssh-ed25519" | "sk-ssh-ed25519@openssh.com" => ("Ed25519".to_string(), Some(256), None),
        "ssh-rsa" => match parse_ssh_rsa_blob_bits(pub_blob) {
            Some(b) => ("RSA".to_string(), Some(b), None),
            None => (
                "RSA".to_string(),
                None,
                Some("Malformed ssh-rsa public section in OpenSSH private key".to_string()),
            ),
        },
        "ecdsa-sha2-nistp256" => ("ECDSA-P256".to_string(), Some(256), None),
        "ecdsa-sha2-nistp384" => ("ECDSA-P384".to_string(), Some(384), None),
        "ecdsa-sha2-nistp521" => ("ECDSA-P521".to_string(), Some(521), None),
        _ => (
            ktype.to_string(),
            None,
            Some(format!("Unrecognized OpenSSH key type {ktype}")),
        ),
    };

    Some(PublicKeyInventory {
        algorithm: alg,
        key_size_bits: bits,
        context_kind: KeyContextKind::SshHostOrAuthorizedKey,
        sha256_fingerprint: Some(fp.clone()),
        public_key_sha256: Some(fp),
        parse_note: note,
        subject: Some("OpenSSH Private Key (public header)".to_string()),
        ..Default::default()
    })
}

fn parse_ssh_rsa_blob_bits(blob: &[u8]) -> Option<u32> {
    let mut pos = 0;
    let ktype = read_ssh_bytes(blob, &mut pos)?;
    if ktype != b"ssh-rsa" {
        return None;
    }
    let _exponent = read_ssh_bytes(blob, &mut pos)?;
    let modulus = read_ssh_bytes(blob, &mut pos)?;
    compute_unsigned_be_bits(modulus)
}

fn read_ssh_bytes<'a>(buf: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    if buf.len() < *pos + 4 {
        return None;
    }
    let len = u32::from_be_bytes(buf[*pos..*pos + 4].try_into().ok()?) as usize;
    *pos += 4;
    if buf.len() < *pos + len {
        return None;
    }
    let slice = &buf[*pos..*pos + len];
    *pos += len;
    Some(slice)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_testgen::{
        build_synthetic_x509_der, make_synthetic_pkcs1_rsa_pem, SyntheticCertSpec,
    };

    #[test]
    fn measures_exact_pkcs1_rsa1024_and_rsa2048_modulus_bits() {
        let k1024 =
            inspect_private_key_header_zeroized(make_synthetic_pkcs1_rsa_pem(1024)).unwrap();
        assert_eq!(k1024.algorithm, "RSA");
        assert_eq!(k1024.key_size_bits, Some(1024));
        assert!(k1024.parse_note.is_none());

        let k2048 =
            inspect_private_key_header_zeroized(make_synthetic_pkcs1_rsa_pem(2048)).unwrap();
        assert_eq!(k2048.algorithm, "RSA");
        assert_eq!(k2048.key_size_bits, Some(2048));
        assert!(k2048.parse_note.is_none());

        // Multi-key PEM bundle must inspect EVERY private key block, not just the first
        let mut combined = make_synthetic_pkcs1_rsa_pem(1024).to_vec();
        combined.extend_from_slice(&make_synthetic_pkcs1_rsa_pem(2048));
        let keys = inspect_private_keys_zeroized(Zeroizing::new(combined));
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0].key_size_bits, Some(1024));
        assert_eq!(keys[1].key_size_bits, Some(2048));
    }

    #[test]
    fn classifies_leaf_intermediate_and_root_ca_and_matches_san_wildcards() {
        let leaf_der = build_synthetic_x509_der(&SyntheticCertSpec {
            subject_cn: "api.example.com",
            issuer_cn: "Example Intermediate CA",
            is_ca: false,
            san_dns_names: &["*.example.com", "example.com"],
            ..Default::default()
        });
        let leaf = inspect_der_certificate_in_chain(&leaf_der, 0).unwrap();
        assert!(!leaf.is_ca);
        assert_eq!(leaf.chain_role, CertChainRole::Leaf);
        assert!(hostname_matches_cert("api.example.com", &leaf));
        assert!(hostname_matches_cert("example.com", &leaf));
        assert!(!hostname_matches_cert("sub.api.example.com", &leaf));
        assert!(!hostname_matches_cert("other.org", &leaf));

        let root_der = build_synthetic_x509_der(&SyntheticCertSpec {
            rsa_bits: 4096,
            subject_cn: "Example Root CA",
            issuer_cn: "Example Root CA",
            is_ca: true,
            san_dns_names: &[],
            ..Default::default()
        });
        let root = inspect_der_certificate_in_chain(&root_der, 2).unwrap();
        assert!(root.is_ca);
        assert_eq!(root.chain_role, CertChainRole::RootCa);
    }

    /// A minimal PKCS#8 `PrivateKeyInfo` PEM with the given algorithm OID and dummy key bytes.
    fn synthetic_pkcs8_pem(oid: &[u8]) -> Zeroizing<Vec<u8>> {
        use base64::Engine as _;
        use sentinel_testgen::der_tlv;
        let mut body = der_tlv(0x02, &[0x00]);
        body.extend_from_slice(&der_tlv(0x30, &der_tlv(0x06, oid)));
        body.extend_from_slice(&der_tlv(0x04, &der_tlv(0x04, &[0x5A; 32])));
        let der = der_tlv(0x30, &body);
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        Zeroizing::new(
            format!("-----BEGIN PRIVATE KEY-----\n{b64}\n-----END PRIVATE KEY-----\n").into_bytes(),
        )
    }

    #[test]
    fn recognises_pqc_and_ed448_pkcs8_private_keys() {
        let nist = |a: u8, b: u8| vec![0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, a, b];
        for (oid, name, bits) in [
            (vec![0x2B, 0x65, 0x71], "Ed448", 456),
            (nist(0x03, 0x12), "ML-DSA-65", 1952 * 8),
            (nist(0x03, 0x13), "ML-DSA-87", 2592 * 8),
            (nist(0x03, 0x14), "SLH-DSA-SHA2-128s", 256),
            (nist(0x03, 0x1F), "SLH-DSA-SHAKE-256f", 512),
            (nist(0x04, 0x02), "ML-KEM-768", 1184 * 8),
            (nist(0x04, 0x03), "ML-KEM-1024", 1568 * 8),
        ] {
            let info = inspect_private_key_header_zeroized(synthetic_pkcs8_pem(&oid)).unwrap();
            assert_eq!(info.algorithm, name);
            assert_eq!(info.key_size_bits, Some(bits), "{name}");
            assert!(info.parse_note.is_none(), "{name}: {:?}", info.parse_note);
        }
        // An unknown OID in the same arc is still reported as unrecognised, not guessed.
        let unknown =
            inspect_private_key_header_zeroized(synthetic_pkcs8_pem(&nist(0x03, 0x7F))).unwrap();
        assert_eq!(unknown.key_size_bits, None);
    }

    #[test]
    fn self_signed_ca_presented_as_server_leaf_is_classified_leaf() {
        // A server that presents a self-signed `CA:TRUE` certificate as its own end-entity.
        let der = build_synthetic_x509_der(&SyntheticCertSpec {
            rsa_bits: 1024,
            subject_cn: "legacy.example",
            issuer_cn: "legacy.example",
            is_ca: true,
            san_dns_names: &[],
            use_sha1_sig: true,
            ..Default::default()
        });

        let served = inspect_der_certificate_in_chain(&der, 0).unwrap();
        assert!(served.is_ca);
        assert_eq!(served.chain_role, CertChainRole::Leaf);

        // The same certificate further up a chain, or in a local trust bundle, is a root.
        let in_chain = inspect_der_certificate_in_chain(&der, 1).unwrap();
        assert_eq!(in_chain.chain_role, CertChainRole::RootCa);
        let local = inspect_der_certificate(&der).unwrap();
        assert_eq!(local.chain_role, CertChainRole::RootCa);

        // A local non-CA certificate stays a leaf; a local non-self-issued CA is intermediate.
        let leaf_der = build_synthetic_x509_der(&SyntheticCertSpec::default());
        assert_eq!(
            inspect_der_certificate(&leaf_der).unwrap().chain_role,
            CertChainRole::Leaf
        );
        let inter_der = build_synthetic_x509_der(&SyntheticCertSpec {
            subject_cn: "Example Intermediate CA",
            issuer_cn: "Example Root CA",
            is_ca: true,
            san_dns_names: &[],
            ..Default::default()
        });
        assert_eq!(
            inspect_der_certificate(&inter_der).unwrap().chain_role,
            CertChainRole::IntermediateCa
        );
    }

    #[test]
    fn leaves_encrypted_or_malformed_pkcs1_size_unknown_without_faking_2048() {
        let encrypted = Zeroizing::new(
            b"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n".to_vec(),
        );
        let info_enc = inspect_private_key_header_zeroized(encrypted).unwrap();
        assert_eq!(info_enc.algorithm, "RSA");
        assert_eq!(info_enc.key_size_bits, None);
        assert!(info_enc
            .parse_note
            .as_deref()
            .unwrap()
            .contains("encrypted"));

        let malformed = Zeroizing::new(
            b"-----BEGIN RSA PRIVATE KEY-----\nAQIDBA==\n-----END RSA PRIVATE KEY-----\n".to_vec(),
        );
        let info_bad = inspect_private_key_header_zeroized(malformed).unwrap();
        assert_eq!(info_bad.algorithm, "RSA");
        assert_eq!(info_bad.key_size_bits, None);
        assert!(info_bad
            .parse_note
            .as_deref()
            .unwrap()
            .contains("ASN.1 modulus parse failed"));
    }

    fn build_synthetic_oid_x509_der(
        spki_oid_bytes: &[u8],
        pk_len_bytes: usize,
        sig_oid_bytes: &[u8],
    ) -> Vec<u8> {
        use sentinel_testgen::der_tlv;
        let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
        let serial = der_tlv(0x02, &[0x01, 0x07]);
        // RFC 9881 / FIPS 204 & 205: AlgorithmIdentifier parameters MUST be absent
        let sig_alg = der_tlv(0x30, &der_tlv(0x06, sig_oid_bytes));
        let cn = der_tlv(
            0x30,
            &der_tlv(
                0x31,
                &der_tlv(
                    0x30,
                    &[
                        der_tlv(0x06, &[0x55, 0x04, 0x03]).as_slice(),
                        der_tlv(0x0C, b"pqc.sentinel.internal").as_slice(),
                    ]
                    .concat(),
                ),
            ),
        );
        let validity = der_tlv(
            0x30,
            &[
                der_tlv(0x17, b"260101000000Z").as_slice(),
                der_tlv(0x17, b"280101000000Z").as_slice(),
            ]
            .concat(),
        );
        let spki_alg = der_tlv(0x30, &der_tlv(0x06, spki_oid_bytes));
        let mut bit_str = vec![0x00];
        bit_str.extend(std::iter::repeat_n(0xAA, pk_len_bytes));
        let spki = der_tlv(
            0x30,
            &[spki_alg.as_slice(), der_tlv(0x03, &bit_str).as_slice()].concat(),
        );
        let tbs = der_tlv(
            0x30,
            &[
                version.as_slice(),
                serial.as_slice(),
                sig_alg.as_slice(),
                cn.as_slice(),
                validity.as_slice(),
                cn.as_slice(),
                spki.as_slice(),
            ]
            .concat(),
        );
        let mut sig_bits = vec![0x00];
        sig_bits.extend_from_slice(&[0x55; 64]);
        der_tlv(
            0x30,
            &[
                tbs.as_slice(),
                sig_alg.as_slice(),
                der_tlv(0x03, &sig_bits).as_slice(),
            ]
            .concat(),
        )
    }

    fn build_synthetic_pkcs8_pem(oid_bytes: &[u8]) -> Zeroizing<Vec<u8>> {
        use sentinel_testgen::der_tlv;
        let ver = der_tlv(0x02, &[0x00]);
        let alg = der_tlv(0x30, &der_tlv(0x06, oid_bytes));
        // Synthetic 32-byte seed OCTET STRING (never a real key)
        let seed_inner = der_tlv(0x04, &[0x42; 32]);
        let pk_octet = der_tlv(0x04, &seed_inner);
        let p8_der = der_tlv(
            0x30,
            &[ver.as_slice(), alg.as_slice(), pk_octet.as_slice()].concat(),
        );
        let b64 = base64::engine::general_purpose::STANDARD.encode(&p8_der);
        Zeroizing::new(
            format!("-----BEGIN PRIVATE KEY-----\n{b64}\n-----END PRIVATE KEY-----\n").into_bytes(),
        )
    }

    #[test]
    fn inspects_mldsa_slhdsa_and_mlkem_x509_spki_signatures_and_pkcs8_headers() {
        // ML-DSA-65 (2.16.840.1.101.3.4.3.18 -> 60 86 48 01 65 03 04 03 12)
        let oid_mldsa65 = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
        let mldsa_cert = inspect_der_certificate(&build_synthetic_oid_x509_der(
            &oid_mldsa65,
            1952,
            &oid_mldsa65,
        ))
        .unwrap();
        assert_eq!(mldsa_cert.algorithm, "ML-DSA-65");
        assert_eq!(mldsa_cert.key_size_bits, Some(15616));
        assert_eq!(mldsa_cert.signature_algorithm.as_deref(), Some("ML-DSA-65"));
        assert!(mldsa_cert.parse_note.is_none());

        // SLH-DSA-SHA2-128s (2.16.840.1.101.3.4.3.20 -> 60 86 48 01 65 03 04 03 14)
        let oid_slh128s = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x14];
        let slh_cert = inspect_der_certificate(&build_synthetic_oid_x509_der(
            &oid_slh128s,
            32,
            &oid_slh128s,
        ))
        .unwrap();
        assert_eq!(slh_cert.algorithm, "SLH-DSA-SHA2-128s");
        assert_eq!(slh_cert.key_size_bits, Some(256));
        assert_eq!(
            slh_cert.signature_algorithm.as_deref(),
            Some("SLH-DSA-SHA2-128s")
        );
        assert!(slh_cert.parse_note.is_none());

        // ML-KEM-768 SPKI (2.16.840.1.101.3.4.4.2 -> 60 86 48 01 65 03 04 04 02) signed by ML-DSA-65
        let oid_mlkem768 = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02];
        let kem_cert = inspect_der_certificate(&build_synthetic_oid_x509_der(
            &oid_mlkem768,
            1184,
            &oid_mldsa65,
        ))
        .unwrap();
        assert_eq!(kem_cert.algorithm, "ML-KEM-768");
        assert_eq!(kem_cert.key_size_bits, Some(9472));
        assert_eq!(kem_cert.signature_algorithm.as_deref(), Some("ML-DSA-65"));

        // PKCS#8 ML-DSA-87 (0x13), SLH-DSA-SHAKE-256f (0x1F), ML-KEM-1024 (0x03)
        let k_mldsa87 = inspect_private_key_header_zeroized(build_synthetic_pkcs8_pem(&[
            0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
        ]))
        .unwrap();
        assert_eq!(k_mldsa87.algorithm, "ML-DSA-87");
        assert_eq!(k_mldsa87.key_size_bits, Some(20736));
        assert!(k_mldsa87.parse_note.is_none());

        let k_slh256f = inspect_private_key_header_zeroized(build_synthetic_pkcs8_pem(&[
            0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1F,
        ]))
        .unwrap();
        assert_eq!(k_slh256f.algorithm, "SLH-DSA-SHAKE-256f");
        assert_eq!(k_slh256f.key_size_bits, Some(512));
        assert!(k_slh256f.parse_note.is_none());

        let k_mlkem1024 = inspect_private_key_header_zeroized(build_synthetic_pkcs8_pem(&[
            0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03,
        ]))
        .unwrap();
        assert_eq!(k_mlkem1024.algorithm, "ML-KEM-1024");
        assert_eq!(k_mlkem1024.key_size_bits, Some(12544));
        assert!(k_mlkem1024.parse_note.is_none());
    }
}
