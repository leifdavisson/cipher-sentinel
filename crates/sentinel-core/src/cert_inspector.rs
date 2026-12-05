// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

use base64::Engine;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use x509_parser::prelude::*;
use zeroize::Zeroizing;

/// Public-key metadata extracted from an X.509 certificate or SSH key.
/// Never stores raw private key bytes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicKeyInventory {
    pub algorithm: String,
    pub key_size_bits: u32,
    pub signature_algorithm: Option<String>,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub not_before_rfc3339: Option<String>,
    pub not_after_rfc3339: Option<String>,
    pub san_dns_names: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum InspectError {
    #[error("failed to parse X.509 certificate: {0}")]
    X509Parse(String),
    #[error("unrecognized or malformed key format")]
    UnrecognizedKeyFormat,
}

/// Parses a single DER-encoded X.509 certificate and extracts its public-key algorithm and exact bit length.
pub fn inspect_der_certificate(der: &[u8]) -> Result<PublicKeyInventory, InspectError> {
    let (_, cert) = X509Certificate::from_der(der)
        .map_err(|e| InspectError::X509Parse(e.to_string()))?;

    let spki = cert.public_key();
    let oid_str = spki.algorithm.algorithm.to_id_string();

    let (algorithm, key_size_bits) = match spki.parsed() {
        Ok(x509_parser::public_key::PublicKey::RSA(rsa)) => {
            // Strip leading ASN.1 positive sign byte (0x00) when computing RSA modulus bit length
            let mod_bytes = rsa.modulus;
            let trimmed = match mod_bytes.iter().position(|&b| b != 0) {
                Some(idx) => &mod_bytes[idx..],
                None => &[],
            };
            let bits = if trimmed.is_empty() {
                0
            } else {
                ((trimmed.len() - 1) as u32) * 8 + (8 - trimmed[0].leading_zeros())
            };
            ("RSA".to_string(), bits)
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
                "1.2.840.10045.3.1.7" => ("ECDSA-P256", 256),
                "1.3.132.0.34" => ("ECDSA-P384", 384),
                "1.3.132.0.35" => ("ECDSA-P521", 521),
                _ => ("ECDSA", (ec.data().len().saturating_sub(1) * 4) as u32),
            };
            (name.to_string(), bits)
        }
        _ => match oid_str.as_str() {
            "1.3.101.112" => ("Ed25519".to_string(), 256),
            "1.3.101.113" => ("Ed448".to_string(), 456),
            // NIST FIPS 204 ML-DSA OIDs (2.16.840.1.101.3.4.3.17..19)
            "2.16.840.1.101.3.4.3.17" => ("ML-DSA-44".to_string(), 1312 * 8),
            "2.16.840.1.101.3.4.3.18" => ("ML-DSA-65".to_string(), 1952 * 8),
            "2.16.840.1.101.3.4.3.19" => ("ML-DSA-87".to_string(), 2592 * 8),
            _ => (format!("OID:{oid_str}"), (spki.subject_public_key.data.len() * 8) as u32),
        },
    };

    let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
    let signature_algorithm = Some(match sig_oid.as_str() {
        "1.2.840.113549.1.1.5" => "SHA1withRSA".to_string(),
        "1.2.840.113549.1.1.11" => "SHA256withRSA".to_string(),
        "1.2.840.113549.1.1.12" => "SHA384withRSA".to_string(),
        "1.2.840.113549.1.1.13" => "SHA512withRSA".to_string(),
        "1.2.840.10045.4.3.2" => "ECDSAwithSHA256".to_string(),
        "1.2.840.10045.4.3.3" => "ECDSAwithSHA384".to_string(),
        "1.3.101.112" => "Ed25519".to_string(),
        _ => sig_oid,
    });

    let mut san_dns_names = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            if let GeneralName::DNSName(dns) = name {
                san_dns_names.push((*dns).to_string());
            }
        }
    }

    let not_before_rfc3339 = DateTime::<Utc>::from_timestamp(cert.validity().not_before.timestamp(), 0)
        .map(|dt| dt.to_rfc3339_opts(SecondsFormat::Secs, true));
    let not_after_rfc3339 = DateTime::<Utc>::from_timestamp(cert.validity().not_after.timestamp(), 0)
        .map(|dt| dt.to_rfc3339_opts(SecondsFormat::Secs, true));

    Ok(PublicKeyInventory {
        algorithm,
        key_size_bits,
        signature_algorithm,
        subject: Some(cert.subject().to_string()),
        issuer: Some(cert.issuer().to_string()),
        not_before_rfc3339,
        not_after_rfc3339,
        san_dns_names,
    })
}

/// Parses PEM-encoded X.509 certificate(s) from bytes.
pub fn inspect_pem_certificates(pem_bytes: &[u8]) -> Result<Vec<PublicKeyInventory>, InspectError> {
    let mut results = Vec::new();
    for pem_res in Pem::iter_from_buffer(pem_bytes) {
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

/// Inspects an OpenSSH public key line (`ssh-rsa AAAA...`, `ssh-ed25519 AAAA...`, `ecdsa-sha2-* AAAA...`)
/// and calculates exact RSA modulus bit length so `RSA-1024` keys are distinguished from `RSA-2048`/`4096`.
pub fn inspect_openssh_public_key_line(line: &str) -> Result<PublicKeyInventory, InspectError> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Err(InspectError::UnrecognizedKeyFormat);
    }
    // Handle optional authorized_keys options prefix before key type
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
    } else {
        None
    };

    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64_blob)
        .map_err(|_| InspectError::UnrecognizedKeyFormat)?;

    let (algorithm, key_size_bits) = match key_type {
        "ssh-ed25519" | "sk-ssh-ed25519@openssh.com" => ("Ed25519".to_string(), 256),
        "ecdsa-sha2-nistp256" => ("ECDSA-P256".to_string(), 256),
        "ecdsa-sha2-nistp384" => ("ECDSA-P384".to_string(), 384),
        "ecdsa-sha2-nistp521" => ("ECDSA-P521".to_string(), 521),
        "ssh-dss" => ("DSA".to_string(), 1024),
        "ssh-rsa" => {
            let bits = parse_ssh_rsa_blob_bits(&raw).ok_or(InspectError::UnrecognizedKeyFormat)?;
            ("RSA".to_string(), bits)
        }
        _ => return Err(InspectError::UnrecognizedKeyFormat),
    };

    Ok(PublicKeyInventory {
        algorithm,
        key_size_bits,
        signature_algorithm: None,
        subject: comment,
        issuer: None,
        not_before_rfc3339: None,
        not_after_rfc3339: None,
        san_dns_names: Vec::new(),
    })
}

/// Inspects a private key file inside a `Zeroizing` buffer, extracting ONLY the public key type/size
/// and immediately zeroing the buffer when dropped.
pub fn inspect_private_key_header_zeroized(raw_bytes: Zeroizing<Vec<u8>>) -> Option<PublicKeyInventory> {
    let text = core::str::from_utf8(&raw_bytes).ok()?;
    if text.contains("BEGIN OPENSSH PRIVATE KEY") {
        // OpenSSH private key v1 embeds the unencrypted public key blob in its header!
        let body: String = text
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect();
        let decoded = Zeroizing::new(
            base64::engine::general_purpose::STANDARD
                .decode(body)
                .ok()?,
        );
        return parse_openssh_privkey_public_section(&decoded);
    }
    if text.contains("BEGIN RSA PRIVATE KEY") {
        return Some(PublicKeyInventory {
            algorithm: "RSA".to_string(),
            key_size_bits: 0, // Legacy PEM RSA private key (may be encrypted); flagged for review
            signature_algorithm: None,
            subject: Some("PEM RSA Private Key".to_string()),
            issuer: None,
            not_before_rfc3339: None,
            not_after_rfc3339: None,
            san_dns_names: Vec::new(),
        });
    }
    if text.contains("BEGIN EC PRIVATE KEY") {
        return Some(PublicKeyInventory {
            algorithm: "ECDSA".to_string(),
            key_size_bits: 256,
            signature_algorithm: None,
            subject: Some("PEM EC Private Key".to_string()),
            issuer: None,
            not_before_rfc3339: None,
            not_after_rfc3339: None,
            san_dns_names: Vec::new(),
        });
    }
    None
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
    let mut blob_pos = 0;
    let ktype = core::str::from_utf8(read_ssh_bytes(pub_blob, &mut blob_pos)?).ok()?;
    match ktype {
        "ssh-ed25519" | "sk-ssh-ed25519@openssh.com" => Some(PublicKeyInventory {
            algorithm: "Ed25519".to_string(),
            key_size_bits: 256,
            signature_algorithm: None,
            subject: Some("OpenSSH Private Key (public header)".to_string()),
            issuer: None,
            not_before_rfc3339: None,
            not_after_rfc3339: None,
            san_dns_names: Vec::new(),
        }),
        "ssh-rsa" => {
            let bits = parse_ssh_rsa_blob_bits(pub_blob)?;
            Some(PublicKeyInventory {
                algorithm: "RSA".to_string(),
                key_size_bits: bits,
                signature_algorithm: None,
                subject: Some("OpenSSH Private Key (public header)".to_string()),
                issuer: None,
                not_before_rfc3339: None,
                not_after_rfc3339: None,
                san_dns_names: Vec::new(),
            })
        }
        "ecdsa-sha2-nistp256" => Some(PublicKeyInventory {
            algorithm: "ECDSA-P256".to_string(),
            key_size_bits: 256,
            signature_algorithm: None,
            subject: Some("OpenSSH Private Key (public header)".to_string()),
            issuer: None,
            not_before_rfc3339: None,
            not_after_rfc3339: None,
            san_dns_names: Vec::new(),
        }),
        _ => None,
    }
}

fn parse_ssh_rsa_blob_bits(blob: &[u8]) -> Option<u32> {
    // Wire format: string "ssh-rsa", mpint e, mpint n
    let mut pos = 0;
    let ktype = read_ssh_bytes(blob, &mut pos)?;
    if ktype != b"ssh-rsa" {
        return None;
    }
    let _exponent = read_ssh_bytes(blob, &mut pos)?;
    let modulus = read_ssh_bytes(blob, &mut pos)?;
    let trimmed = match modulus.iter().position(|&b| b != 0) {
        Some(idx) => &modulus[idx..],
        None => return Some(0),
    };
    Some(((trimmed.len() - 1) as u32) * 8 + (8 - trimmed[0].leading_zeros()))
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
