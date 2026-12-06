// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//! Shared synthetic cryptographic fixture builders for unit and integration tests.
//!
//! Security & Post-`xz` Hygiene Invariant:
//! - Never embeds opaque binary blobs or real cryptographic private keys.
//! - All RSA moduli use deterministic, non-prime `0x80..01` integers of the exact requested bit length.

use base64::Engine;
use zeroize::Zeroizing;

/// Encodes an ASN.1 DER length prefix (`short` or `1..=2` byte definite form).
pub fn der_len(len: usize) -> Vec<u8> {
    if len < 128 {
        vec![len as u8]
    } else if len <= 0xFF {
        vec![0x81, len as u8]
    } else {
        vec![0x82, ((len >> 8) & 0xFF) as u8, (len & 0xFF) as u8]
    }
}

/// Wraps `body` in an ASN.1 DER Tag-Length-Value (`TLV`) frame.
pub fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(body.len()));
    out.extend_from_slice(body);
    out
}

/// Options controlling synthetic X.509 v3 DER certificate generation.
#[derive(Debug, Clone)]
pub struct SyntheticCertSpec<'a> {
    pub rsa_bits: usize,
    pub subject_cn: &'a str,
    pub issuer_cn: &'a str,
    /// ASN.1 `UTCTime` (`YYMMDDHHMMSSZ`, e.g. `b"260101000000Z"`).
    pub not_before_utc: &'a [u8],
    /// ASN.1 `UTCTime` (`YYMMDDHHMMSSZ`, e.g. `b"270101000000Z"`).
    pub not_after_utc: &'a [u8],
    pub is_ca: bool,
    pub san_dns_names: &'a [&'a str],
    pub use_sha1_sig: bool,
}

impl<'a> Default for SyntheticCertSpec<'a> {
    fn default() -> Self {
        Self {
            rsa_bits: 2048,
            subject_cn: "test.sentinel.internal",
            issuer_cn: "ca.sentinel.internal",
            not_before_utc: b"260101000000Z",
            not_after_utc: b"280101000000Z",
            is_ca: false,
            san_dns_names: &["test.sentinel.internal"],
            use_sha1_sig: false,
        }
    }
}

fn encode_rdn_cn(cn: &str) -> Vec<u8> {
    // id-at-commonName (2.5.4.3) -> 55 04 03
    let oid_cn = der_tlv(0x06, &[0x55, 0x04, 0x03]);
    let val_cn = der_tlv(0x0C, cn.as_bytes()); // UTF8String
    let mut atv = Vec::new();
    atv.extend_from_slice(&oid_cn);
    atv.extend_from_slice(&val_cn);
    let seq = der_tlv(0x30, &atv);
    let set = der_tlv(0x31, &seq);
    der_tlv(0x30, &set)
}

fn synthetic_rsa_modulus_bytes(bits: usize) -> Vec<u8> {
    let byte_len = bits / 8;
    let mut modulus = vec![0u8; byte_len + 1];
    modulus[1] = 0x80;
    modulus[byte_len] = 0x01;
    modulus
}

/// Builds a default RSA-2048 synthetic leaf X.509 DER certificate.
pub fn build_synthetic_x509_der_rsa2048() -> Vec<u8> {
    build_synthetic_x509_der(&SyntheticCertSpec::default())
}

/// Builds a structurally valid X.509 v3 DER certificate with a synthetic non-prime RSA modulus,
/// optional `BasicConstraints` (`CA:TRUE`/`FALSE`), and optional `SubjectAltName` DNS entries.
pub fn build_synthetic_x509_der(spec: &SyntheticCertSpec<'_>) -> Vec<u8> {
    // version: [0] EXPLICIT INTEGER 2 (v3)
    let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
    let serial = der_tlv(0x02, &[0x01, 0x42]);

    // sha256WithRSAEncryption (1.2.840.113549.1.1.11) vs sha1WithRSAEncryption (1.2.840.113549.1.1.5)
    let sig_oid_bytes: &[u8] = if spec.use_sha1_sig {
        &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05]
    } else {
        &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B]
    };
    let mut sig_alg_inner = der_tlv(0x06, sig_oid_bytes);
    sig_alg_inner.extend_from_slice(&[0x05, 0x00]); // NULL
    let sig_alg = der_tlv(0x30, &sig_alg_inner);

    let issuer = encode_rdn_cn(spec.issuer_cn);
    let mut validity_inner = der_tlv(0x17, spec.not_before_utc);
    validity_inner.extend_from_slice(&der_tlv(0x17, spec.not_after_utc));
    let validity = der_tlv(0x30, &validity_inner);
    let subject = encode_rdn_cn(spec.subject_cn);

    // SubjectPublicKeyInfo (rsaEncryption 1.2.840.113549.1.1.1)
    let mut rsa_alg_inner = der_tlv(
        0x06,
        &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01],
    );
    rsa_alg_inner.extend_from_slice(&[0x05, 0x00]);
    let rsa_alg = der_tlv(0x30, &rsa_alg_inner);

    let byte_len = spec.rsa_bits / 8;
    let modulus = synthetic_rsa_modulus_bytes(spec.rsa_bits);
    let mut pkcs1_pub = der_tlv(0x02, &modulus);
    pkcs1_pub.extend_from_slice(&der_tlv(0x02, &[0x01, 0x00, 0x01]));
    let pkcs1_seq = der_tlv(0x30, &pkcs1_pub);

    let mut bit_string_body = vec![0x00]; // 0 unused bits
    bit_string_body.extend_from_slice(&pkcs1_seq);
    let spki_bits = der_tlv(0x03, &bit_string_body);
    let mut spki_inner = rsa_alg;
    spki_inner.extend_from_slice(&spki_bits);
    let spki = der_tlv(0x30, &spki_inner);

    // X.509 v3 Extensions: BasicConstraints (2.5.29.19) + SubjectAltName (2.5.29.17)
    let mut ext_list = Vec::new();
    let bc_val = if spec.is_ca {
        der_tlv(0x30, &[0x01, 0x01, 0xFF]) // SEQUENCE { BOOLEAN TRUE }
    } else {
        der_tlv(0x30, &[]) // SEQUENCE {}
    };
    let mut bc_ext = der_tlv(0x06, &[0x55, 0x1D, 0x13]);
    bc_ext.extend_from_slice(&[0x01, 0x01, 0xFF]); // critical = TRUE
    bc_ext.extend_from_slice(&der_tlv(0x04, &bc_val));
    ext_list.extend_from_slice(&der_tlv(0x30, &bc_ext));

    if !spec.san_dns_names.is_empty() {
        let mut names_body = Vec::new();
        for &dns in spec.san_dns_names {
            names_body.extend_from_slice(&der_tlv(0x82, dns.as_bytes())); // [2] IMPLICIT dNSName
        }
        let san_seq = der_tlv(0x30, &names_body);
        let mut san_ext = der_tlv(0x06, &[0x55, 0x1D, 0x11]);
        san_ext.extend_from_slice(&der_tlv(0x04, &san_seq));
        ext_list.extend_from_slice(&der_tlv(0x30, &san_ext));
    }

    let extensions = der_tlv(0xA3, &der_tlv(0x30, &ext_list));

    let mut tbs_inner = Vec::new();
    tbs_inner.extend_from_slice(&version);
    tbs_inner.extend_from_slice(&serial);
    tbs_inner.extend_from_slice(&sig_alg);
    tbs_inner.extend_from_slice(&issuer);
    tbs_inner.extend_from_slice(&validity);
    tbs_inner.extend_from_slice(&subject);
    tbs_inner.extend_from_slice(&spki);
    tbs_inner.extend_from_slice(&extensions);
    let tbs = der_tlv(0x30, &tbs_inner);

    let mut sig_bits = vec![0x00];
    sig_bits.resize(1 + byte_len.max(32), 0xAA);
    let sig_val = der_tlv(0x03, &sig_bits);

    let mut cert_inner = tbs;
    cert_inner.extend_from_slice(&sig_alg);
    cert_inner.extend_from_slice(&sig_val);
    der_tlv(0x30, &cert_inner)
}

/// Wraps a DER certificate slice in PEM armor.
pub fn wrap_der_cert_pem(der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n")
}

/// Synthesizes a minimal PKCS#1 `RSAPrivateKey` PEM structure containing ONLY a synthetic
/// non-prime `0x80..01` modulus of `bits` length and zero real cryptographic key material.
pub fn make_synthetic_pkcs1_rsa_pem(bits: usize) -> Zeroizing<Vec<u8>> {
    let ver = der_tlv(0x02, &[0x00]);
    let modulus = synthetic_rsa_modulus_bytes(bits);
    let mod_tlv = der_tlv(0x02, &modulus);
    let pub_exp = der_tlv(0x02, &[0x01, 0x00, 0x01]);

    let mut seq_body = Vec::new();
    seq_body.extend_from_slice(&ver);
    seq_body.extend_from_slice(&mod_tlv);
    seq_body.extend_from_slice(&pub_exp);
    let der = der_tlv(0x30, &seq_body);
    let b64 = base64::engine::general_purpose::STANDARD.encode(&der);
    let pem = format!("-----BEGIN RSA PRIVATE KEY-----\n{b64}\n-----END RSA PRIVATE KEY-----\n");
    Zeroizing::new(pem.into_bytes())
}

/// Synthesizes a minimal OpenSSH `ssh-rsa` public key line with a non-prime `0x80..01` modulus.
pub fn make_synthetic_ssh_rsa_pub(bits: usize, comment: &str) -> String {
    let mut blob = Vec::new();
    blob.extend_from_slice(&7u32.to_be_bytes());
    blob.extend_from_slice(b"ssh-rsa");
    blob.extend_from_slice(&3u32.to_be_bytes());
    blob.extend_from_slice(&[0x01, 0x00, 0x01]);
    let modulus = synthetic_rsa_modulus_bytes(bits);
    blob.extend_from_slice(&(modulus.len() as u32).to_be_bytes());
    blob.extend_from_slice(&modulus);
    format!(
        "ssh-rsa {} {comment}",
        base64::engine::general_purpose::STANDARD.encode(&blob)
    )
}
