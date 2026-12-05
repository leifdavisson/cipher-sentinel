// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//! Schema-compliant OWASP CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) serializer.
//! Uses strict `camelCase` field naming and hyphenated `bom-ref` identifiers per CycloneDX 1.6 JSON Schema.

use sentinel_scanner::engine::ScanReport;
use serde::Serialize;
use uuid::Uuid;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CycloneDxBom {
    #[serde(rename = "$schema")]
    pub schema: &'static str,
    pub bom_format: &'static str,
    pub spec_version: &'static str,
    pub serial_number: String,
    pub version: u32,
    pub metadata: BomMetadata,
    pub components: Vec<CbomComponent>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BomMetadata {
    pub timestamp: String,
    pub tools: BomTools,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BomTools {
    pub components: Vec<ToolComponent>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolComponent {
    pub r#type: &'static str,
    pub name: &'static str,
    pub version: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CbomComponent {
    pub r#type: &'static str,
    #[serde(rename = "bom-ref")]
    pub bom_ref: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub crypto_properties: CryptoProperties,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CryptoProperties {
    pub asset_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm_properties: Option<AlgorithmProperties>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_properties: Option<CertificateProperties>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol_properties: Option<ProtocolProperties>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AlgorithmProperties {
    pub primitive: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parameter_set_identifier: Option<String>,
    pub nist_quantum_security_level: u8,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificateProperties {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_valid_after: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_algorithm_ref: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtocolProperties {
    pub r#type: String,
    pub version: String,
    pub cipher_suites: Vec<CipherSuiteEntry>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherSuiteEntry {
    pub name: String,
}

pub fn render_cbom_json(report: &ScanReport) -> Result<String, serde_json::Error> {
    let mut components = Vec::new();
    let mut idx = 1usize;

    for target in &report.target_outcomes {
        for probe in &target.tls_probes {
            components.push(CbomComponent {
                r#type: "cryptographic-asset",
                bom_ref: format!("crypto-proto-{idx}"),
                name: format!("{} @ {}", probe.negotiated_version, target.target),
                description: Some(probe.probe_label.clone()),
                crypto_properties: CryptoProperties {
                    asset_type: "protocol".to_string(),
                    oid: None,
                    algorithm_properties: None,
                    certificate_properties: None,
                    protocol_properties: Some(ProtocolProperties {
                        r#type: "tls".to_string(),
                        version: probe.negotiated_version.clone(),
                        cipher_suites: vec![CipherSuiteEntry {
                            name: probe.cipher.iana_name.to_string(),
                        }],
                    }),
                },
            });
            idx += 1;

            if let Some(group) = &probe.negotiated_group {
                let qlevel = if probe.is_pqc_hybrid_kex { 3 } else { 0 };
                components.push(CbomComponent {
                    r#type: "cryptographic-asset",
                    bom_ref: format!("crypto-kex-{idx}"),
                    name: group.clone(),
                    description: Some(format!("Negotiated TLS key share on {}", target.target)),
                    crypto_properties: CryptoProperties {
                        asset_type: "algorithm".to_string(),
                        oid: None,
                        algorithm_properties: Some(AlgorithmProperties {
                            primitive: "kex".to_string(),
                            parameter_set_identifier: Some(group.clone()),
                            nist_quantum_security_level: qlevel,
                        }),
                        certificate_properties: None,
                        protocol_properties: None,
                    },
                });
                idx += 1;
            }

            for cert in &probe.certificates {
                let bits_label = cert
                    .key_size_bits
                    .map(|b| b.to_string())
                    .unwrap_or_else(|| "unknown".to_string());
                components.push(CbomComponent {
                    r#type: "cryptographic-asset",
                    bom_ref: format!("crypto-cert-{idx}"),
                    name: format!("{}-{bits_label} Certificate ({})", cert.algorithm, target.target),
                    description: None,
                    crypto_properties: CryptoProperties {
                        asset_type: "certificate".to_string(),
                        oid: None,
                        algorithm_properties: None,
                        certificate_properties: Some(CertificateProperties {
                            subject_name: cert.subject.clone(),
                            issuer_name: cert.issuer.clone(),
                            not_valid_after: cert.not_after_rfc2822.clone(),
                            signature_algorithm_ref: cert.signature_algorithm.clone(),
                        }),
                        protocol_properties: None,
                    },
                });
                idx += 1;
            }
        }
    }

    for local in &report.local_discoveries {
        let qlevel = if local.key_info.algorithm.starts_with("ML-") {
            3
        } else {
            0
        };
        let name_label = match local.key_info.key_size_bits {
            Some(b) => format!("{}-{b}", local.key_info.algorithm),
            None => format!("{} (size unknown)", local.key_info.algorithm),
        };
        components.push(CbomComponent {
            r#type: "cryptographic-asset",
            bom_ref: format!("crypto-local-{idx}"),
            name: name_label,
            description: Some(format!("{} at {}", local.asset_kind, local.path)),
            crypto_properties: CryptoProperties {
                asset_type: "algorithm".to_string(),
                oid: None,
                algorithm_properties: Some(AlgorithmProperties {
                    primitive: "pke".to_string(),
                    parameter_set_identifier: local.key_info.key_size_bits.map(|b| b.to_string()),
                    nist_quantum_security_level: qlevel,
                }),
                certificate_properties: None,
                protocol_properties: None,
            },
        });
        idx += 1;
    }

    let bom = CycloneDxBom {
        schema: "http://cyclonedx.org/schema/bom-1.6.schema.json",
        bom_format: "CycloneDX",
        spec_version: "1.6",
        serial_number: format!("urn:uuid:{}", Uuid::new_v4()),
        version: 1,
        metadata: BomMetadata {
            timestamp: report.scanned_at.to_rfc3339(),
            tools: BomTools {
                components: vec![ToolComponent {
                    r#type: "application",
                    name: "cipher-sentinel",
                    version: env!("CARGO_PKG_VERSION"),
                }],
            },
        },
        components,
    };

    serde_json::to_string_pretty(&bom)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use sentinel_core::cert_inspector::{KeyContextKind, PublicKeyInventory};
    use sentinel_scanner::local_fs::LocalAssetDiscovery;

    #[test]
    fn emits_camelcase_cyclonedx_1_6_schema() {
        let report = ScanReport {
            scanned_at: Utc::now(),
            mode: "fast".to_string(),
            target_outcomes: Vec::new(),
            local_discoveries: vec![LocalAssetDiscovery {
                path: "/etc/ssh/ssh_host_rsa_key.pub:1".to_string(),
                asset_kind: "ssh-public-key".to_string(),
                key_info: PublicKeyInventory {
                    algorithm: "RSA".to_string(),
                    key_size_bits: Some(1024),
                    context_kind: KeyContextKind::SshHostOrAuthorizedKey,
                    sha256_fingerprint: None,
                    parse_note: None,
                    signature_algorithm: None,
                    subject: Some("root@legacy".to_string()),
                    issuer: None,
                    not_after_rfc2822: None,
                    san_dns_names: Vec::new(),
                },
            }],
            findings: Vec::new(),
        };

        let json = render_cbom_json(&report).unwrap();
        assert!(json.contains("\"bomFormat\": \"CycloneDX\""));
        assert!(json.contains("\"specVersion\": \"1.6\""));
        assert!(json.contains("\"bom-ref\": \"crypto-local-1\""));
        assert!(json.contains("\"cryptoProperties\""));
        assert!(json.contains("\"assetType\": \"algorithm\""));
        // Ensure zero snake_case leaks
        assert!(!json.contains("bom_format"));
        assert!(!json.contains("crypto_properties"));
    }
}
