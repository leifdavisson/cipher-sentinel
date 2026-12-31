// Copyright (C) 2026 PopsPQC Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//! Schema-compliant OWASP CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) serializer.
//! Uses strict `camelCase` field naming, hyphenated `bom-ref` identifiers, RFC 3339 UTC
//! certificate validity timestamps, CycloneDX 1.6 primitive enums (`key-agree`, `kem`, `combiner`,
//! `pke`, `signature`), and exports TLS, SSH, and local cryptographic observations.

use std::collections::HashMap;

use chrono::SecondsFormat;
use popspqc_scanner::engine::ScanReport;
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
    pub related_crypto_material_properties: Option<RelatedCryptoMaterialProperties>,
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
    pub not_valid_before: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_valid_after: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_algorithm_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_public_key_ref: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RelatedCryptoMaterialProperties {
    pub r#type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm_ref: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtocolProperties {
    pub r#type: String,
    pub version: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cipher_suites: Vec<CipherSuiteEntry>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub crypto_ref_array: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherSuiteEntry {
    pub name: String,
}

struct AlgoClassification {
    primitive: &'static str,
    qlevel: u8,
    /// Optional constituent `(name, primitive, param_set, qlevel)` components when `primitive == "combiner"`.
    hybrid_constituents: &'static [(&'static str, &'static str, &'static str, u8)],
}

fn classify_kex_or_group(name: &str) -> AlgoClassification {
    match name {
        "X25519MLKEM768" | "mlkem768x25519-sha256" => AlgoClassification {
            primitive: "combiner",
            qlevel: 3,
            hybrid_constituents: &[
                ("ML-KEM-768", "kem", "768", 3),
                ("X25519", "key-agree", "X25519", 0),
            ],
        },
        "SecP256r1MLKEM768" => AlgoClassification {
            primitive: "combiner",
            qlevel: 3,
            hybrid_constituents: &[
                ("ML-KEM-768", "kem", "768", 3),
                ("secp256r1", "key-agree", "P-256", 0),
            ],
        },
        "SecP384r1MLKEM1024" => AlgoClassification {
            primitive: "combiner",
            qlevel: 5,
            hybrid_constituents: &[
                ("ML-KEM-1024", "kem", "1024", 5),
                ("secp384r1", "key-agree", "P-384", 0),
            ],
        },
        "X448MLKEM1024" => AlgoClassification {
            primitive: "combiner",
            qlevel: 5,
            hybrid_constituents: &[
                ("ML-KEM-1024", "kem", "1024", 5),
                ("X448", "key-agree", "X448", 0),
            ],
        },
        "X25519Kyber768Draft00" => AlgoClassification {
            primitive: "combiner",
            qlevel: 3,
            hybrid_constituents: &[
                ("Kyber768", "kem", "768", 3),
                ("X25519", "key-agree", "X25519", 0),
            ],
        },
        "sntrup761x25519-sha512" | "sntrup761x25519-sha512@openssh.com" => AlgoClassification {
            primitive: "combiner",
            qlevel: 2,
            hybrid_constituents: &[
                ("sntrup761", "kem", "761", 2),
                ("X25519", "key-agree", "X25519", 0),
            ],
        },
        "ML-KEM-512" | "MLKEM512" => AlgoClassification {
            primitive: "kem",
            qlevel: 1,
            hybrid_constituents: &[],
        },
        "ML-KEM-768" | "MLKEM768" => AlgoClassification {
            primitive: "kem",
            qlevel: 3,
            hybrid_constituents: &[],
        },
        "ML-KEM-1024" | "MLKEM1024" => AlgoClassification {
            primitive: "kem",
            qlevel: 5,
            hybrid_constituents: &[],
        },
        _ => AlgoClassification {
            primitive: "key-agree",
            qlevel: 0,
            hybrid_constituents: &[],
        },
    }
}

fn classify_public_key_primitive(alg: &str) -> (&'static str, u8) {
    match alg {
        "RSA" => ("pke", 0),
        "X25519" | "X448" => ("key-agree", 0),
        "ML-DSA-44" | "ML-DSA-44-Ed25519" => ("signature", 2),
        "ML-DSA-65" => ("signature", 3),
        "ML-DSA-87" | "ML-DSA-87-P384" => ("signature", 5),
        "SLH-DSA-SHA2-128s" | "SLH-DSA-SHA2-128f" | "SLH-DSA-SHAKE-128s" | "SLH-DSA-SHAKE-128f" => {
            ("signature", 1)
        }
        "SLH-DSA-SHA2-192s" | "SLH-DSA-SHA2-192f" | "SLH-DSA-SHAKE-192s" | "SLH-DSA-SHAKE-192f" => {
            ("signature", 3)
        }
        "SLH-DSA-SHA2-256s" | "SLH-DSA-SHA2-256f" | "SLH-DSA-SHAKE-256s" | "SLH-DSA-SHAKE-256f" => {
            ("signature", 5)
        }
        "ML-KEM-512" | "MLKEM512" => ("kem", 1),
        "ML-KEM-768" | "MLKEM768" => ("kem", 3),
        "ML-KEM-1024" | "MLKEM1024" => ("kem", 5),
        "Ed25519" | "Ed448" | "ECDSA" | "ECDSA-P224" | "ECDSA-P256" | "ECDSA-P384"
        | "ECDSA-P521" | "DSA" => ("signature", 0),
        _ if alg.starts_with("ML-KEM") => ("kem", 3),
        _ if alg.starts_with("SLH-DSA") => ("signature", 1),
        _ => ("other", 0),
    }
}

fn classify_signature_qlevel(sig_name: &str) -> u8 {
    match classify_public_key_primitive(sig_name) {
        ("signature", qlevel) => qlevel,
        _ => 0,
    }
}

type AlgoCacheKey = (String, String, Option<String>, u8);

struct CbomBuilder {
    components: Vec<CbomComponent>,
    alg_cache: HashMap<AlgoCacheKey, String>,
    cert_cache: HashMap<String, String>,
    key_cache: HashMap<String, String>,
    idx: usize,
}

struct RelatedKeySpec<'a> {
    cache_key: Option<String>,
    prefix: &'static str,
    name: String,
    description: Option<String>,
    mat_type: &'a str,
    size: Option<u32>,
    alg_ref: String,
}

impl CbomBuilder {
    fn new() -> Self {
        Self {
            components: Vec::new(),
            alg_cache: HashMap::new(),
            cert_cache: HashMap::new(),
            key_cache: HashMap::new(),
            idx: 1,
        }
    }

    fn emit_related_material(&mut self, spec: RelatedKeySpec<'_>) -> String {
        if let Some(k) = &spec.cache_key {
            if let Some(existing_ref) = self.key_cache.get(k) {
                return existing_ref.clone();
            }
        }
        let bom_ref = format!("{}-{}", spec.prefix, self.idx);
        self.idx += 1;
        self.components.push(CbomComponent {
            r#type: "cryptographic-asset",
            bom_ref: bom_ref.clone(),
            name: spec.name,
            description: spec.description,
            crypto_properties: CryptoProperties {
                asset_type: "related-crypto-material".to_string(),
                oid: None,
                algorithm_properties: None,
                certificate_properties: None,
                related_crypto_material_properties: Some(RelatedCryptoMaterialProperties {
                    r#type: spec.mat_type.to_string(),
                    size: spec.size,
                    algorithm_ref: Some(spec.alg_ref),
                }),
                protocol_properties: None,
            },
        });
        if let Some(k) = spec.cache_key {
            self.key_cache.insert(k, bom_ref.clone());
        }
        bom_ref
    }

    fn emit_algo(
        &mut self,
        name: String,
        description: Option<String>,
        primitive: &str,
        param_set: Option<String>,
        qlevel: u8,
    ) -> String {
        let cache_key = (
            name.clone(),
            primitive.to_string(),
            param_set.clone(),
            qlevel,
        );
        if let Some(existing_ref) = self.alg_cache.get(&cache_key) {
            return existing_ref.clone();
        }
        let bom_ref = format!("crypto-alg-{}", self.idx);
        self.idx += 1;
        self.components.push(CbomComponent {
            r#type: "cryptographic-asset",
            bom_ref: bom_ref.clone(),
            name,
            description,
            crypto_properties: CryptoProperties {
                asset_type: "algorithm".to_string(),
                oid: None,
                algorithm_properties: Some(AlgorithmProperties {
                    primitive: primitive.to_string(),
                    parameter_set_identifier: param_set,
                    nist_quantum_security_level: qlevel,
                }),
                certificate_properties: None,
                related_crypto_material_properties: None,
                protocol_properties: None,
            },
        });
        self.alg_cache.insert(cache_key, bom_ref.clone());
        bom_ref
    }

    fn emit_kex_with_constituents(&mut self, name: &str, context_desc: String) -> Vec<String> {
        let mut refs = Vec::new();
        let cls = classify_kex_or_group(name);
        let primary_ref = self.emit_algo(
            name.to_string(),
            Some(context_desc.clone()),
            cls.primitive,
            Some(name.to_string()),
            cls.qlevel,
        );
        refs.push(primary_ref);

        for &(c_name, c_prim, c_param, c_qlevel) in cls.hybrid_constituents {
            let c_ref = self.emit_algo(
                c_name.to_string(),
                Some(format!(
                    "Constituent {c_prim} of hybrid combiner {name} ({context_desc})"
                )),
                c_prim,
                Some(c_param.to_string()),
                c_qlevel,
            );
            refs.push(c_ref);
        }
        refs
    }
}

pub fn render_cbom_json(report: &ScanReport) -> Result<String, serde_json::Error> {
    let mut b = CbomBuilder::new();

    for target in &report.target_outcomes {
        // 1. Export TLS probe observations
        for probe in &target.tls_probes {
            let mut proto_refs = Vec::new();

            if let Some(group) = &probe.negotiated_group {
                let kex_refs = b.emit_kex_with_constituents(
                    group,
                    format!("Negotiated TLS key exchange on {}", target.target),
                );
                proto_refs.extend(kex_refs);
            }

            for cert in &probe.certificates {
                let cert_dedup_key = cert.dedup_key();
                if let Some(existing_cert_ref) = b.cert_cache.get(&cert_dedup_key) {
                    if !proto_refs.contains(existing_cert_ref) {
                        proto_refs.push(existing_cert_ref.clone());
                    }
                    continue;
                }

                let (pk_prim, pk_qlevel) = classify_public_key_primitive(&cert.algorithm);
                let param = cert.key_size_bits.map(|bits| bits.to_string());
                let spki_alg_ref = b.emit_algo(
                    cert.algorithm.clone(),
                    Some(format!(
                        "Certificate subject public-key algorithm on {}",
                        target.target
                    )),
                    pk_prim,
                    param,
                    pk_qlevel,
                );

                let pk_cache_key = cert
                    .public_key_sha256
                    .as_ref()
                    .map(|pk_fp| format!("public-key:{pk_fp}"))
                    .or_else(|| Some(format!("public-key:{cert_dedup_key}")));
                let spki_key_ref = b.emit_related_material(RelatedKeySpec {
                    cache_key: pk_cache_key,
                    prefix: "crypto-key",
                    name: format!("{} Public Key ({})", cert.algorithm, target.target),
                    description: None,
                    mat_type: "public-key",
                    size: cert.key_size_bits,
                    alg_ref: spki_alg_ref,
                });

                let sig_alg_ref = cert.signature_algorithm.as_ref().map(|sig_name| {
                    let sig_qlevel = classify_signature_qlevel(sig_name);
                    let sig_param = if sig_name == &cert.algorithm {
                        cert.key_size_bits.map(|bits| bits.to_string())
                    } else {
                        None
                    };
                    b.emit_algo(
                        sig_name.clone(),
                        Some(format!(
                            "Certificate signature algorithm on {}",
                            target.target
                        )),
                        "signature",
                        sig_param,
                        sig_qlevel,
                    )
                });

                let bits_label = cert
                    .key_size_bits
                    .map(|bits| bits.to_string())
                    .unwrap_or_else(|| "unknown".to_string());
                let cert_ref = format!("crypto-cert-{}", b.idx);
                b.idx += 1;
                b.components.push(CbomComponent {
                    r#type: "cryptographic-asset",
                    bom_ref: cert_ref.clone(),
                    name: format!(
                        "{}-{bits_label} Certificate ({})",
                        cert.algorithm, target.target
                    ),
                    description: None,
                    crypto_properties: CryptoProperties {
                        asset_type: "certificate".to_string(),
                        oid: None,
                        algorithm_properties: None,
                        certificate_properties: Some(CertificateProperties {
                            subject_name: cert.subject.clone(),
                            issuer_name: cert.issuer.clone(),
                            not_valid_before: cert.not_before_rfc3339.clone(),
                            not_valid_after: cert.not_after_rfc3339.clone(),
                            signature_algorithm_ref: sig_alg_ref,
                            subject_public_key_ref: Some(spki_key_ref),
                        }),
                        related_crypto_material_properties: None,
                        protocol_properties: None,
                    },
                });
                b.cert_cache.insert(cert_dedup_key, cert_ref.clone());
                proto_refs.push(cert_ref);
            }

            let proto_ref = format!("crypto-proto-{}", b.idx);
            b.idx += 1;
            b.components.push(CbomComponent {
                r#type: "cryptographic-asset",
                bom_ref: proto_ref,
                name: format!("{} @ {}", probe.negotiated_version, target.target),
                description: Some(probe.probe_label.clone()),
                crypto_properties: CryptoProperties {
                    asset_type: "protocol".to_string(),
                    oid: None,
                    algorithm_properties: None,
                    certificate_properties: None,
                    related_crypto_material_properties: None,
                    protocol_properties: Some(ProtocolProperties {
                        r#type: "tls".to_string(),
                        version: probe.negotiated_version.clone(),
                        cipher_suites: vec![CipherSuiteEntry {
                            name: probe.cipher.iana_name.clone(),
                        }],
                        crypto_ref_array: proto_refs,
                    }),
                },
            });
        }

        // 2. Export SSH network observations (`target.ssh_probe`)
        if let Some(ssh) = &target.ssh_probe {
            let mut ssh_refs = Vec::new();
            for kex_alg in &ssh.kex_algorithms {
                if kex_alg.starts_with("ext-info-") || kex_alg.starts_with("kex-strict-") {
                    continue;
                }
                let refs = b.emit_kex_with_constituents(
                    kex_alg,
                    format!("Offered SSH KEX algorithm on {}", target.target),
                );
                ssh_refs.extend(refs);
            }

            for hk_alg in &ssh.host_key_algorithms {
                let hk_ref = b.emit_algo(
                    hk_alg.clone(),
                    Some(format!(
                        "Offered SSH server host-key algorithm on {}",
                        target.target
                    )),
                    "signature",
                    Some(hk_alg.clone()),
                    0,
                );
                ssh_refs.push(hk_ref);
            }

            let ssh_version = if ssh.server_banner.starts_with("SSH-2.0") {
                "2.0".to_string()
            } else {
                ssh.server_banner.clone()
            };

            let proto_ref = format!("crypto-proto-{}", b.idx);
            b.idx += 1;
            b.components.push(CbomComponent {
                r#type: "cryptographic-asset",
                bom_ref: proto_ref,
                name: format!("SSH @ {}", target.target),
                description: Some(format!("SSH banner: {}", ssh.server_banner)),
                crypto_properties: CryptoProperties {
                    asset_type: "protocol".to_string(),
                    oid: None,
                    algorithm_properties: None,
                    certificate_properties: None,
                    related_crypto_material_properties: None,
                    protocol_properties: Some(ProtocolProperties {
                        r#type: "ssh".to_string(),
                        version: ssh_version,
                        cipher_suites: Vec::new(),
                        crypto_ref_array: ssh_refs,
                    }),
                },
            });
        }
    }

    // 3. Export local cryptographic file discoveries (deduplicating repeated keys/certs by fingerprint)
    for local in &report.local_discoveries {
        let loc_desc = match local.line {
            Some(ln) => format!("{}:{ln}", local.path),
            None => local.path.clone(),
        };
        let (prim, qlevel) = classify_public_key_primitive(&local.key_info.algorithm);
        let param = local.key_info.key_size_bits.map(|bits| bits.to_string());
        let alg_ref = b.emit_algo(
            local.key_info.algorithm.clone(),
            Some(format!("{} algorithm at {loc_desc}", local.asset_kind)),
            prim,
            param,
            qlevel,
        );

        let mat_type = if local.asset_kind.is_private_key() {
            "private-key"
        } else {
            "public-key"
        };
        let name_label = match local.key_info.key_size_bits {
            Some(bits) => format!("{}-{bits}", local.key_info.algorithm),
            None => format!("{} (size unknown)", local.key_info.algorithm),
        };
        let cache_key = local
            .key_info
            .public_key_sha256
            .as_ref()
            .or(local.key_info.sha256_fingerprint.as_ref())
            .map(|fp| format!("{mat_type}:{fp}"));
        let _ = b.emit_related_material(RelatedKeySpec {
            cache_key,
            prefix: "crypto-local",
            name: name_label,
            description: Some(format!("{} at {loc_desc}", local.asset_kind)),
            mat_type,
            size: local.key_info.key_size_bits,
            alg_ref,
        });
    }

    let components = b.components;

    let bom = CycloneDxBom {
        schema: "http://cyclonedx.org/schema/bom-1.6.schema.json",
        bom_format: "CycloneDX",
        spec_version: "1.6",
        serial_number: format!("urn:uuid:{}", Uuid::new_v4()),
        version: 1,
        metadata: BomMetadata {
            timestamp: report.scanned_at.to_rfc3339_opts(SecondsFormat::Secs, true),
            tools: BomTools {
                components: vec![ToolComponent {
                    r#type: "application",
                    name: "popspqc",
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

    #[test]
    fn pure_mlkem_groups_are_kem_with_their_nist_level_in_both_spellings() {
        // `cipher_catalog` names the draft-ietf-tls-mlkem groups `MLKEM512/768/1024`.
        for (names, level) in [
            (["MLKEM512", "ML-KEM-512"], 1),
            (["MLKEM768", "ML-KEM-768"], 3),
            (["MLKEM1024", "ML-KEM-1024"], 5),
        ] {
            for name in names {
                let cls = classify_kex_or_group(name);
                assert_eq!(cls.primitive, "kem", "{name}");
                assert_eq!(cls.qlevel, level, "{name}");
            }
        }
    }
    use chrono::Utc;
    use popspqc_core::cert_inspector::{KeyContextKind, PublicKeyInventory};
    use popspqc_core::ssh_prober::SshProbeSummary;
    use popspqc_scanner::engine::TargetScanOutcome;
    use popspqc_scanner::local_fs::{LocalAssetDiscovery, LocalAssetKind};

    #[test]
    fn emits_valid_primitives_and_exports_ssh_observations() {
        let report = ScanReport {
            scanned_at: Utc::now(),
            mode: "audit".to_string(),
            target_outcomes: vec![TargetScanOutcome {
                target: "10.0.0.5:22".to_string(),
                resolved_ip: Some("10.0.0.5".to_string()),
                answered_addr: Some("10.0.0.5:22".to_string()),
                connections_used: 1,
                max_connection_budget: 3,
                tls_probes: Vec::new(),
                ssh_probe: Some(SshProbeSummary {
                    server_banner: "SSH-2.0-OpenSSH_10.0".to_string(),
                    supports_mlkem768x25519: true,
                    supports_sntrup761x25519: false,
                    supports_ed25519_hostkey: true,
                    offers_legacy_ssh_rsa: false,
                    offers_legacy_dsa_or_sha1_kex: false,
                    kex_algorithms: vec![
                        "mlkem768x25519-sha256".to_string(),
                        "curve25519-sha256".to_string(),
                    ],
                    host_key_algorithms: vec!["ssh-ed25519".to_string()],
                }),
                skipped_or_error: None,
            }],
            local_discoveries: vec![
                LocalAssetDiscovery {
                    path: "/etc/ssh/ssh_host_rsa_key.pub".to_string(),
                    line: Some(1),
                    asset_kind: LocalAssetKind::SshPublicKey,
                    key_info: PublicKeyInventory {
                        algorithm: "RSA".to_string(),
                        key_size_bits: Some(1024),
                        context_kind: KeyContextKind::SshHostOrAuthorizedKey,
                        sha256_fingerprint: Some("fp-same-ssh-pub".to_string()),
                        public_key_sha256: Some("fp-same-ssh-pub".to_string()),
                        subject: Some("root@legacy".to_string()),
                        ..Default::default()
                    },
                },
                LocalAssetDiscovery {
                    path: "/etc/ssh/authorized_keys".to_string(),
                    line: Some(4),
                    asset_kind: LocalAssetKind::SshPublicKey,
                    key_info: PublicKeyInventory {
                        algorithm: "RSA".to_string(),
                        key_size_bits: Some(1024),
                        context_kind: KeyContextKind::SshHostOrAuthorizedKey,
                        sha256_fingerprint: Some("fp-same-ssh-pub".to_string()),
                        public_key_sha256: Some("fp-same-ssh-pub".to_string()),
                        subject: Some("root@legacy".to_string()),
                        ..Default::default()
                    },
                },
            ],
            local_skipped: Vec::new(),
            local_permission_denied_count: 0,
            local_oversized_count: 0,
            local_walk_limit_reached: false,
            findings: Vec::new(),
        };

        let json = render_cbom_json(&report).unwrap();
        assert!(json.contains("\"bomFormat\": \"CycloneDX\""));
        assert!(json.contains("\"specVersion\": \"1.6\""));
        assert!(json.contains("\"type\": \"ssh\""));
        assert!(json.contains("\"primitive\": \"combiner\""));
        assert!(json.contains("\"primitive\": \"kem\""));
        assert!(json.contains("\"primitive\": \"key-agree\""));
        assert!(!json.contains("\"primitive\": \"kex\""));
        // Two identical local public keys sharing `public_key_sha256` must emit only 1 `crypto-local-*` entry
        assert_eq!(json.matches("\"crypto-local-").count(), 1);
        assert!(!json.contains("bom_format"));
    }

    #[test]
    fn emits_pure_mlkem_kex_and_pqc_cert_signatures_with_exact_quantum_levels() {
        use popspqc_core::cert_inspector::CertChainRole;
        use popspqc_core::cipher_catalog::{lookup_cipher, PqcKexMode};
        use popspqc_core::tls_prober::{CertCollectionStatus, TlsProbeSummary};

        let report = ScanReport {
            scanned_at: Utc::now(),
            mode: "fast".to_string(),
            target_outcomes: vec![TargetScanOutcome {
                target: "pqc.example.internal:443".to_string(),
                resolved_ip: Some("10.0.0.42".to_string()),
                answered_addr: Some("10.0.0.42:443".to_string()),
                connections_used: 1,
                max_connection_budget: 1,
                tls_probes: vec![TlsProbeSummary {
                    probe_label: "Primary TLS 1.3".to_string(),
                    negotiated_version_code: 0x0304,
                    negotiated_version: "TLS 1.3".to_string(),
                    cipher: lookup_cipher(0x1301),
                    // IANA unhyphenated NamedGroup emitted by format_named_group(0x0201)
                    negotiated_group: Some("MLKEM768".to_string()),
                    negotiated_group_code: Some(0x0201),
                    dhe_prime_bits: None,
                    expected_sni: Some("pqc.example.internal".to_string()),
                    is_pqc_hybrid_kex: true,
                    pqc_kex_mode: PqcKexMode::PurePqc,
                    cert_status: CertCollectionStatus::Complete,
                    certificates: vec![
                        PublicKeyInventory {
                            algorithm: "ML-DSA-65".to_string(),
                            key_size_bits: Some(15616),
                            context_kind: KeyContextKind::X509Certificate,
                            chain_role: CertChainRole::Leaf,
                            sha256_fingerprint: Some("fp-mldsa65".to_string()),
                            public_key_sha256: Some("pk-mldsa65".to_string()),
                            signature_algorithm: Some("ML-DSA-65".to_string()),
                            subject: Some("CN=pqc.example.internal".to_string()),
                            issuer: Some("CN=SLH Root".to_string()),
                            not_before_rfc3339: Some("2026-01-01T00:00:00Z".to_string()),
                            not_after_rfc3339: Some("2028-01-01T00:00:00Z".to_string()),
                            ..Default::default()
                        },
                        PublicKeyInventory {
                            algorithm: "SLH-DSA-SHA2-128s".to_string(),
                            key_size_bits: Some(256),
                            context_kind: KeyContextKind::X509Certificate,
                            is_ca: true,
                            chain_role: CertChainRole::RootCa,
                            sha256_fingerprint: Some("fp-slh128s".to_string()),
                            public_key_sha256: Some("pk-slh128s".to_string()),
                            signature_algorithm: Some("SLH-DSA-SHA2-128s".to_string()),
                            subject: Some("CN=SLH Root".to_string()),
                            issuer: Some("CN=SLH Root".to_string()),
                            not_before_rfc3339: Some("2026-01-01T00:00:00Z".to_string()),
                            not_after_rfc3339: Some("2028-01-01T00:00:00Z".to_string()),
                            ..Default::default()
                        },
                    ],
                    tls13_cert_stub_note: None,
                }],
                ssh_probe: None,
                skipped_or_error: None,
            }],
            local_discoveries: vec![LocalAssetDiscovery {
                path: "/etc/ssl/private/mlkem512.key".to_string(),
                line: None,
                asset_kind: LocalAssetKind::PrivateKeyMetadata,
                key_info: PublicKeyInventory {
                    algorithm: "ML-KEM-512".to_string(),
                    key_size_bits: Some(6400),
                    context_kind: KeyContextKind::PrivateKeyFile,
                    ..Default::default()
                },
            }],
            local_skipped: Vec::new(),
            local_permission_denied_count: 0,
            local_oversized_count: 0,
            local_walk_limit_reached: false,
            findings: Vec::new(),
        };

        let val: serde_json::Value =
            serde_json::from_str(&render_cbom_json(&report).unwrap()).unwrap();
        let comps = val["components"].as_array().unwrap();

        let mlkem768_alg = comps
            .iter()
            .find(|c| c["name"] == "MLKEM768" && c["cryptoProperties"]["assetType"] == "algorithm")
            .expect("missing MLKEM768 algorithm component");
        assert_eq!(
            mlkem768_alg["cryptoProperties"]["algorithmProperties"]["primitive"],
            "kem"
        );
        assert_eq!(
            mlkem768_alg["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"],
            3
        );

        // Every ML-DSA-65 algorithm component (SPKI & signatureAlgorithm) must report quantum level 3
        let mldsa_algs: Vec<_> = comps
            .iter()
            .filter(|c| {
                c["name"] == "ML-DSA-65" && c["cryptoProperties"]["assetType"] == "algorithm"
            })
            .collect();
        assert!(!mldsa_algs.is_empty());
        for a in mldsa_algs {
            assert_eq!(
                a["cryptoProperties"]["algorithmProperties"]["primitive"],
                "signature"
            );
            assert_eq!(
                a["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"],
                3
            );
        }

        // Every SLH-DSA-SHA2-128s algorithm component must report signature + quantum level 1
        let slh_algs: Vec<_> = comps
            .iter()
            .filter(|c| {
                c["name"] == "SLH-DSA-SHA2-128s"
                    && c["cryptoProperties"]["assetType"] == "algorithm"
            })
            .collect();
        assert!(!slh_algs.is_empty());
        for a in slh_algs {
            assert_eq!(
                a["cryptoProperties"]["algorithmProperties"]["primitive"],
                "signature"
            );
            assert_eq!(
                a["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"],
                1
            );
        }

        let mlkem512_alg = comps
            .iter()
            .find(|c| {
                c["name"] == "ML-KEM-512" && c["cryptoProperties"]["assetType"] == "algorithm"
            })
            .expect("missing ML-KEM-512 local key algorithm component");
        assert_eq!(
            mlkem512_alg["cryptoProperties"]["algorithmProperties"]["primitive"],
            "kem"
        );
        assert_eq!(
            mlkem512_alg["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"],
            1
        );
    }
}
