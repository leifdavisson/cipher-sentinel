// Copyright (C) 2026 PopsPQC Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//! OASIS SARIF 2.1.0 output formatter compatible with GitHub Code Scanning (`upload-sarif`).
//! Emits `tool.driver.rules` descriptors with `security-severity` scores, RFC 3986 URIs,
//! and `region.startLine` line numbers for multi-line key files (`known_hosts`, `authorized_keys`).

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::net::Ipv6Addr;

use popspqc_rules::RulesEngine;
use popspqc_scanner::engine::ScanReport;
use serde::Serialize;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifLog {
    #[serde(rename = "$schema")]
    pub schema: &'static str,
    pub version: &'static str,
    pub runs: Vec<SarifRun>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifRun {
    pub tool: SarifTool,
    pub results: Vec<SarifResult>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifTool {
    pub driver: SarifDriver,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifDriver {
    pub name: &'static str,
    pub version: &'static str,
    pub information_uri: &'static str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<SarifReportingDescriptor>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifReportingDescriptor {
    pub id: String,
    pub short_description: SarifMessage,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub help: Option<SarifMessage>,
    pub properties: SarifRuleProperties,
}

#[derive(Debug, Serialize)]
pub struct SarifRuleProperties {
    #[serde(rename = "security-severity")]
    pub security_severity: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifResult {
    pub rule_id: String,
    pub level: &'static str,
    pub message: SarifMessage,
    pub locations: Vec<SarifLocation>,
}

#[derive(Debug, Serialize)]
pub struct SarifMessage {
    pub text: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifLocation {
    pub physical_location: SarifPhysicalLocation,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifPhysicalLocation {
    pub artifact_location: SarifArtifactLocation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<SarifRegion>,
}

#[derive(Debug, Serialize)]
pub struct SarifArtifactLocation {
    pub uri: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifRegion {
    pub start_line: u32,
}

fn bracket_bare_ipv6_authority(authority: &str) -> String {
    let trimmed = authority.trim_end_matches('/');
    if trimmed.parse::<Ipv6Addr>().is_ok() {
        format!("[{trimmed}]")
    } else {
        trimmed.to_string()
    }
}

fn percent_encode_uri_path(path: &str, preserve_drive_colon: bool) -> String {
    let mut out = String::with_capacity(path.len());
    for (idx, b) in path.bytes().enumerate() {
        let is_unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~');
        let is_safe_path_char = matches!(
            b,
            b'/' | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b'@'
        );
        let is_drive_colon = preserve_drive_colon && idx == 1 && b == b':';
        if is_unreserved || is_safe_path_char || is_drive_colon {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Normalizes a `Finding.location` into a valid RFC 3986 `uri-reference` paired with its structured `Finding.line`.
fn normalize_sarif_location_with_hint(
    raw_location: &str,
    line: Option<u32>,
    is_local_hint: bool,
) -> (String, Option<SarifRegion>) {
    let region = line
        .filter(|&l| l >= 1)
        .map(|start_line| SarifRegion { start_line });

    if !is_local_hint {
        if let Some(rest) = raw_location.strip_prefix("ssh://") {
            return (
                format!("ssh://{}", bracket_bare_ipv6_authority(rest)),
                region,
            );
        }
        if let Some(rest) = raw_location.strip_prefix("tls://") {
            return (
                format!("tls://{}", bracket_bare_ipv6_authority(rest)),
                region,
            );
        }
    }

    let looks_like_fs_path = is_local_hint
        || raw_location.starts_with('/')
        || raw_location.starts_with('.')
        || raw_location.starts_with('~')
        || raw_location.contains('/')
        || raw_location.contains('\\');

    if looks_like_fs_path {
        let normalized_slashes = raw_location.replace('\\', "/");
        if let Some(unc_rest) = normalized_slashes
            .strip_prefix("//?/UNC/")
            .or_else(|| normalized_slashes.strip_prefix("//?/unc/"))
        {
            return (
                format!("file://{}", percent_encode_uri_path(unc_rest, false)),
                region,
            );
        }
        let stripped = normalized_slashes
            .strip_prefix("//?/")
            .unwrap_or(&normalized_slashes);
        let bytes = stripped.as_bytes();
        let is_win_drive = bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'/';
        let uri = if stripped.starts_with('/') {
            format!("file://{}", percent_encode_uri_path(stripped, false))
        } else if is_win_drive {
            format!("file:///{}", percent_encode_uri_path(stripped, true))
        } else {
            percent_encode_uri_path(stripped, false)
        };
        (uri, region)
    } else {
        // Network endpoint (`host:port`, `[ipv6]:port`, or bare `ipv6`) -> valid RFC 3986 `tls://` URI
        (
            format!("tls://{}", bracket_bare_ipv6_authority(raw_location)),
            region,
        )
    }
}

#[cfg(test)]
fn normalize_sarif_location(
    raw_location: &str,
    line: Option<u32>,
) -> (String, Option<SarifRegion>) {
    normalize_sarif_location_with_hint(raw_location, line, false)
}

pub fn render_sarif_json(report: &ScanReport) -> Result<String, serde_json::Error> {
    let embedded_rules = RulesEngine::load_embedded().ok();
    let local_paths: HashSet<&str> = report
        .local_discoveries
        .iter()
        .map(|d| d.path.as_str())
        .collect();
    let mut rules_by_id: BTreeMap<String, SarifReportingDescriptor> = BTreeMap::new();
    let mut results = Vec::with_capacity(report.findings.len());

    for f in &report.findings {
        rules_by_id.entry(f.finding_id.clone()).or_insert_with(|| {
            let (short_desc, help_text) = embedded_rules
                .as_ref()
                .and_then(|re| re.breadcrumbs.get(&f.finding_id))
                .map(|bc| {
                    let steps_txt = bc
                        .steps
                        .iter()
                        .map(|s| format!("{}. [{}] {}\n   {}", s.order, s.os, s.action, s.command))
                        .collect::<Vec<_>>()
                        .join("\n");
                    (bc.summary.clone(), Some(SarifMessage { text: steps_txt }))
                })
                .unwrap_or_else(|| (f.finding_id.clone(), None));

            SarifReportingDescriptor {
                id: f.finding_id.clone(),
                short_description: SarifMessage { text: short_desc },
                help: help_text,
                properties: SarifRuleProperties {
                    security_severity: f.severity.sarif_security_severity_score(),
                },
            }
        });

        let is_local = local_paths.contains(f.location.as_str());
        let (uri, region) = normalize_sarif_location_with_hint(&f.location, f.line, is_local);
        results.push(SarifResult {
            rule_id: f.finding_id.clone(),
            level: f.severity.sarif_level(),
            message: SarifMessage {
                text: format!("[{}] {}: {}", f.severity, f.asset_name, f.summary),
            },
            locations: vec![SarifLocation {
                physical_location: SarifPhysicalLocation {
                    artifact_location: SarifArtifactLocation { uri },
                    region,
                },
            }],
        });
    }

    let log = SarifLog {
        schema: "https://json.schemastore.org/sarif-2.1.0.json",
        version: "2.1.0",
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "popspqc",
                    version: env!("CARGO_PKG_VERSION"),
                    information_uri: "https://github.com/leifdavisson/popspqc",
                    rules: rules_by_id.into_values().collect(),
                },
            },
            results,
        }],
    };
    serde_json::to_string_pretty(&log)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brackets_bare_ipv6_authorities_and_normalizes_windows_paths_per_rfc3986() {
        assert_eq!(
            normalize_sarif_location("2606:4700:4700::1111", None).0,
            "tls://[2606:4700:4700::1111]"
        );
        assert_eq!(
            normalize_sarif_location("ssh://3fff:0abc::2", None).0,
            "ssh://[3fff:0abc::2]"
        );
        assert_eq!(
            normalize_sarif_location("[2606:4700:4700::1111]:443", None).0,
            "tls://[2606:4700:4700::1111]:443"
        );
        assert_eq!(
            normalize_sarif_location("/etc/ssh/known_hosts", Some(7)).0,
            "file:///etc/ssh/known_hosts"
        );
        assert_eq!(
            normalize_sarif_location(r"C:\ProgramData\ssh\ssh_host_rsa_key", Some(1)).0,
            "file:///C:/ProgramData/ssh/ssh_host_rsa_key"
        );
        assert_eq!(
            normalize_sarif_location(r"\\?\D:\pki\ca.pem", None).0,
            "file:///D:/pki/ca.pem"
        );
        assert_eq!(
            normalize_sarif_location(r"\\?\UNC\fileserver\pki\root.crt", None).0,
            "file://fileserver/pki/root.crt"
        );
        // Spaces and RFC 3986 unsafe characters are percent-encoded in local URIs
        assert_eq!(
            normalize_sarif_location(r"C:\Program Files\My App\cert #1.pem", None).0,
            "file:///C:/Program%20Files/My%20App/cert%20%231.pem"
        );
        assert_eq!(
            normalize_sarif_location("/etc/my keys/id_rsa", None).0,
            "file:///etc/my%20keys/id_rsa"
        );
    }

    #[test]
    fn bare_local_filenames_are_not_misclassified_as_tls_uris() {
        use chrono::Utc;
        use popspqc_core::cert_inspector::{KeyContextKind, PublicKeyInventory};
        use popspqc_rules::{Finding, Severity};
        use popspqc_scanner::engine::ScanReport;
        use popspqc_scanner::local_fs::{LocalAssetDiscovery, LocalAssetKind};

        let report = ScanReport {
            scanned_at: Utc::now(),
            mode: "fast".to_string(),
            target_outcomes: Vec::new(),
            local_discoveries: vec![LocalAssetDiscovery {
                path: "authorized_keys".to_string(),
                line: Some(1),
                asset_kind: LocalAssetKind::SshPublicKey,
                key_info: PublicKeyInventory {
                    algorithm: "RSA".to_string(),
                    key_size_bits: Some(1024),
                    context_kind: KeyContextKind::SshHostOrAuthorizedKey,
                    ..Default::default()
                },
            }],
            local_skipped: Vec::new(),
            local_permission_denied_count: 0,
            local_oversized_count: 0,
            local_walk_limit_reached: false,
            findings: vec![Finding {
                finding_id: "RSA-1024-KEY-OR-CERT".to_string(),
                severity: Severity::Critical,
                location: "authorized_keys".to_string(),
                line: Some(1),
                asset_name: "RSA-1024".to_string(),
                primitive: "pke".to_string(),
                key_size_bits: Some(1024),
                nist_quantum_security_level: 0,
                classical_security_level: 80,
                summary: "Weak RSA key".to_string(),
                compliance: Vec::new(),
                breadcrumbs: Vec::new(),
            }],
        };

        let json = render_sarif_json(&report).unwrap();
        assert!(
            json.contains("\"uri\": \"authorized_keys\""),
            "expected relative local URI, got: {json}"
        );
        assert!(
            !json.contains("tls://authorized_keys"),
            "bare local filename was misclassified as tls:// URI: {json}"
        );
    }
}
