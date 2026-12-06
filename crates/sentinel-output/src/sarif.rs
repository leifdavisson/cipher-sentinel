// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//! OASIS SARIF 2.1.0 output formatter compatible with GitHub Code Scanning (`upload-sarif`).
//! Emits `tool.driver.rules` descriptors with `security-severity` scores, RFC 3986 URIs,
//! and `region.startLine` line numbers for multi-line key files (`known_hosts`, `authorized_keys`).

use std::collections::BTreeMap;

use sentinel_rules::RulesEngine;
use sentinel_scanner::engine::ScanReport;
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

/// Normalizes a `Finding.location` into a valid RFC 3986 `uri-reference` plus an optional 1-based line region.
fn normalize_sarif_location(raw_location: &str) -> (String, Option<SarifRegion>) {
    if raw_location.starts_with("ssh://") || raw_location.starts_with("tls://") {
        return (raw_location.to_string(), None);
    }

    let looks_like_fs_path = raw_location.starts_with('/')
        || raw_location.starts_with('.')
        || raw_location.starts_with('~')
        || raw_location.contains('/')
        || raw_location.contains('\\');

    if looks_like_fs_path {
        let (path_part, region) = match raw_location.rsplit_once(':') {
            Some((prefix, line_str))
                if !prefix.is_empty()
                    && prefix.len() > 1 // avoid splitting Windows drive `C:`
                    && line_str.chars().all(|c| c.is_ascii_digit()) =>
            {
                let parsed_line = line_str.parse::<u32>().ok().filter(|&l| l >= 1);
                if let Some(start_line) = parsed_line {
                    (prefix, Some(SarifRegion { start_line }))
                } else {
                    (raw_location, None)
                }
            }
            _ => (raw_location, None),
        };
        let normalized_slashes = path_part.replace('\\', "/");
        let uri = if normalized_slashes.starts_with('/') {
            format!("file://{normalized_slashes}")
        } else {
            normalized_slashes
        };
        (uri, region)
    } else {
        // Network endpoint (`host:port` or `[ipv6]:port`) -> prefix `tls://` for valid RFC 3986 URI syntax
        (format!("tls://{raw_location}"), None)
    }
}

pub fn render_sarif_json(report: &ScanReport) -> Result<String, serde_json::Error> {
    let embedded_rules = RulesEngine::load_embedded().ok();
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

        let (uri, region) = normalize_sarif_location(&f.location);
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
                    name: "cipher-sentinel",
                    version: env!("CARGO_PKG_VERSION"),
                    information_uri: "https://github.com/leifdavisson/cipher-sentinel",
                    rules: rules_by_id.into_values().collect(),
                },
            },
            results,
        }],
    };
    serde_json::to_string_pretty(&log)
}
