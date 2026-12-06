// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

use rand::RngCore;
use sentinel_verified::ssh_wire::{
    build_ssh_kexinit_packet, parse_ssh_kexinit_packet, ParsedSshKexInit, SshWireError,
    SSH_CLIENT_BANNER,
};
use serde::{Deserialize, Serialize};

/// Result of an unauthenticated SSH-2.0 banner + `SSH_MSG_KEXINIT` algorithm audit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshProbeSummary {
    pub server_banner: String,
    pub supports_mlkem768x25519: bool,
    pub supports_sntrup761x25519: bool,
    pub supports_ed25519_hostkey: bool,
    pub offers_legacy_ssh_rsa: bool,
    pub offers_legacy_dsa_or_sha1_kex: bool,
    pub kex_algorithms: Vec<String>,
    pub host_key_algorithms: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum SshProberError {
    #[error("server did not present an SSH-2.0 identification banner")]
    MissingBanner,
    #[error("SSH KEXINIT parse error: {0:?}")]
    Wire(SshWireError),
}

/// Builds the outbound bytes (`SSH-2.0-CipherSentinel_0.1\r\n` + `SSH_MSG_KEXINIT`) for a single unauthenticated SSH probe.
pub fn build_ssh_probe_payload() -> Vec<u8> {
    let mut cookie = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut cookie);
    let mut out = Vec::with_capacity(320);
    out.extend_from_slice(SSH_CLIENT_BANNER);
    out.extend_from_slice(&build_ssh_kexinit_packet(cookie));
    out
}

/// Parses the server's raw SSH response (`SSH-2.0-...` banner followed by binary `SSH_MSG_KEXINIT` packet).
pub fn parse_ssh_probe_response(raw: &[u8]) -> Result<SshProbeSummary, SshProberError> {
    // RFC 4253 §4.2 allows optional lines before `SSH-`; find `SSH-` line ending in `\n`
    let ssh_start = raw
        .windows(4)
        .position(|w| w == b"SSH-")
        .ok_or(SshProberError::MissingBanner)?;
    let after_start = &raw[ssh_start..];
    let newline_rel = after_start
        .iter()
        .position(|&b| b == b'\n')
        .ok_or(SshProberError::MissingBanner)?;

    let banner_bytes = &after_start[..newline_rel];
    let server_banner = String::from_utf8_lossy(banner_bytes).trim().to_string();
    let pkt_bytes = &after_start[newline_rel + 1..];

    let kex: ParsedSshKexInit =
        parse_ssh_kexinit_packet(pkt_bytes).map_err(SshProberError::Wire)?;

    let supports_mlkem768x25519 = kex
        .kex_algorithms
        .iter()
        .any(|a| a == "mlkem768x25519-sha256");
    let supports_sntrup761x25519 = kex
        .kex_algorithms
        .iter()
        .any(|a| a == "sntrup761x25519-sha512" || a == "sntrup761x25519-sha512@openssh.com");
    let supports_ed25519_hostkey = kex
        .server_host_key_algorithms
        .iter()
        .any(|a| a == "ssh-ed25519");
    let offers_legacy_ssh_rsa = kex
        .server_host_key_algorithms
        .iter()
        .any(|a| a == "ssh-rsa");
    let offers_legacy_dsa_or_sha1_kex = kex
        .server_host_key_algorithms
        .iter()
        .any(|a| a == "ssh-dss")
        || kex.kex_algorithms.iter().any(|a| {
            a == "diffie-hellman-group1-sha1"
                || a == "diffie-hellman-group14-sha1"
                || a == "diffie-hellman-group-exchange-sha1"
        });

    Ok(SshProbeSummary {
        server_banner,
        supports_mlkem768x25519,
        supports_sntrup761x25519,
        supports_ed25519_hostkey,
        offers_legacy_ssh_rsa,
        offers_legacy_dsa_or_sha1_kex,
        kex_algorithms: kex.kex_algorithms,
        host_key_algorithms: kex.server_host_key_algorithms,
    })
}
