// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//! Cross-platform, read-only local certificate and SSH key scanner.
//! Enforces symlink/reparse-point avoidance, 1 MiB file size bounds, virtual-device
//! path exclusions, and `Zeroizing` memory buffers when inspecting private key headers.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use sentinel_core::cert_inspector::{
    inspect_der_certificate, inspect_openssh_public_key_line_with_context,
    inspect_pem_certificates, inspect_private_key_header_zeroized, KeyContextKind,
    PublicKeyInventory,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const MAX_LOCAL_FILE_BYTES: u64 = 1_048_576; // 1 MiB cap per file
pub const MAX_WALK_FILES: usize = 10_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalAssetDiscovery {
    pub path: String,
    pub asset_kind: String,
    pub key_info: PublicKeyInventory,
}

/// Recursively inspects `root` in read-only mode without following symlinks or device nodes.
pub fn scan_local_path(root: &Path) -> Vec<LocalAssetDiscovery> {
    let mut out = Vec::new();
    let mut visited = 0usize;
    walk_dir_bounded(root, &mut visited, &mut out);
    out
}

fn walk_dir_bounded(path: &Path, visited: &mut usize, out: &mut Vec<LocalAssetDiscovery>) {
    if *visited >= MAX_WALK_FILES || is_excluded_os_path(path) {
        return;
    }

    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return,
    };

    // Never follow symlinks / Windows junctions
    if meta.file_type().is_symlink() {
        return;
    }

    if meta.is_file() {
        *visited += 1;
        if meta.len() > 0 && meta.len() <= MAX_LOCAL_FILE_BYTES && is_candidate_crypto_file(path) {
            inspect_single_file(path, out);
        }
        return;
    }

    if meta.is_dir() {
        let entries = match fs::read_dir(path) {
            Ok(e) => e,
            Err(_) => return,
        };
        let mut sorted: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|d| d.path())).collect();
        sorted.sort();
        for child in sorted {
            if *visited >= MAX_WALK_FILES {
                break;
            }
            walk_dir_bounded(&child, visited, out);
        }
    }
}

fn is_excluded_os_path(path: &Path) -> bool {
    let s = path.to_string_lossy();
    #[cfg(unix)]
    {
        if s.starts_with("/proc") || s.starts_with("/sys") || s.starts_with("/dev") {
            return true;
        }
    }
    #[cfg(windows)]
    {
        let upper = s.to_ascii_uppercase();
        if upper.starts_with("\\\\.\\") || upper.starts_with("\\\\?\\") {
            return true;
        }
        if let Some(stem) = path.file_stem().and_then(|n| n.to_str()) {
            let up = stem.to_ascii_uppercase();
            if matches!(
                up.as_str(),
                "CON" | "PRN" | "AUX" | "NUL" | "COM1" | "COM2" | "LPT1"
            ) {
                return true;
            }
        }
    }
    let _ = s;
    false
}

fn is_candidate_crypto_file(path: &Path) -> bool {
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();

    matches!(
        ext.as_str(),
        "pem" | "crt" | "cer" | "der" | "pub" | "key"
    ) || fname == "authorized_keys"
        || fname == "known_hosts"
        || fname.starts_with("id_rsa")
        || fname.starts_with("id_dsa")
        || fname.starts_with("id_ecdsa")
        || fname.starts_with("id_ed25519")
        || fname.starts_with("ssh_host_")
}

fn open_nofollow_bounded(path: &Path) -> Option<Zeroizing<Vec<u8>>> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }

    let file: File = opts.open(path).ok()?;
    let mut buf = Zeroizing::new(Vec::new());
    file.take(MAX_LOCAL_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > MAX_LOCAL_FILE_BYTES {
        return None;
    }
    Some(buf)
}

fn inspect_single_file(path: &Path, out: &mut Vec<LocalAssetDiscovery>) {
    let raw = match open_nofollow_bounded(path) {
        Some(b) => b,
        None => return,
    };
    let display = path.display().to_string();

    // 1. Check PEM X.509 certificates
    if raw.windows(17).any(|w| w == b"BEGIN CERTIFICATE") {
        if let Ok(certs) = inspect_pem_certificates(&raw) {
            for info in certs {
                out.push(LocalAssetDiscovery {
                    path: display.clone(),
                    asset_kind: "x509-certificate".to_string(),
                    key_info: info,
                });
            }
            return;
        }
    }

    // 2. Check private keys inside Zeroizing buffer (extracts only public header/algorithm metadata)
    if raw.windows(11).any(|w| w == b"PRIVATE KEY") {
        if let Some(info) = inspect_private_key_header_zeroized(raw) {
            out.push(LocalAssetDiscovery {
                path: display,
                asset_kind: "private-key-metadata".to_string(),
                key_info: info,
            });
        }
        return;
    }

    // 3. Check OpenSSH public keys (`authorized_keys`, `*.pub`, `known_hosts`)
    if let Ok(text) = core::str::from_utf8(&raw) {
        let is_known_hosts = path
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.eq_ignore_ascii_case("known_hosts"))
            .unwrap_or(false);
        let ctx = if is_known_hosts {
            KeyContextKind::SshKnownHosts
        } else {
            KeyContextKind::SshHostOrAuthorizedKey
        };
        let mut matched_ssh = false;
        for (line_no, line) in text.lines().enumerate() {
            if let Ok(info) = inspect_openssh_public_key_line_with_context(line, ctx) {
                matched_ssh = true;
                out.push(LocalAssetDiscovery {
                    path: format!("{display}:{}", line_no + 1),
                    asset_kind: if is_known_hosts {
                        "ssh-known-hosts-entry".to_string()
                    } else {
                        "ssh-public-key".to_string()
                    },
                    key_info: info,
                });
            }
        }
        if matched_ssh {
            return;
        }
    }

    // 4. Fallback: DER-encoded X.509 certificate (`.der` / `.cer` / `.crt`)
    if let Ok(info) = inspect_der_certificate(&raw) {
        out.push(LocalAssetDiscovery {
            path: display,
            asset_kind: "x509-certificate-der".to_string(),
            key_info: info,
        });
    }
}
