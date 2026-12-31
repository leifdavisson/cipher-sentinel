// Copyright (C) 2026 PopsPQC Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//! Cross-platform, read-only local certificate and SSH key scanner.
//!
//! Safety & Cycle-Prevention Design:
//! - Resolves explicit root `--local` targets and symlinked regular files via `fs::canonicalize`,
//!   verifying the target is a regular file outside `/proc`, `/sys`, `/dev`, and Windows device namespaces,
//!   opening the canonical file with `O_NOFOLLOW`, and deduplicating visited canonical paths so OpenSSL
//!   hash symlinks (`*.0`) never duplicate discoveries.
//! - Never traverses symlinked subdirectories (`depth > 0`), preventing directory symlink cycles.
//! - Records `PermissionDenied` (`EACCES`) and oversized candidate files explicitly instead of swallowing them.

use std::collections::HashSet;
use std::fmt;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use popspqc_core::cert_inspector::{
    inspect_der_certificate, inspect_openssh_public_key_line_with_context,
    inspect_pem_certificates, inspect_private_keys_zeroized, KeyContextKind, PublicKeyInventory,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const MAX_LOCAL_FILE_BYTES: u64 = 1_048_576; // 1 MiB cap per file
pub const MAX_WALK_FILES: usize = 10_000;
pub const MAX_RECORDED_SKIPPED_FILES: usize = 64;

/// Strongly-typed classification of a discovered local cryptographic file or entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LocalAssetKind {
    #[serde(rename = "x509-certificate")]
    X509Certificate,
    #[serde(rename = "x509-certificate-der")]
    X509CertificateDer,
    #[serde(rename = "private-key-metadata")]
    PrivateKeyMetadata,
    #[serde(rename = "ssh-public-key")]
    SshPublicKey,
    #[serde(rename = "ssh-known-hosts-entry")]
    SshKnownHostsEntry,
}

impl LocalAssetKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            LocalAssetKind::X509Certificate => "x509-certificate",
            LocalAssetKind::X509CertificateDer => "x509-certificate-der",
            LocalAssetKind::PrivateKeyMetadata => "private-key-metadata",
            LocalAssetKind::SshPublicKey => "ssh-public-key",
            LocalAssetKind::SshKnownHostsEntry => "ssh-known-hosts-entry",
        }
    }

    pub const fn is_private_key(self) -> bool {
        matches!(self, LocalAssetKind::PrivateKeyMetadata)
    }
}

impl fmt::Display for LocalAssetKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalAssetDiscovery {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    pub asset_kind: LocalAssetKind,
    pub key_info: PublicKeyInventory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalSkipReason {
    PermissionDenied,
    OversizedFile,
    SymlinkDirectorySkipped,
    ExcludedOsPath,
    NonRegularFile,
    UnreadableEntry,
    WalkLimitReached,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkippedLocalFile {
    pub path: String,
    pub reason: LocalSkipReason,
}

#[derive(Debug, Clone, Default)]
pub struct LocalScanBatch {
    pub discoveries: Vec<LocalAssetDiscovery>,
    pub skipped: Vec<SkippedLocalFile>,
    pub permission_denied_count: usize,
    pub oversized_file_count: usize,
    pub walk_limit_reached: bool,
}

/// Backwards-compatible helper returning discovered assets for `root`.
pub fn scan_local_path(root: &Path) -> Vec<LocalAssetDiscovery> {
    scan_local_path_detailed(root).discoveries
}

#[derive(Default)]
struct WalkDeduplicator {
    seen_canon_files: HashSet<PathBuf>,
    #[cfg(unix)]
    seen_inodes: HashSet<(u64, u64)>,
}

impl WalkDeduplicator {
    fn mark_visited_file(&mut self, canon_path: PathBuf, meta: &fs::Metadata) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if !self.seen_inodes.insert((meta.dev(), meta.ino())) {
                return false;
            }
        }
        let _ = meta;
        self.seen_canon_files.insert(canon_path)
    }
}

/// Recursively inspects `root` in read-only mode, returning both discoveries and skipped-file diagnostics.
pub fn scan_local_path_detailed(root: &Path) -> LocalScanBatch {
    let mut batch = LocalScanBatch::default();
    let mut visited_count = 0usize;
    let mut dedup = WalkDeduplicator::default();
    walk_dir_bounded(root, 0, &mut visited_count, &mut dedup, &mut batch);
    batch
}

fn record_skip(batch: &mut LocalScanBatch, path: &Path, reason: LocalSkipReason) {
    match reason {
        LocalSkipReason::PermissionDenied => batch.permission_denied_count += 1,
        LocalSkipReason::OversizedFile => batch.oversized_file_count += 1,
        LocalSkipReason::WalkLimitReached => batch.walk_limit_reached = true,
        _ => {}
    }
    if batch.skipped.len() < MAX_RECORDED_SKIPPED_FILES {
        batch.skipped.push(SkippedLocalFile {
            path: path.display().to_string(),
            reason,
        });
    }
}

fn walk_dir_bounded(
    path: &Path,
    depth: usize,
    visited: &mut usize,
    dedup: &mut WalkDeduplicator,
    batch: &mut LocalScanBatch,
) {
    if *visited >= MAX_WALK_FILES {
        record_skip(batch, path, LocalSkipReason::WalkLimitReached);
        return;
    }
    if is_excluded_os_path(path) {
        record_skip(batch, path, LocalSkipReason::ExcludedOsPath);
        return;
    }

    let sym_meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => {
            let reason = if e.kind() == ErrorKind::PermissionDenied {
                LocalSkipReason::PermissionDenied
            } else {
                LocalSkipReason::UnreadableEntry
            };
            record_skip(batch, path, reason);
            return;
        }
    };

    // Handle symlinks safely:
    // - At `depth == 0` (explicit operator `--local` target), allow resolving to a real directory or file.
    // - At `depth > 0`, NEVER follow directory symlinks (prevents cycles), while allowing symlinked
    //   regular candidate files (e.g., `/etc/pki/tls/certs/ca-bundle.crt`) deduplicated by canonical path.
    let (effective_path, meta) = if sym_meta.file_type().is_symlink() {
        let Ok(canon) = fs::canonicalize(path) else {
            record_skip(batch, path, LocalSkipReason::UnreadableEntry);
            return;
        };
        if is_excluded_os_path(&canon) {
            record_skip(batch, path, LocalSkipReason::ExcludedOsPath);
            return;
        }
        let Ok(target_meta) = fs::symlink_metadata(&canon) else {
            record_skip(batch, path, LocalSkipReason::UnreadableEntry);
            return;
        };
        if target_meta.is_dir() && depth > 0 {
            record_skip(batch, path, LocalSkipReason::SymlinkDirectorySkipped);
            return;
        }
        (canon, target_meta)
    } else {
        if depth == 0 {
            if let Ok(canon) = fs::canonicalize(path) {
                if is_excluded_os_path(&canon) {
                    record_skip(batch, path, LocalSkipReason::ExcludedOsPath);
                    return;
                }
            }
        }
        (path.to_path_buf(), sym_meta)
    };

    if meta.is_file() {
        if !is_candidate_crypto_file(path) && !is_candidate_crypto_file(&effective_path) {
            return;
        }
        let canon_key =
            fs::canonicalize(&effective_path).unwrap_or_else(|_| effective_path.clone());
        if !dedup.mark_visited_file(canon_key, &meta) {
            return;
        }
        *visited += 1;
        if meta.len() == 0 {
            return;
        }
        if meta.len() > MAX_LOCAL_FILE_BYTES {
            record_skip(batch, path, LocalSkipReason::OversizedFile);
            return;
        }
        inspect_single_file(path, &effective_path, batch);
        return;
    }

    if meta.is_dir() {
        let entries = match fs::read_dir(&effective_path) {
            Ok(e) => e,
            Err(e) => {
                let reason = if e.kind() == ErrorKind::PermissionDenied {
                    LocalSkipReason::PermissionDenied
                } else {
                    LocalSkipReason::UnreadableEntry
                };
                record_skip(batch, path, reason);
                return;
            }
        };
        let mut sorted: Vec<PathBuf> = Vec::new();
        for entry in entries {
            match entry {
                Ok(d) => sorted.push(d.path()),
                Err(e) => {
                    let reason = if e.kind() == ErrorKind::PermissionDenied {
                        LocalSkipReason::PermissionDenied
                    } else {
                        LocalSkipReason::UnreadableEntry
                    };
                    record_skip(batch, path, reason);
                }
            }
        }
        sorted.sort();
        for child in sorted {
            if *visited >= MAX_WALK_FILES {
                record_skip(batch, &child, LocalSkipReason::WalkLimitReached);
                break;
            }
            walk_dir_bounded(&child, depth + 1, visited, dedup, batch);
        }
        return;
    }

    // FIFOs, Unix domain sockets, block/char devices, or other non-regular entries.
    record_skip(batch, path, LocalSkipReason::NonRegularFile);
}

/// Pure helper checking whether a Windows path targets a raw Win32 device, named pipe, volume GUID,
/// or legacy DOS device stem, while explicitly ALLOWING `fs::canonicalize` extended-length drive
/// (`\\?\C:\...`) and UNC (`\\?\UNC\...`) paths.
fn is_excluded_windows_path_str(s: &str, file_stem: Option<&str>) -> bool {
    let upper = s.to_ascii_uppercase();
    if upper.starts_with("\\\\.\\") {
        return true;
    }
    if let Some(rest) = upper.strip_prefix("\\\\?\\") {
        // Allow `\\?\<Drive>:\...` and `\\?\UNC\...`; block `\\?\GLOBALROOT\...`, `\\?\Volume{...}`, etc.
        let b = rest.as_bytes();
        let is_drive = b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && (b[2] == b'\\' || b[2] == b'/');
        let is_unc = rest.starts_with("UNC\\") || rest.starts_with("UNC/");
        if !is_drive && !is_unc {
            return true;
        }
    }
    if let Some(stem) = file_stem {
        let up = stem.to_ascii_uppercase();
        if matches!(
            up.as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        ) {
            return true;
        }
    }
    false
}

fn is_excluded_os_path(path: &Path) -> bool {
    #[cfg(unix)]
    {
        if path.starts_with("/proc") || path.starts_with("/sys") || path.starts_with("/dev") {
            return true;
        }
    }
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if is_excluded_windows_path_str(&s, path.file_stem().and_then(|n| n.to_str())) {
            return true;
        }
    }
    let _ = is_excluded_windows_path_str as fn(&str, Option<&str>) -> bool;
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

    matches!(ext.as_str(), "pem" | "crt" | "cer" | "der" | "pub" | "key")
        || fname == "authorized_keys"
        || fname == "known_hosts"
        || fname.starts_with("id_rsa")
        || fname.starts_with("id_dsa")
        || fname.starts_with("id_ecdsa")
        || fname.starts_with("id_ed25519")
        || fname.starts_with("ssh_host_")
}

enum OpenOutcome {
    Bytes(Zeroizing<Vec<u8>>),
    PermissionDenied,
    Oversized,
    OtherError,
}

fn open_nofollow_bounded(canonical_file: &Path) -> OpenOutcome {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }

    let file: File = match opts.open(canonical_file) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::PermissionDenied => return OpenOutcome::PermissionDenied,
        Err(_) => return OpenOutcome::OtherError,
    };
    let mut buf = Zeroizing::new(Vec::new());
    if file
        .take(MAX_LOCAL_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
    {
        return OpenOutcome::OtherError;
    }
    if buf.len() as u64 > MAX_LOCAL_FILE_BYTES {
        return OpenOutcome::Oversized;
    }
    OpenOutcome::Bytes(buf)
}

fn inspect_single_file(display_path: &Path, open_path: &Path, batch: &mut LocalScanBatch) {
    let raw = match open_nofollow_bounded(open_path) {
        OpenOutcome::Bytes(b) => b,
        OpenOutcome::PermissionDenied => {
            record_skip(batch, display_path, LocalSkipReason::PermissionDenied);
            return;
        }
        OpenOutcome::Oversized => {
            record_skip(batch, display_path, LocalSkipReason::OversizedFile);
            return;
        }
        OpenOutcome::OtherError => {
            record_skip(batch, display_path, LocalSkipReason::UnreadableEntry);
            return;
        }
    };
    let display = display_path.display().to_string();
    let mut matched_pem = false;

    // 1. Check PEM X.509 certificates (do NOT return early so combined cert+key PEM bundles also inspect keys!)
    if raw.windows(17).any(|w| w == b"BEGIN CERTIFICATE") {
        if let Ok(certs) = inspect_pem_certificates(&raw) {
            matched_pem = true;
            for info in certs {
                batch.discoveries.push(LocalAssetDiscovery {
                    path: display.clone(),
                    line: None,
                    asset_kind: LocalAssetKind::X509Certificate,
                    key_info: info,
                });
            }
        }
    }

    // 2. Check ALL private-key PEM blocks inside Zeroizing buffer (extracts only public header/algorithm metadata)
    if raw.windows(11).any(|w| w == b"PRIVATE KEY") {
        let priv_keys = inspect_private_keys_zeroized(raw.clone());
        if !priv_keys.is_empty() {
            matched_pem = true;
            for info in priv_keys {
                batch.discoveries.push(LocalAssetDiscovery {
                    path: display.clone(),
                    line: None,
                    asset_kind: LocalAssetKind::PrivateKeyMetadata,
                    key_info: info,
                });
            }
        }
    }

    if matched_pem {
        return;
    }

    // 3. Check OpenSSH public keys (`authorized_keys`, `*.pub`, `known_hosts`)
    if let Ok(text) = core::str::from_utf8(&raw) {
        let is_known_hosts = display_path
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
                batch.discoveries.push(LocalAssetDiscovery {
                    path: display.clone(),
                    line: Some((line_no + 1) as u32),
                    asset_kind: if is_known_hosts {
                        LocalAssetKind::SshKnownHostsEntry
                    } else {
                        LocalAssetKind::SshPublicKey
                    },
                    key_info: info,
                });
            }
        }
        if matched_ssh {
            return;
        }
    }

    // 4. Fallback: DER-encoded X.509 certificate vs binary PKCS#1 DER key
    if let Ok(info) = inspect_der_certificate(&raw) {
        batch.discoveries.push(LocalAssetDiscovery {
            path: display,
            line: None,
            asset_kind: LocalAssetKind::X509CertificateDer,
            key_info: info,
        });
    } else {
        for info in inspect_private_keys_zeroized(raw) {
            batch.discoveries.push(LocalAssetDiscovery {
                path: display.clone(),
                line: None,
                asset_kind: LocalAssetKind::PrivateKeyMetadata,
                key_info: info,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_verbatim_drive_and_unc_paths_allowed_while_devices_blocked() {
        assert!(!is_excluded_windows_path_str(
            r"\\?\C:\Users\admin\.ssh\id_rsa",
            Some("id_rsa")
        ));
        assert!(!is_excluded_windows_path_str(
            r"\\?\UNC\fileserver\pki\root.crt",
            Some("root")
        ));
        assert!(is_excluded_windows_path_str(r"\\.\PhysicalDrive0", None));
        assert!(is_excluded_windows_path_str(
            r"\\?\GLOBALROOT\Device\Harddisk0",
            None
        ));
        assert!(is_excluded_windows_path_str(
            r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\cert.pem",
            Some("cert")
        ));
        assert!(is_excluded_windows_path_str(
            r"C:\keys\CON.pem",
            Some("CON")
        ));
    }

    #[cfg(unix)]
    #[test]
    fn records_excluded_os_paths_and_broken_symlinks_with_exact_reasons() {
        use std::os::unix::fs::symlink;

        let proc_batch = scan_local_path_detailed(Path::new("/proc"));
        assert!(
            proc_batch
                .skipped
                .iter()
                .any(|s| s.reason == LocalSkipReason::ExcludedOsPath),
            "expected /proc to be recorded as ExcludedOsPath, got {:?}",
            proc_batch.skipped
        );

        let dir =
            std::env::temp_dir().join(format!("popspqc_local_skip_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let broken = dir.join("dangling.pem");
        symlink(dir.join("does_not_exist.pem"), &broken).unwrap();

        let batch = scan_local_path_detailed(&dir);
        let _ = fs::remove_dir_all(&dir);
        assert!(
            batch
                .skipped
                .iter()
                .any(|s| s.reason == LocalSkipReason::UnreadableEntry
                    && s.path.ends_with("dangling.pem")),
            "expected dangling symlink to be recorded as UnreadableEntry, got {:?}",
            batch.skipped
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_os_exclusion_matches_components_not_string_prefixes_and_catches_relative_paths() {
        // Real pseudo-filesystems are excluded
        assert!(is_excluded_os_path(Path::new("/proc")));
        assert!(is_excluded_os_path(Path::new("/proc/self/environ")));
        assert!(is_excluded_os_path(Path::new("/sys")));
        assert!(is_excluded_os_path(Path::new("/sys/class/net")));
        assert!(is_excluded_os_path(Path::new("/dev")));
        assert!(is_excluded_os_path(Path::new("/dev/null")));

        // Legitimate directories sharing a string prefix MUST NOT be excluded
        assert!(!is_excluded_os_path(Path::new("/dev-certs/server.pem")));
        assert!(!is_excluded_os_path(Path::new("/devops/ssl/cert.pem")));
        assert!(!is_excluded_os_path(Path::new("/system/pki/ca.crt")));
        assert!(!is_excluded_os_path(Path::new("/sysadmin/.ssh/id_rsa")));
        assert!(!is_excluded_os_path(Path::new("/process/keys/app.key")));

        // Paths that resolve into `/dev` via `..` are caught at depth 0 as ExcludedOsPath.
        // Use `/usr/../dev/null` rather than `/tmp/../dev/null` because `/tmp` is a symlink
        // to `/private/tmp` on macOS (`/private/dev/null` does not exist).
        let traversing_dev = Path::new("/usr/../dev/null");
        assert!(!is_excluded_os_path(traversing_dev));
        let batch = scan_local_path_detailed(traversing_dev);
        assert!(
            batch
                .skipped
                .iter()
                .any(|s| s.reason == LocalSkipReason::ExcludedOsPath),
            "expected /usr/../dev/null to be recorded as ExcludedOsPath, got {:?}",
            batch.skipped
        );
    }

    #[test]
    fn oversized_file_is_counted_even_after_skip_list_cap_is_full() {
        let dir =
            std::env::temp_dir().join(format!("popspqc_oversized_cap_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Fill `batch.skipped` beyond MAX_RECORDED_SKIPPED_FILES (64) with sorted earlier entries
        for i in 0..(MAX_RECORDED_SKIPPED_FILES + 8) {
            let sub = dir.join(format!("aaa_{i:03}"));
            #[cfg(unix)]
            {
                use std::os::unix::fs::symlink;
                symlink(dir.join("missing_target"), &sub).unwrap();
            }
            #[cfg(not(unix))]
            {
                // On Windows without symlink privileges, create an oversized file directly later;
                // create harmless non-candidate files here so the test remains portable.
                fs::write(&sub, b"x").unwrap();
            }
        }
        // Sorted after `aaa_*`: a candidate `.pem` file exceeding MAX_LOCAL_FILE_BYTES (1 MiB)
        let big = dir.join("zzz_oversized.pem");
        fs::write(&big, vec![b'A'; (MAX_LOCAL_FILE_BYTES as usize) + 64]).unwrap();

        let batch = scan_local_path_detailed(&dir);
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(
            batch.oversized_file_count, 1,
            "oversized_file_count must track oversized files even if skipped list is capped"
        );
        #[cfg(unix)]
        {
            assert_eq!(batch.skipped.len(), MAX_RECORDED_SKIPPED_FILES);
            assert!(
                !batch
                    .skipped
                    .iter()
                    .any(|s| s.reason == LocalSkipReason::OversizedFile),
                "expected skip list to be full before zzz_oversized.pem"
            );
        }
    }
}
