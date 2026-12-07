// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//! Cross-platform OS sandbox hook for `--local` filesystem-only scans.
//! On Linux (Kernel 6.7+ Landlock ABI v4+), restricts all TCP bind/connect operations and blocks
//! filesystem writes (except the `-o` output directory, if any) at the kernel level.
//! On older Linux kernels, Windows, and macOS, gracefully relies on our compile-time `clippy.toml`
//! `std::net` ban and unconstructed `ConnectionPermit` capability guarantee.

use std::path::Path;

#[cfg(target_os = "linux")]
fn apply_landlock_ruleset(block_network: bool, output_path: Option<&Path>) -> &'static str {
    use landlock::{
        Access, AccessFs, AccessNet, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr,
        RulesetStatus, ABI,
    };

    let abi = ABI::V4;
    let out_dir = output_path.map(|p| match p.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    });

    let base = Ruleset::default().handle_access(AccessFs::from_write(abi));
    let configured = if block_network {
        base.and_then(|r| r.handle_access(AccessNet::from_all(abi)))
    } else {
        base
    };

    let mut allowed_out_dir = false;
    let res = match configured.and_then(|r| r.create()) {
        Ok(ruleset) => {
            let ruleset = if let Some(dir) = out_dir {
                match PathFd::new(dir) {
                    Ok(fd) => {
                        allowed_out_dir = true;
                        ruleset.add_rule(PathBeneath::new(fd, AccessFs::from_write(abi)))
                    }
                    Err(_) => Ok(ruleset),
                }
            } else {
                Ok(ruleset)
            };
            ruleset.and_then(|r| r.restrict_self())
        }
        Err(e) => Err(e),
    };

    // The landlock crate is best-effort by default: `Ok` only means "no error", so the
    // enforcement status has to be checked before claiming the sandbox is enforced.
    match res {
        Ok(status) if status.ruleset == RulesetStatus::FullyEnforced => {
            match (block_network, allowed_out_dir) {
                (true, false) => "linux-landlock-net-blocked-fs-readonly",
                (true, true) => "linux-landlock-net-blocked-fs-readonly-except-output-dir",
                (false, false) => "linux-landlock-fs-readonly",
                (false, true) => "linux-landlock-fs-readonly-except-output-dir",
            }
        }
        Ok(status) if status.ruleset == RulesetStatus::PartiallyEnforced => {
            if block_network {
                "linux-landlock-partial (kernel supports only part of Landlock ABI v4 net+fs rules)"
            } else {
                "linux-landlock-partial (kernel supports only part of Landlock ABI v4 fs rules)"
            }
        }
        Ok(_) => "capability-enforced (kernel lacks Landlock ABI v4)",
        Err(_) => "capability-enforced (Landlock ruleset could not be applied)",
    }
}

/// Applies both network-blocking and read-only filesystem Landlock rules for `--local`-only scans.
#[cfg(target_os = "linux")]
pub fn apply_local_only_sandbox(output_path: Option<&Path>) -> &'static str {
    apply_landlock_ruleset(true, output_path)
}

/// Applies read-only filesystem Landlock rules (preserving network access) for mixed scans.
#[cfg(target_os = "linux")]
pub fn apply_fs_readonly_sandbox(output_path: Option<&Path>) -> &'static str {
    apply_landlock_ruleset(false, output_path)
}

#[cfg(not(target_os = "linux"))]
pub fn apply_local_only_sandbox(_output_path: Option<&Path>) -> &'static str {
    // Future Windows JobObject / macOS sandbox_init hooks can be added here.
    "capability-enforced (cross-platform compile-time std::net isolation)"
}

#[cfg(not(target_os = "linux"))]
pub fn apply_fs_readonly_sandbox(_output_path: Option<&Path>) -> &'static str {
    "capability-enforced (non-Linux host; OS read-only filesystem sandbox unavailable)"
}
