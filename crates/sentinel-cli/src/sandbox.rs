// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//! Cross-platform OS sandbox hook for `--local` filesystem-only scans.
//! On Linux (Kernel 6.7+ Landlock ABI v4+), restricts all TCP bind/connect operations at the kernel level.
//! On older Linux kernels, Windows, and macOS, gracefully relies on our compile-time `clippy.toml`
//! `std::net` ban and unconstructed `ConnectionPermit` capability guarantee.

#[cfg(target_os = "linux")]
pub fn apply_local_only_network_sandbox() -> &'static str {
    use landlock::{Access, AccessNet, Ruleset, RulesetAttr, RulesetStatus, ABI};

    let abi = ABI::V4;
    let res = Ruleset::default()
        .handle_access(AccessNet::from_all(abi))
        .and_then(|r| r.create())
        .and_then(|r| r.restrict_self());

    // The landlock crate is best-effort by default: `Ok` only means "no error", so the
    // enforcement status has to be checked before claiming the network is blocked.
    match res {
        Ok(status) if status.ruleset == RulesetStatus::FullyEnforced => {
            "linux-landlock-net-blocked"
        }
        Ok(status) if status.ruleset == RulesetStatus::PartiallyEnforced => {
            "linux-landlock-partial (kernel supports only part of Landlock ABI v4 network rules)"
        }
        Ok(_) => "capability-enforced (kernel lacks Landlock ABI v4)",
        Err(_) => "capability-enforced (Landlock ruleset could not be applied)",
    }
}

#[cfg(not(target_os = "linux"))]
pub fn apply_local_only_network_sandbox() -> &'static str {
    // Future Windows JobObject / macOS sandbox_init hooks can be added here.
    "capability-enforced (cross-platform compile-time std::net isolation)"
}
