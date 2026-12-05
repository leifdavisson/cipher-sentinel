// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

use core::net::SocketAddr;

use crate::ip_filter::{is_safe_ip, IpPolicy};

/// Maximum number of bounded cipher-group probes allowed per target in `Extensive` mode.
pub const MAX_EXTENSIVE_PROBES: u8 = 12;

/// Network scan mode controlling the hard per-target TCP connection budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanMode {
    /// At most 1 TCP connection per target.
    Fast,
    /// At most 3 TCP connections per target (Primary TLS + TLS 1.2 Static-RSA + SSH).
    Audit,
    /// At most `MAX_EXTENSIVE_PROBES` (12) TCP connections per target across weak cipher groups.
    Extensive,
}

impl ScanMode {
    pub const fn max_connections(self) -> u8 {
        match self {
            ScanMode::Fast => 1,
            ScanMode::Audit => 3,
            ScanMode::Extensive => MAX_EXTENSIVE_PROBES,
        }
    }
}

/// Proof-carrying socket address validated through `ip_filter::is_safe_ip`.
///
/// Intentionally keeps its inner field private so `net_shell` can only connect
/// to IP addresses that passed SSRF / private-range policy enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SafeSocketAddr(SocketAddr);

impl SafeSocketAddr {
    pub fn try_new(addr: SocketAddr, policy: IpPolicy) -> Result<Self, UnsafeIpError> {
        if is_safe_ip(addr.ip(), policy) {
            Ok(Self(addr))
        } else {
            Err(UnsafeIpError(addr))
        }
    }

    pub const fn as_socket_addr(&self) -> SocketAddr {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnsafeIpError(pub SocketAddr);

/// Linear (non-`Clone`, non-`Copy`) token minted exclusively by `RateLimiter::try_acquire`.
/// Consumed by value when opening one TCP connection.
#[must_use]
#[derive(Debug)]
pub struct ConnectionPermit {
    pub(crate) _private: (),
}

/// Linear (non-`Clone`, non-`Copy`) per-target connection slot minted exclusively by `TargetBudget`.
/// Guarantees that a target never receives more connections than its `ScanMode` allows.
#[must_use]
#[derive(Debug)]
pub struct ProbeSlot {
    pub(crate) _private: (),
}

/// Tracks remaining connection slots for a single target under a given `ScanMode`.
#[derive(Debug)]
pub struct TargetBudget {
    mode: ScanMode,
    remaining: u8,
    issued: u8,
}

impl TargetBudget {
    pub const fn new(mode: ScanMode) -> Self {
        Self {
            mode,
            remaining: mode.max_connections(),
            issued: 0,
        }
    }

    pub const fn mode(&self) -> ScanMode {
        self.mode
    }

    pub const fn remaining(&self) -> u8 {
        self.remaining
    }

    pub const fn issued(&self) -> u8 {
        self.issued
    }

    /// Consumes one slot from this target's connection budget, returning `None` once exhausted.
    pub fn take_slot(&mut self) -> Option<ProbeSlot> {
        if self.remaining > 0 {
            self.remaining -= 1;
            self.issued += 1;
            Some(ProbeSlot { _private: () })
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_mode_issues_at_most_one_slot() {
        let mut b = TargetBudget::new(ScanMode::Fast);
        assert!(b.take_slot().is_some());
        assert!(b.take_slot().is_none());
        assert_eq!(b.issued(), 1);
    }

    #[test]
    fn audit_mode_issues_at_most_three_slots() {
        let mut b = TargetBudget::new(ScanMode::Audit);
        for _ in 0..3 {
            assert!(b.take_slot().is_some());
        }
        assert!(b.take_slot().is_none());
        assert_eq!(b.issued(), 3);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(20)]
    fn prove_fast_mode_at_most_one_connection() {
        let mut budget = TargetBudget::new(ScanMode::Fast);
        let attempts: u8 = kani::any();
        kani::assume(attempts <= 16);

        let mut granted: u8 = 0;
        let mut i: u8 = 0;
        while i < attempts {
            if let Some(_slot) = budget.take_slot() {
                granted += 1;
            }
            i += 1;
        }
        assert!(granted <= 1);
        assert_eq!(granted, budget.issued());
    }

    #[kani::proof]
    #[kani::unwind(20)]
    fn prove_audit_mode_bounded_by_three() {
        let mut budget = TargetBudget::new(ScanMode::Audit);
        let attempts: u8 = kani::any();
        kani::assume(attempts <= 16);

        let mut granted: u8 = 0;
        let mut i: u8 = 0;
        while i < attempts {
            if let Some(_slot) = budget.take_slot() {
                granted += 1;
            }
            i += 1;
        }
        assert!(granted <= 3);
        assert_eq!(granted, budget.issued());
    }

    #[kani::proof]
    #[kani::unwind(24)]
    fn prove_extensive_mode_strictly_bounded() {
        let mut budget = TargetBudget::new(ScanMode::Extensive);
        let attempts: u8 = kani::any();
        kani::assume(attempts <= 20);

        let mut granted: u8 = 0;
        let mut i: u8 = 0;
        while i < attempts {
            if let Some(_slot) = budget.take_slot() {
                granted += 1;
            }
            i += 1;
        }
        assert!(granted <= MAX_EXTENSIVE_PROBES);
        assert_eq!(granted, budget.issued());
    }
}
