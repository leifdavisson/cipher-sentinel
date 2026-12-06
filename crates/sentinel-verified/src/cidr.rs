// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//! Provably bounded CIDR subnet arithmetic and host expansion (`#![no_std]`).
//!
//! Prevents accidental `/8` or `/64` OOM/network floods by enforcing a compile-time ceiling
//! [`HARD_MAX_EXPANDED_HOSTS`] (`4_096`) and operator-configurable `max_hosts` (`1..=4_096`)
//! BEFORE allocating any vector of expanded addresses.

use alloc::vec::Vec;
use core::net::{Ipv4Addr, Ipv6Addr};

/// Default per-invocation host ceiling across all expanded targets (`1` IPv4 `/24` = `254` hosts).
pub const DEFAULT_MAX_EXPANDED_HOSTS: usize = 256;

/// Absolute hard ceiling (`4_096` hosts = `16` IPv4 `/24`s or one `/20`) enforced even if a higher `--max-hosts` is requested.
pub const HARD_MAX_EXPANDED_HOSTS: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CidrError {
    InvalidPrefixLen { prefix_len: u8, max_prefix: u8 },
    LimitExceeded { requested_cap: usize },
}

/// Computes the exact number of enumerable hosts in a subnet of `prefix_len` bits (for IPv4 `is_v6 = false`
/// or IPv6 `is_v6 = true`), rejecting any prefix larger than `max_hosts.min(HARD_MAX_EXPANDED_HOSTS)`
/// without overflowing `u128` or `usize`.
///
/// IPv4 convention:
/// - `/32` -> `1` host
/// - `/31` -> `2` hosts (RFC 3021 point-to-point link)
/// - `/0..=/30` -> `2^(32 - prefix) - 2` usable hosts (excluding network `.0` and broadcast `.255`)
///
/// IPv6 convention:
/// - `/0..=/128` -> `2^(128 - prefix)` addresses (IPv6 has no broadcast address).
pub const fn cidr_host_count(
    prefix_len: u8,
    is_v6: bool,
    max_hosts: usize,
) -> Result<usize, CidrError> {
    let effective_cap = if max_hosts == 0 {
        0
    } else if max_hosts > HARD_MAX_EXPANDED_HOSTS {
        HARD_MAX_EXPANDED_HOSTS
    } else {
        max_hosts
    };

    let max_prefix: u8 = if is_v6 { 128 } else { 32 };
    if prefix_len > max_prefix {
        return Err(CidrError::InvalidPrefixLen {
            prefix_len,
            max_prefix,
        });
    }

    let host_bits = max_prefix - prefix_len;
    // Since HARD_MAX_EXPANDED_HOSTS == 4096 (2^12):
    // - For IPv6, any host_bits > 12 has >= 8192 addresses > 4096.
    // - For IPv4, host_bits == 12 (/20) has 4096 - 2 = 4094 <= 4096; any host_bits > 12 (/19 -> 8190) > 4096.
    if host_bits > 12 {
        return Err(CidrError::LimitExceeded {
            requested_cap: effective_cap,
        });
    }

    let total_space: usize = 1usize << host_bits;
    let count: usize = if !is_v6 && prefix_len <= 30 {
        total_space - 2
    } else {
        total_space
    };

    if count > effective_cap {
        return Err(CidrError::LimitExceeded {
            requested_cap: effective_cap,
        });
    }

    Ok(count)
}

/// Expands an IPv4 CIDR block into at most `max_hosts.min(HARD_MAX_EXPANDED_HOSTS)` `Ipv4Addr` entries.
pub fn expand_ipv4_cidr_bounded(
    base: Ipv4Addr,
    prefix_len: u8,
    max_hosts: usize,
) -> Result<Vec<Ipv4Addr>, CidrError> {
    let count = cidr_host_count(prefix_len, false, max_hosts)?;
    let raw = u32::from_be_bytes(base.octets());
    let mask = if prefix_len == 0 {
        0u32
    } else {
        u32::MAX << (32 - prefix_len)
    };
    let net = raw & mask;

    let mut out = Vec::with_capacity(count);
    if prefix_len == 32 {
        out.push(Ipv4Addr::from(raw));
    } else if prefix_len == 31 {
        out.push(Ipv4Addr::from(net));
        out.push(Ipv4Addr::from(net + 1));
    } else {
        // /20 .. /30 usable hosts: skip network address (net + 0) and broadcast (net + count + 1)
        let mut idx = 1usize;
        while idx <= count {
            out.push(Ipv4Addr::from(net + (idx as u32)));
            idx += 1;
        }
    }
    Ok(out)
}

/// Expands an IPv6 CIDR block into at most `max_hosts.min(HARD_MAX_EXPANDED_HOSTS)` `Ipv6Addr` entries.
pub fn expand_ipv6_cidr_bounded(
    base: Ipv6Addr,
    prefix_len: u8,
    max_hosts: usize,
) -> Result<Vec<Ipv6Addr>, CidrError> {
    let count = cidr_host_count(prefix_len, true, max_hosts)?;
    let raw = u128::from_be_bytes(base.octets());
    let mask = if prefix_len == 0 {
        0u128
    } else {
        u128::MAX << (128 - prefix_len)
    };
    let net = raw & mask;

    let mut out = Vec::with_capacity(count);
    let mut idx = 0usize;
    while idx < count {
        out.push(Ipv6Addr::from(net + (idx as u128)));
        idx += 1;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_ipv4_24_and_30_and_rejects_16() {
        let h30 = expand_ipv4_cidr_bounded(Ipv4Addr::new(198, 51, 100, 0), 30, 256).unwrap();
        assert_eq!(
            h30,
            alloc::vec![
                Ipv4Addr::new(198, 51, 100, 1),
                Ipv4Addr::new(198, 51, 100, 2)
            ]
        );

        let h24 = expand_ipv4_cidr_bounded(Ipv4Addr::new(198, 51, 100, 42), 24, 256).unwrap();
        assert_eq!(h24.len(), 254);
        assert_eq!(h24[0], Ipv4Addr::new(198, 51, 100, 1));
        assert_eq!(h24[253], Ipv4Addr::new(198, 51, 100, 254));

        assert_eq!(
            expand_ipv4_cidr_bounded(Ipv4Addr::new(10, 0, 0, 0), 16, 4096),
            Err(CidrError::LimitExceeded {
                requested_cap: 4096
            })
        );
    }

    #[test]
    fn expands_ipv6_126_and_rejects_64() {
        let base: Ipv6Addr = "3fff:0abc::02".parse().unwrap();
        let h126 = expand_ipv6_cidr_bounded(base, 126, 256).unwrap();
        assert_eq!(h126.len(), 4);
        assert_eq!(h126[0], "3fff:abc::".parse::<Ipv6Addr>().unwrap());
        assert_eq!(h126[3], "3fff:abc::3".parse::<Ipv6Addr>().unwrap());

        assert_eq!(
            expand_ipv6_cidr_bounded(base, 64, 4096),
            Err(CidrError::LimitExceeded {
                requested_cap: 4096
            })
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(12)]
    fn prove_cidr_host_count_cap_never_exceeded() {
        let prefix_len: u8 = kani::any();
        let is_v6: bool = kani::any();
        let max_hosts: usize = kani::any();

        // 1. Exhaustive symbolic proof over ALL (prefix_len: u8, is_v6: bool, max_hosts: usize)
        if let Ok(cnt) = cidr_host_count(prefix_len, is_v6, max_hosts) {
            assert!(cnt <= HARD_MAX_EXPANDED_HOSTS);
            assert!(cnt <= max_hosts);
            assert!(cnt >= 1);
        }

        // 2. Bounded slice expansion check (`max_hosts <= 8`) for both IPv4 and IPv6
        let small_cap: usize = kani::any();
        kani::assume(small_cap <= 8);
        let v4_octets: [u8; 4] = kani::any();
        if let Ok(v4_list) =
            expand_ipv4_cidr_bounded(Ipv4Addr::from(v4_octets), prefix_len, small_cap)
        {
            assert!(v4_list.len() <= small_cap);
            assert!(v4_list.len() <= HARD_MAX_EXPANDED_HOSTS);
        }

        let v6_octets: [u8; 16] = kani::any();
        if let Ok(v6_list) =
            expand_ipv6_cidr_bounded(Ipv6Addr::from(v6_octets), prefix_len, small_cap)
        {
            assert!(v6_list.len() <= small_cap);
            assert!(v6_list.len() <= HARD_MAX_EXPANDED_HOSTS);
        }
    }
}
