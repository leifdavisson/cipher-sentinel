// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Policy controlling whether enterprise private IP ranges may be probed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpPolicy {
    /// Default internet-safe policy: blocks RFC 1918, RFC 6598 CGNAT, RFC 4193 ULA,
    /// loopback, link-local / cloud IMDS, multicast, documentation, and reserved ranges.
    PublicOnly,
    /// Enterprise internal audit policy (`--allow-private`): permits RFC 1918, RFC 6598 CGNAT,
    /// and RFC 4193 IPv6 ULA, while STILL blocking loopback (`127.0.0.0/8`, `::1`),
    /// link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`), unspecified, and multicast.
    AllowEnterprisePrivate,
}

/// Evaluates whether `ip` is provably safe to probe under `policy`.
pub fn is_safe_ip(ip: IpAddr, policy: IpPolicy) -> bool {
    match ip {
        IpAddr::V4(v4) => is_safe_v4(v4, policy),
        IpAddr::V6(v6) => {
            // Prevent SSRF bypass via IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1 or ::ffff:169.254.169.254)
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_safe_v4(mapped_v4, policy);
            }
            is_safe_v6(v6, policy)
        }
    }
}

pub fn is_safe_v4(v4: Ipv4Addr, policy: IpPolicy) -> bool {
    let o = v4.octets();
    let is_this_net = o[0] == 0; // 0.0.0.0/8 (RFC 1122)
    let is_cgnat = o[0] == 100 && (o[1] & 0b1100_0000) == 0b0100_0000; // 100.64.0.0/10 (RFC 6598)
    let is_benchmark = o[0] == 198 && (o[1] == 18 || o[1] == 19); // 198.18.0.0/15 (RFC 2544)
    let is_ietf_protocol = o[0] == 192 && o[1] == 0 && o[2] == 0; // 192.0.0.0/24 (RFC 6890)
    let is_multicast_or_reserved = o[0] >= 224; // 224.0.0.0/4 + 240.0.0.0/4

    if v4.is_loopback()
        || v4.is_link_local() // Blocks 169.254.169.254 cloud IMDS in ALL policies
        || v4.is_broadcast()
        || v4.is_documentation()
        || is_this_net
        || is_benchmark
        || is_ietf_protocol
        || is_multicast_or_reserved
    {
        return false;
    }

    match policy {
        IpPolicy::PublicOnly => !v4.is_private() && !is_cgnat,
        IpPolicy::AllowEnterprisePrivate => true,
    }
}

pub fn is_safe_v6(v6: Ipv6Addr, policy: IpPolicy) -> bool {
    let seg = v6.segments();
    // Parenthesized bitwise mask (fixes v1 operator precedence bug where `!seg[0] & 0xFE00 == 0xFC00` blocked public IPv6)
    let is_ula = (seg[0] & 0xFE00) == 0xFC00; // fc00::/7 (RFC 4193)
    let is_multicast = (seg[0] & 0xFF00) == 0xFF00; // ff00::/8
    let is_doc = seg[0] == 0x2001 && seg[1] == 0x0DB8; // 2001:db8::/32
    let is_6to4 = seg[0] == 0x2002; // 2002::/16 (embeds arbitrary IPv4)
    let is_teredo = seg[0] == 0x2001 && seg[1] == 0x0000; // 2001::/32 (embeds arbitrary IPv4)
    let is_nat64 = seg[0] == 0x0064 && seg[1] == 0xFF9B; // 64:ff9b::/96 & 64:ff9b:1::/48 (embeds IPv4)
    let is_discard = seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0; // 100::/64

    if v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_unicast_link_local()
        || is_multicast
        || is_doc
        || is_6to4
        || is_teredo
        || is_nat64
        || is_discard
    {
        return false;
    }

    match policy {
        IpPolicy::PublicOnly => !is_ula,
        IpPolicy::AllowEnterprisePrivate => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_ipv4_and_ipv6_allowed() {
        let cf_v4: IpAddr = "1.1.1.1".parse().unwrap();
        let cf_v6: IpAddr = "2606:4700:4700::1111".parse().unwrap();
        assert!(is_safe_ip(cf_v4, IpPolicy::PublicOnly));
        assert!(is_safe_ip(cf_v6, IpPolicy::PublicOnly));
    }

    #[test]
    fn cgnat_ula_and_mapped_imds_blocked() {
        let cgnat: IpAddr = "100.64.0.1".parse().unwrap();
        let ula: IpAddr = "fd12:3456:789a::1".parse().unwrap();
        let mapped_imds: IpAddr = "::ffff:169.254.169.254".parse().unwrap();
        let mapped_loopback: IpAddr = "::ffff:127.0.0.1".parse().unwrap();

        assert!(!is_safe_ip(cgnat, IpPolicy::PublicOnly));
        assert!(is_safe_ip(cgnat, IpPolicy::AllowEnterprisePrivate));

        assert!(!is_safe_ip(ula, IpPolicy::PublicOnly));
        assert!(is_safe_ip(ula, IpPolicy::AllowEnterprisePrivate));

        // IMDS & loopback blocked even when AllowEnterprisePrivate is active
        assert!(!is_safe_ip(mapped_imds, IpPolicy::PublicOnly));
        assert!(!is_safe_ip(mapped_imds, IpPolicy::AllowEnterprisePrivate));
        assert!(!is_safe_ip(
            mapped_loopback,
            IpPolicy::AllowEnterprisePrivate
        ));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn prove_loopback_and_imds_always_blocked() {
        let a: u8 = kani::any();
        let b: u8 = kani::any();
        let c: u8 = kani::any();
        let d: u8 = kani::any();
        let allow_priv: bool = kani::any();
        let policy = if allow_priv {
            IpPolicy::AllowEnterprisePrivate
        } else {
            IpPolicy::PublicOnly
        };

        let v4 = Ipv4Addr::new(a, b, c, d);
        if a == 127 || (a == 169 && b == 254) || a == 0 || a >= 224 {
            assert!(!is_safe_ip(IpAddr::V4(v4), policy));
            let mapped = v4.to_ipv6_mapped();
            assert!(!is_safe_ip(IpAddr::V6(mapped), policy));
        }
    }

    #[kani::proof]
    fn prove_public_only_excludes_private_cgnat_ula() {
        let a: u8 = kani::any();
        let b: u8 = kani::any();
        let c: u8 = kani::any();
        let d: u8 = kani::any();
        let v4 = Ipv4Addr::new(a, b, c, d);

        let is_rfc1918 = a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168);
        let is_rfc6598 = a == 100 && (64..=127).contains(&b);

        if is_rfc1918 || is_rfc6598 {
            assert!(!is_safe_ip(IpAddr::V4(v4), IpPolicy::PublicOnly));
            assert!(!is_safe_ip(
                IpAddr::V6(v4.to_ipv6_mapped()),
                IpPolicy::PublicOnly
            ));
        }

        let s0: u16 = kani::any();
        let s1: u16 = kani::any();
        let v6 = Ipv6Addr::new(s0, s1, 0, 0, 0, 0, 0, 1);
        if (s0 & 0xFE00) == 0xFC00 {
            assert!(!is_safe_ip(IpAddr::V6(v6), IpPolicy::PublicOnly));
        }
        // Verify genuine global unicast 2606:4700::1 is permitted
        let global_v6 = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);
        assert!(is_safe_ip(IpAddr::V6(global_v6), IpPolicy::PublicOnly));
    }
}
