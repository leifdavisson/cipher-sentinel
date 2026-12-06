// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Policy controlling whether enterprise private IP ranges may be probed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpPolicy {
    /// Default internet-safe policy: blocks RFC 1918, RFC 6598 CGNAT, RFC 4193 ULA,
    /// RFC 3849 (`2001:db8::/32`) & RFC 9637 (`3fff::/20`) lab/documentation prefixes,
    /// RFC 5737 / RFC 2544 lab ranges, loopback, link-local / cloud IMDS, multicast, and reserved ranges.
    PublicOnly,
    /// Enterprise & lab internal audit policy (`--allow-private`): permits RFC 1918, RFC 6598 CGNAT,
    /// RFC 4193 IPv6 ULA, and RFC 3849 / RFC 9637 / RFC 5737 / RFC 2544 lab subnets (such as Containerlab `3fff::/20`),
    /// while STILL blocking loopback (`127.0.0.0/8`, `::1`), link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`),
    /// unspecified, IPv4-embedding transition tunnels (`6to4`, `Teredo`, `NAT64`), and multicast.
    AllowEnterprisePrivate,
    /// Local lab policy (`--allow-loopback`): everything `AllowEnterprisePrivate` permits, plus
    /// loopback (`127.0.0.0/8`, `::1`) for services on the scanning host itself. Link-local and
    /// cloud metadata endpoints stay blocked.
    AllowEnterprisePrivateAndLoopback,
}

/// Cloud instance-metadata / platform endpoints outside `169.254.0.0/16` that are blocked under
/// every policy: Azure WireServer `168.63.129.16`, Alibaba Cloud `100.100.100.200`.
/// (AWS, GCP, Oracle and others use `169.254.169.254` / `192.0.0.192`, already blocked.)
pub const fn is_cloud_metadata_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    (o[0] == 168 && o[1] == 63 && o[2] == 129 && o[3] == 16)
        || (o[0] == 100 && o[1] == 100 && o[2] == 100 && o[3] == 200)
}

/// AWS IPv6 instance-metadata endpoint `fd00:ec2::254`, blocked under every policy.
pub const fn is_cloud_metadata_v6(v6: Ipv6Addr) -> bool {
    let s = v6.segments();
    s[0] == 0xFD00
        && s[1] == 0x0EC2
        && s[2] == 0
        && s[3] == 0
        && s[4] == 0
        && s[5] == 0
        && s[6] == 0
        && s[7] == 0x0254
}

/// Why `ip` is refused under `policy`, worded for the operator, or `None` if it is allowed.
/// Names the flag that would allow it, or says that no flag does.
pub fn blocked_reason(ip: IpAddr, policy: IpPolicy) -> Option<&'static str> {
    if is_safe_ip(ip, policy) {
        return None;
    }
    let v4 = match ip {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    };
    let is_loopback = match (v4, ip) {
        (Some(v4), _) => v4.is_loopback(),
        (None, IpAddr::V6(v6)) => v6.is_loopback(),
        (None, IpAddr::V4(_)) => false,
    };
    let is_metadata_or_link_local = match (v4, ip) {
        (Some(v4), _) => v4.is_link_local() || is_cloud_metadata_v4(v4),
        (None, IpAddr::V6(v6)) => v6.is_unicast_link_local() || is_cloud_metadata_v6(v6),
        (None, IpAddr::V4(_)) => false,
    };
    if is_metadata_or_link_local {
        return Some("link-local or cloud metadata endpoint; never scanned");
    }
    if is_loopback {
        return Some("loopback; pass --allow-loopback to scan services on this host");
    }
    if is_safe_ip(ip, IpPolicy::AllowEnterprisePrivate) {
        return Some(
            "private, CGNAT, ULA or lab range; pass --allow-private for RFC1918/CGNAT/ULA",
        );
    }
    Some("reserved, multicast or IPv4-embedding transition range; never scanned")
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

    if (v4.is_loopback() && policy != IpPolicy::AllowEnterprisePrivateAndLoopback)
        || v4.is_link_local() // Blocks 169.254.169.254 cloud IMDS in ALL policies
        || is_cloud_metadata_v4(v4) // Azure / Alibaba metadata in ALL policies
        || v4.is_broadcast()
        || is_this_net
        || is_ietf_protocol
        || is_multicast_or_reserved
    {
        return false;
    }

    match policy {
        IpPolicy::PublicOnly => {
            !v4.is_private() && !is_cgnat && !v4.is_documentation() && !is_benchmark
        }
        IpPolicy::AllowEnterprisePrivate | IpPolicy::AllowEnterprisePrivateAndLoopback => true,
    }
}

pub fn is_safe_v6(v6: Ipv6Addr, policy: IpPolicy) -> bool {
    let seg = v6.segments();
    // Parenthesized bitwise mask (fixes v1 operator precedence bug where `!seg[0] & 0xFE00 == 0xFC00` blocked public IPv6)
    let is_ula = (seg[0] & 0xFE00) == 0xFC00; // fc00::/7 (RFC 4193)
    let is_multicast = (seg[0] & 0xFF00) == 0xFF00; // ff00::/8
    let is_doc_or_lab =
        (seg[0] == 0x2001 && seg[1] == 0x0DB8) || (seg[0] == 0x3FFF && (seg[1] & 0xF000) == 0); // 2001:db8::/32 (RFC 3849) & 3fff::/20 (RFC 9637)
    let is_6to4 = seg[0] == 0x2002; // 2002::/16 (embeds arbitrary IPv4)
    let is_teredo = seg[0] == 0x2001 && seg[1] == 0x0000; // 2001::/32 (embeds arbitrary IPv4)
    let is_nat64 = seg[0] == 0x0064 && seg[1] == 0xFF9B; // 64:ff9b::/96 & 64:ff9b:1::/48 (embeds IPv4)
    let is_discard = seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0; // 100::/64

    if (v6.is_loopback() && policy != IpPolicy::AllowEnterprisePrivateAndLoopback)
        || is_cloud_metadata_v6(v6) // AWS IPv6 IMDS in ALL policies
        || v6.is_unspecified()
        || v6.is_unicast_link_local()
        || is_multicast
        || is_6to4
        || is_teredo
        || is_nat64
        || is_discard
    {
        return false;
    }

    match policy {
        IpPolicy::PublicOnly => !is_ula && !is_doc_or_lab,
        IpPolicy::AllowEnterprisePrivate | IpPolicy::AllowEnterprisePrivateAndLoopback => true,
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

        // RFC 9637 (3fff::/20: 3fff:0000:: .. 3fff:0fff::) & RFC 3849 (2001:db8::/32) blocked in PublicOnly, allowed in --allow-private labs
        let rfc9637_lab: IpAddr = "3fff:0abc::2".parse().unwrap();
        let rfc3849_lab: IpAddr = "2001:db8:1::10".parse().unwrap();
        assert!(!is_safe_ip(rfc9637_lab, IpPolicy::PublicOnly));
        assert!(is_safe_ip(rfc9637_lab, IpPolicy::AllowEnterprisePrivate));
        assert!(!is_safe_ip(rfc3849_lab, IpPolicy::PublicOnly));
        assert!(is_safe_ip(rfc3849_lab, IpPolicy::AllowEnterprisePrivate));

        // IMDS & loopback blocked even when AllowEnterprisePrivate is active
        assert!(!is_safe_ip(mapped_imds, IpPolicy::PublicOnly));
        assert!(!is_safe_ip(mapped_imds, IpPolicy::AllowEnterprisePrivate));
        assert!(!is_safe_ip(
            mapped_loopback,
            IpPolicy::AllowEnterprisePrivate
        ));
    }

    const ALL_POLICIES: [IpPolicy; 3] = [
        IpPolicy::PublicOnly,
        IpPolicy::AllowEnterprisePrivate,
        IpPolicy::AllowEnterprisePrivateAndLoopback,
    ];

    #[test]
    fn cloud_metadata_endpoints_blocked_under_every_policy() {
        for ip in [
            "169.254.169.254",
            "168.63.129.16",
            "100.100.100.200",
            "fd00:ec2::254",
            "::ffff:168.63.129.16",
            "::ffff:100.100.100.200",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            for policy in ALL_POLICIES {
                assert!(!is_safe_ip(ip, policy), "{ip} allowed under {policy:?}");
                assert_eq!(
                    blocked_reason(ip, policy),
                    Some("link-local or cloud metadata endpoint; never scanned")
                );
            }
        }
        // Neighbours of the metadata addresses are not caught by accident.
        assert!(is_safe_ip(
            "168.63.129.17".parse().unwrap(),
            IpPolicy::PublicOnly
        ));
        assert!(is_safe_ip(
            "100.100.100.201".parse().unwrap(),
            IpPolicy::AllowEnterprisePrivate
        ));
        assert!(is_safe_ip(
            "fd00:ec2::253".parse().unwrap(),
            IpPolicy::AllowEnterprisePrivate
        ));
    }

    #[test]
    fn loopback_needs_allow_loopback_and_messages_name_the_right_flag() {
        for ip in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(!is_safe_ip(ip, IpPolicy::PublicOnly));
            assert!(!is_safe_ip(ip, IpPolicy::AllowEnterprisePrivate));
            assert!(is_safe_ip(ip, IpPolicy::AllowEnterprisePrivateAndLoopback));
            // Even with --allow-private set, the hint is --allow-loopback, not --allow-private.
            let reason = blocked_reason(ip, IpPolicy::AllowEnterprisePrivate).unwrap();
            assert!(reason.contains("--allow-loopback"), "{reason}");
            assert!(!reason.contains("--allow-private"), "{reason}");
        }
        let private: IpAddr = "10.1.2.3".parse().unwrap();
        assert!(blocked_reason(private, IpPolicy::PublicOnly)
            .unwrap()
            .contains("--allow-private"));
        assert_eq!(
            blocked_reason(private, IpPolicy::AllowEnterprisePrivate),
            None
        );
        let multicast: IpAddr = "239.1.1.1".parse().unwrap();
        assert!(
            blocked_reason(multicast, IpPolicy::AllowEnterprisePrivateAndLoopback)
                .unwrap()
                .contains("never scanned")
        );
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
        // Loopback is blocked under every policy except the explicit `--allow-loopback` one
        // (covered with link-local/metadata by `prove_metadata_and_link_local_blocked_under_every_policy`).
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
        let is_v6_ula_or_lab = (s0 & 0xFE00) == 0xFC00
            || (s0 == 0x2001 && s1 == 0x0DB8)
            || (s0 == 0x3FFF && (s1 & 0xF000) == 0);
        if is_v6_ula_or_lab {
            assert!(!is_safe_ip(IpAddr::V6(v6), IpPolicy::PublicOnly));
        }
        // Verify genuine global unicast 2606:4700::1 is permitted
        let global_v6 = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);
        assert!(is_safe_ip(IpAddr::V6(global_v6), IpPolicy::PublicOnly));
    }

    #[kani::proof]
    fn prove_metadata_and_link_local_blocked_under_every_policy() {
        let a: u8 = kani::any();
        let b: u8 = kani::any();
        let c: u8 = kani::any();
        let d: u8 = kani::any();
        let sel: u8 = kani::any();
        let policy = match sel % 3 {
            0 => IpPolicy::PublicOnly,
            1 => IpPolicy::AllowEnterprisePrivate,
            _ => IpPolicy::AllowEnterprisePrivateAndLoopback,
        };

        let v4 = Ipv4Addr::new(a, b, c, d);
        let is_metadata_or_link_local = (a == 169 && b == 254)
            || (a == 168 && b == 63 && c == 129 && d == 16)
            || (a == 100 && b == 100 && c == 100 && d == 200);
        if is_metadata_or_link_local || a == 0 || a >= 224 {
            assert!(!is_safe_ip(IpAddr::V4(v4), policy));
            assert!(!is_safe_ip(IpAddr::V6(v4.to_ipv6_mapped()), policy));
        }

        let aws_v6 = Ipv6Addr::new(0xFD00, 0x0EC2, 0, 0, 0, 0, 0, 0x0254);
        assert!(!is_safe_ip(IpAddr::V6(aws_v6), policy));

        // Loopback is reachable only under the explicit `--allow-loopback` policy.
        if a == 127 && policy != IpPolicy::AllowEnterprisePrivateAndLoopback {
            assert!(!is_safe_ip(IpAddr::V4(v4), policy));
        }
    }
}
