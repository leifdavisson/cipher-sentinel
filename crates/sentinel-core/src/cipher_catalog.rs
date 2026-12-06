// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

use serde::{Deserialize, Serialize};

/// Classification of a TLS cipher suite's cryptographic posture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CipherPosture {
    /// Modern AEAD + Forward Secrecy (TLS 1.3 or TLS 1.2 ECDHE + AES-GCM/ChaCha20).
    StrongForwardSecret,
    /// Forward-secret key exchange, but legacy CBC/SHA-1 MAC mode.
    WeakLegacyCbc,
    /// Static-RSA key transport (`TLS_RSA_WITH_*`): zero Forward Secrecy; recorded sessions
    /// are retroactively decryptable if the certificate's RSA key is ever factored or leaked.
    StaticRsaNoPfs,
    /// Critically broken cipher (`NULL`, `EXPORT`, `RC4`, `3DES`, `ANON`).
    BrokenCritical,
    /// Uncataloged IANA codepoint.
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CipherInfo {
    pub code: u16,
    pub iana_name: String,
    pub posture: CipherPosture,
}

/// Looks up IANA cipher suite metadata and Forward-Secrecy / static-RSA posture.
pub fn lookup_cipher(code: u16) -> CipherInfo {
    let (name, posture) = match code {
        // TLS 1.3 (RFC 8446)
        0x1301 => ("TLS_AES_128_GCM_SHA256", CipherPosture::StrongForwardSecret),
        0x1302 => ("TLS_AES_256_GCM_SHA384", CipherPosture::StrongForwardSecret),
        0x1303 => (
            "TLS_CHACHA20_POLY1305_SHA256",
            CipherPosture::StrongForwardSecret,
        ),
        0x1304 => ("TLS_AES_128_CCM_SHA256", CipherPosture::StrongForwardSecret),
        0x1305 => ("TLS_AES_128_CCM_8_SHA256", CipherPosture::WeakLegacyCbc),

        // TLS 1.2 ECDHE AEAD (Forward Secret)
        0xC02B => (
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            CipherPosture::StrongForwardSecret,
        ),
        0xC02C => (
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            CipherPosture::StrongForwardSecret,
        ),
        0xC02F => (
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            CipherPosture::StrongForwardSecret,
        ),
        0xC030 => (
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            CipherPosture::StrongForwardSecret,
        ),
        0xCCA8 => (
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            CipherPosture::StrongForwardSecret,
        ),
        0xCCA9 => (
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            CipherPosture::StrongForwardSecret,
        ),

        // TLS 1.2 DHE AEAD
        0x009E => (
            "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
            CipherPosture::StrongForwardSecret,
        ),
        0x009F => (
            "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
            CipherPosture::StrongForwardSecret,
        ),

        // TLS 1.2 ECDHE / DHE CBC (Legacy MAC)
        0xC013 => (
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
            CipherPosture::WeakLegacyCbc,
        ),
        0xC014 => (
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
            CipherPosture::WeakLegacyCbc,
        ),
        0xC009 => (
            "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
            CipherPosture::WeakLegacyCbc,
        ),
        0xC00A => (
            "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
            CipherPosture::WeakLegacyCbc,
        ),
        0xC027 => (
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
            CipherPosture::WeakLegacyCbc,
        ),
        0xC028 => (
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
            CipherPosture::WeakLegacyCbc,
        ),
        0x0033 => (
            "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
            CipherPosture::WeakLegacyCbc,
        ),
        0x0039 => (
            "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
            CipherPosture::WeakLegacyCbc,
        ),

        // Static-RSA Key Transport (NO Forward Secrecy — Harvest-Now-Decrypt-Later vulnerable!)
        0x002F => (
            "TLS_RSA_WITH_AES_128_CBC_SHA",
            CipherPosture::StaticRsaNoPfs,
        ),
        0x0035 => (
            "TLS_RSA_WITH_AES_256_CBC_SHA",
            CipherPosture::StaticRsaNoPfs,
        ),
        0x003C => (
            "TLS_RSA_WITH_AES_128_CBC_SHA256",
            CipherPosture::StaticRsaNoPfs,
        ),
        0x003D => (
            "TLS_RSA_WITH_AES_256_CBC_SHA256",
            CipherPosture::StaticRsaNoPfs,
        ),
        0x009C => (
            "TLS_RSA_WITH_AES_128_GCM_SHA256",
            CipherPosture::StaticRsaNoPfs,
        ),
        0x009D => (
            "TLS_RSA_WITH_AES_256_GCM_SHA384",
            CipherPosture::StaticRsaNoPfs,
        ),

        // Broken / Critical Legacy Ciphers (3DES, RC4, NULL, EXPORT)
        0x000A => (
            "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
            CipherPosture::BrokenCritical,
        ),
        0xC012 => (
            "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
            CipherPosture::BrokenCritical,
        ),
        0x0016 => (
            "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
            CipherPosture::BrokenCritical,
        ),
        0x0004 => ("TLS_RSA_WITH_RC4_128_MD5", CipherPosture::BrokenCritical),
        0x0005 => ("TLS_RSA_WITH_RC4_128_SHA", CipherPosture::BrokenCritical),
        0xC011 => (
            "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
            CipherPosture::BrokenCritical,
        ),
        0x0001 => ("TLS_RSA_WITH_NULL_MD5", CipherPosture::BrokenCritical),
        0x0002 => ("TLS_RSA_WITH_NULL_SHA", CipherPosture::BrokenCritical),
        0x0003 => (
            "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
            CipherPosture::BrokenCritical,
        ),
        0x0008 => (
            "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
            CipherPosture::BrokenCritical,
        ),

        _ => ("TLS_UNKNOWN_CIPHER", CipherPosture::Unknown),
    };
    CipherInfo {
        code,
        iana_name: name.to_string(),
        posture,
    }
}

pub fn format_tls_version(ver: u16) -> &'static str {
    match ver {
        0x0304 => "TLS 1.3",
        0x0303 => "TLS 1.2",
        0x0302 => "TLS 1.1",
        0x0301 => "TLS 1.0",
        0x0300 => "SSL 3.0",
        _ => "Unknown TLS Version",
    }
}

pub fn format_named_group(group: u16) -> &'static str {
    match group {
        0x11EC => "X25519MLKEM768",
        0x11EB => "SecP256r1MLKEM768",
        0x11ED => "SecP384r1MLKEM1024",
        0x6399 => "X25519Kyber768Draft00",
        0x001D => "X25519",
        0x001E => "X448",
        0x0017 => "secp256r1",
        0x0018 => "secp384r1",
        0x0019 => "secp521r1",
        0x0015 => "secp224r1",
        0x0013 => "secp192r1",
        0x0100 => "ffdhe2048",
        0x0101 => "ffdhe3072",
        0x0102 => "ffdhe4096",
        _ => "UnknownGroup",
    }
}

/// Bounded cipher probe group executed in `--mode extensive` (`<= MAX_EXTENSIVE_PROBES` total).
#[derive(Debug, Clone)]
pub struct ExtensiveProbeGroup {
    pub label: &'static str,
    pub client_version: u16,
    pub supported_versions: &'static [u16],
    pub ciphers: &'static [u16],
}

/// Ordered catalog of weak protocol & cipher sweeps for `--mode extensive` (9 bounded probes, strictly <= 12).
pub const EXTENSIVE_PROBE_CATALOG: &[ExtensiveProbeGroup] = &[
    ExtensiveProbeGroup {
        label: "TLS 1.2 Static-RSA Key Transport (No Forward Secrecy)",
        client_version: 0x0303,
        supported_versions: &[0x0303],
        ciphers: &[0x009C, 0x009D, 0x002F, 0x0035, 0x003C, 0x003D],
    },
    ExtensiveProbeGroup {
        label: "3DES / Sweet32 Legacy Block Ciphers",
        client_version: 0x0303,
        supported_versions: &[0x0303, 0x0302, 0x0301],
        ciphers: &[0x000A, 0xC012, 0x0016],
    },
    ExtensiveProbeGroup {
        label: "RC4 Stream Ciphers (RFC 7465 Prohibited)",
        client_version: 0x0303,
        supported_versions: &[0x0303, 0x0302, 0x0301],
        ciphers: &[0x0004, 0x0005, 0xC011],
    },
    ExtensiveProbeGroup {
        label: "NULL & EXPORT Ciphers (FREAK / Unencrypted)",
        client_version: 0x0303,
        supported_versions: &[0x0303, 0x0302, 0x0301, 0x0300],
        ciphers: &[0x0001, 0x0002, 0x0003, 0x0008],
    },
    ExtensiveProbeGroup {
        label: "Deprecated TLS 1.1 Protocol Acceptance",
        client_version: 0x0302,
        supported_versions: &[],
        ciphers: &[0xC013, 0xC014, 0xC009, 0xC00A, 0x002F, 0x0035],
    },
    ExtensiveProbeGroup {
        label: "Deprecated TLS 1.0 Protocol Acceptance",
        client_version: 0x0301,
        supported_versions: &[],
        ciphers: &[0xC013, 0xC014, 0xC009, 0xC00A, 0x002F, 0x0035],
    },
    ExtensiveProbeGroup {
        label: "Broken SSL 3.0 (POODLE) Protocol Acceptance",
        client_version: 0x0300,
        supported_versions: &[],
        ciphers: &[0x002F, 0x0035, 0x000A, 0x0005],
    },
    ExtensiveProbeGroup {
        label: "TLS 1.2 Weak CBC-Mode Ciphers",
        client_version: 0x0303,
        supported_versions: &[0x0303],
        ciphers: &[
            0xC013, 0xC014, 0xC009, 0xC00A, 0xC027, 0xC028, 0x0033, 0x0039,
        ],
    },
    ExtensiveProbeGroup {
        label: "TLS 1.2 Ephemeral FFDHE Key Exchange (Logjam / Prime Size Check)",
        client_version: 0x0303,
        supported_versions: &[0x0303],
        ciphers: &[0x009E, 0x009F, 0x0033, 0x0039],
    },
];
