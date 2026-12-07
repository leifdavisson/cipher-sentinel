// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

use rand::RngCore;
use sentinel_verified::tls_wire::{
    build_client_hello_record, client_hello_handshake_slice, parse_certificate_message_der_list,
    parse_server_hello_body, parse_tls12_server_key_exchange, split_handshake_messages,
    ClientHelloSpec, KeyShareOffer, ParsedTls12ServerKeyExchange, TlsRecord, WireError,
    GROUP_MLKEM1024, GROUP_MLKEM512, GROUP_MLKEM768, GROUP_SECP256R1, GROUP_SECP256R1_MLKEM768,
    GROUP_SECP384R1, GROUP_SECP384R1_MLKEM1024, GROUP_X25519, GROUP_X25519_MLKEM768, SIG_MLDSA44,
    SIG_MLDSA65, SIG_MLDSA87, SIG_SLHDSA_SHA2_128F, SIG_SLHDSA_SHA2_128S, SIG_SLHDSA_SHA2_192F,
    SIG_SLHDSA_SHA2_192S, SIG_SLHDSA_SHA2_256F, SIG_SLHDSA_SHA2_256S, SIG_SLHDSA_SHAKE_128F,
    SIG_SLHDSA_SHAKE_128S, SIG_SLHDSA_SHAKE_192F, SIG_SLHDSA_SHAKE_192S, SIG_SLHDSA_SHAKE_256F,
    SIG_SLHDSA_SHAKE_256S,
};
use serde::{Deserialize, Serialize};

use crate::cert_inspector::{inspect_der_certificate_in_chain, PublicKeyInventory};
use crate::cipher_catalog::{
    describe_named_group, format_named_group, format_tls_version, is_pqc_kex_group, lookup_cipher,
    CipherInfo, ExtensiveProbeGroup, PqcKexMode,
};
use crate::tls13_decrypt::{
    try_decrypt_tls13_certificates_with_transcript, EphemeralClientKeys, Tls13CertOutcome,
    Tls13Transcript,
};

/// Status of X.509 certificate chain collection during a TLS probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CertCollectionStatus {
    /// Complete certificate chain extracted and parsed.
    Complete,
    /// Certificate message was truncated by a bounded byte or read-deadline limit before completion.
    Incomplete { reason: String },
    /// TLS 1.3 ServerHello succeeded, but certificate extraction hit an unimplemented extension stub.
    StubPending { reason: String },
    /// Server did not present a Certificate message (e.g., anonymous cipher or pre-cert alert).
    NotPresented,
}

/// Result of a single Sans-I/O TLS handshake probe.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsProbeSummary {
    pub probe_label: String,
    pub negotiated_version_code: u16,
    pub negotiated_version: String,
    pub cipher: CipherInfo,
    pub negotiated_group: Option<String>,
    pub negotiated_group_code: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dhe_prime_bits: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sni: Option<String>,
    /// Backwards-compatible JSON flag: `true` whenever the negotiated key-exchange group is
    /// quantum-resistant (either an RFC 10024 PQ/T hybrid combiner *or* standalone FIPS 203
    /// ML-KEM). Kept as `is_pqc_hybrid_kex` for wire compatibility with `v0.1.0` JSON consumers;
    /// prefer [`Self::pqc_kex_mode`] (or [`Self::is_pqc_ready`]) in new Rust code.
    pub is_pqc_hybrid_kex: bool,
    #[serde(default)]
    pub pqc_kex_mode: PqcKexMode,
    pub cert_status: CertCollectionStatus,
    pub certificates: Vec<PublicKeyInventory>,
    pub tls13_cert_stub_note: Option<String>,
}

impl TlsProbeSummary {
    /// Returns `true` when the probe negotiated any post-quantum key exchange (hybrid PQ/T or
    /// standalone ML-KEM).
    pub fn is_pqc_ready(&self) -> bool {
        self.pqc_kex_mode != PqcKexMode::None || self.is_pqc_hybrid_kex
    }
}

/// Prepared outbound `ClientHello` plus retained ephemeral secrets for processing the server's reply.
pub struct PreparedTlsProbe {
    pub label: String,
    pub client_hello_record: Vec<u8>,
    pub expected_sni: Option<String>,
    random: [u8; 32],
    session_id: [u8; 32],
    ephemeral_keys: Option<EphemeralClientKeys>,
}

#[derive(Debug, thiserror::Error)]
pub enum TlsProberError {
    #[error("wire framing error: {0:?}")]
    Wire(WireError),
    #[error("server responded with TLS Alert (level={0}, description={1})")]
    ServerAlert(u8, u8),
    #[error("no ServerHello received in server response")]
    MissingServerHello,
}

const DEFAULT_DUAL_CIPHERS: &[u16] = &[
    // TLS 1.3
    0x1301, 0x1302, 0x1303, // TLS 1.2 ECDHE AEAD
    0xC02B, 0xC02C, 0xC02F, 0xC030, 0xCCA8, 0xCCA9,
    // TLS 1.2 CBC, Ephemeral FFDHE & Static-RSA fallback so legacy DHE-only or RSA-1024 appliances complete ServerHello+Cert
    0xC013, 0xC014, 0x009E, 0x009F, 0x0033, 0x0039, 0x009C, 0x009D, 0x002F, 0x0035, 0x000A,
];

/// Classical signature schemes offered on TLS ≤ 1.2 probes (`audit` and `extensive` sweeps).
const TLS12_SIG_ALGS: &[u16] = &[
    0x0403, // ecdsa_secp256r1_sha256
    0x0503, // ecdsa_secp384r1_sha384
    0x0603, // ecdsa_secp521r1_sha512
    0x0807, // ed25519
    0x0808, // ed448
    0x0804, // rsa_pss_rsae_sha256
    0x0805, // rsa_pss_rsae_sha384
    0x0806, // rsa_pss_rsae_sha512
    0x0401, // rsa_pkcs1_sha256
    0x0201, // rsa_pkcs1_sha1
];

/// Signature schemes offered on the primary dual TLS 1.3/1.2 probe (shared across `ClientHello1`
/// and `ClientHello2` per RFC 8446 §4.1.2), adding FIPS 204 ML-DSA (`draft-ietf-tls-mldsa`) and
/// FIPS 205 SLH-DSA (`draft-reddy-tls-slhdsa`) so PQC-only TLS 1.3 servers complete the handshake.
const PRIMARY_TLS13_SIG_ALGS: &[u16] = &[
    0x0403, // ecdsa_secp256r1_sha256
    0x0503, // ecdsa_secp384r1_sha384
    0x0603, // ecdsa_secp521r1_sha512
    0x0807, // ed25519
    0x0808, // ed448
    0x0804, // rsa_pss_rsae_sha256
    0x0805, // rsa_pss_rsae_sha384
    0x0806, // rsa_pss_rsae_sha512
    0x0401, // rsa_pkcs1_sha256
    0x0201, // rsa_pkcs1_sha1
    SIG_MLDSA65,
    SIG_MLDSA44,
    SIG_MLDSA87,
    SIG_SLHDSA_SHA2_128S,
    SIG_SLHDSA_SHA2_128F,
    SIG_SLHDSA_SHA2_192S,
    SIG_SLHDSA_SHA2_192F,
    SIG_SLHDSA_SHA2_256S,
    SIG_SLHDSA_SHA2_256F,
    SIG_SLHDSA_SHAKE_128S,
    SIG_SLHDSA_SHAKE_128F,
    SIG_SLHDSA_SHAKE_192S,
    SIG_SLHDSA_SHAKE_192F,
    SIG_SLHDSA_SHAKE_256S,
    SIG_SLHDSA_SHAKE_256F,
];

/// Supported groups advertised identically in `ClientHello1` and `ClientHello2` (RFC 8446 §4.1.2).
/// `ClientHello1` sends key shares only for `X25519MLKEM768` and `X25519`; if a server requires
/// any other group in this list, it issues a single-connection `HelloRetryRequest` and receives
/// the corresponding key share in `ClientHello2` for full certificate chain decryption.
const PRIMARY_SUPPORTED_GROUPS: &[u16] = &[
    GROUP_X25519_MLKEM768,
    GROUP_SECP256R1_MLKEM768,
    GROUP_SECP384R1_MLKEM1024,
    GROUP_MLKEM768,
    GROUP_MLKEM1024,
    GROUP_MLKEM512,
    GROUP_X25519,
    GROUP_SECP256R1,
    GROUP_SECP384R1,
];

impl PreparedTlsProbe {
    /// Builds the primary dual-version (`TLS 1.3` + `TLS 1.2`) PQC-capable `ClientHello` used in `fast` and `audit` modes.
    pub fn new_primary_pqc_probe(sni: Option<&str>) -> Result<Self, TlsProberError> {
        let keys = EphemeralClientKeys::generate();
        let mut random = [0u8; 32];
        let mut session_id = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut random);
        rand::rngs::OsRng.fill_bytes(&mut session_id);

        let key_shares = [
            KeyShareOffer {
                group: GROUP_X25519_MLKEM768,
                key_exchange: &keys.x25519_mlkem768_share,
            },
            KeyShareOffer {
                group: GROUP_X25519,
                key_exchange: &keys.x25519_public,
            },
        ];

        let spec = ClientHelloSpec {
            record_legacy_version: 0x0301,
            client_version: 0x0303,
            random,
            session_id: &session_id,
            cipher_suites: DEFAULT_DUAL_CIPHERS,
            sni,
            supported_versions: &[0x0304, 0x0303, 0x0302, 0x0301],
            supported_groups: PRIMARY_SUPPORTED_GROUPS,
            signature_algorithms: PRIMARY_TLS13_SIG_ALGS,
            key_shares: &key_shares,
            cookie: None,
        };

        let client_hello_record = build_client_hello_record(&spec).map_err(TlsProberError::Wire)?;

        Ok(Self {
            label: "Primary TLS 1.3 (X25519MLKEM768) + TLS 1.2 Probe".to_string(),
            client_hello_record,
            expected_sni: sni.map(String::from),
            random,
            session_id,
            ephemeral_keys: Some(keys),
        })
    }

    /// Builds a cipher-specific probe for `--mode audit` (static-RSA check) or `--mode extensive`.
    pub fn new_cipher_group_probe(
        group: &ExtensiveProbeGroup,
        sni: Option<&str>,
    ) -> Result<Self, TlsProberError> {
        let mut random = [0u8; 32];
        let mut session_id = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut random);
        rand::rngs::OsRng.fill_bytes(&mut session_id);

        let record_ver = if group.client_version == 0x0300 {
            0x0300
        } else {
            0x0301
        };

        let groups: &[u16] = if group.client_version >= 0x0301 {
            &[GROUP_X25519, GROUP_SECP256R1, GROUP_SECP384R1]
        } else {
            &[]
        };
        let sigs: &[u16] = if group.client_version == 0x0303 {
            TLS12_SIG_ALGS
        } else {
            &[]
        };

        let spec = ClientHelloSpec {
            record_legacy_version: record_ver,
            client_version: group.client_version,
            random,
            session_id: &session_id,
            cipher_suites: group.ciphers,
            sni: if group.client_version >= 0x0301 {
                sni
            } else {
                None
            },
            supported_versions: group.supported_versions,
            supported_groups: groups,
            signature_algorithms: sigs,
            key_shares: &[],
            cookie: None,
        };

        let client_hello_record = build_client_hello_record(&spec).map_err(TlsProberError::Wire)?;

        Ok(Self {
            label: group.label.to_string(),
            client_hello_record,
            expected_sni: if group.client_version >= 0x0301 {
                sni.map(String::from)
            } else {
                None
            },
            random,
            session_id,
            ephemeral_keys: None,
        })
    }

    /// Pure Sans-I/O check: if the server's first `ServerHello` in `records` is an RFC 8446 §4.1.4
    /// `HelloRetryRequest` requesting a supported key-share group, builds an RFC 8446 §4.1.2-compliant
    /// `ClientHello2` record carrying identical `supported_groups`/`signature_algorithms`, echoing
    /// `session_id` and any `cookie` (`0x002C`), and attaching the requested group's `key_share`.
    pub fn build_hrr_client_hello2(&self, records: &[TlsRecord]) -> Option<Vec<u8>> {
        let keys = self.ephemeral_keys.as_ref()?;
        let mut cleartext = Vec::new();
        for rec in records {
            if rec.content_type == 0x16 {
                cleartext.extend_from_slice(&rec.payload);
            }
        }
        let msgs = split_handshake_messages(&cleartext).ok()?;
        let (_, sh_body, _) = msgs.iter().find(|(t, _, _)| *t == 0x02).copied()?;
        let sh = parse_server_hello_body(sh_body).ok()?;
        if !sh.is_hello_retry_request || sh.negotiated_version != 0x0304 {
            return None;
        }
        let selected_group = sh.key_share_group?;
        let share_vec = keys.client_key_share_for_group(selected_group)?;

        let key_shares = [KeyShareOffer {
            group: selected_group,
            key_exchange: &share_vec,
        }];
        let spec = ClientHelloSpec {
            record_legacy_version: 0x0303,
            client_version: 0x0303,
            random: self.random,
            session_id: &self.session_id,
            cipher_suites: DEFAULT_DUAL_CIPHERS,
            sni: self.expected_sni.as_deref(),
            supported_versions: &[0x0304, 0x0303, 0x0302, 0x0301],
            // RFC 8446 §4.1.2: ClientHello2 repeats ClientHello1 except key_share (and cookie).
            supported_groups: PRIMARY_SUPPORTED_GROUPS,
            signature_algorithms: PRIMARY_TLS13_SIG_ALGS,
            key_shares: &key_shares,
            cookie: sh.hrr_cookie.as_deref(),
        };
        build_client_hello_record(&spec).ok()
    }

    /// Pure Sans-I/O check indicating whether `records` already contain a complete target handshake
    /// frame (`Alert`, TLS <= 1.2 `Certificate`/`ServerHelloDone`, or TLS 1.3 decrypted `Certificate`/stub),
    /// replacing the v0.1.0-alpha.1 fixed 3-record cutoff.
    pub fn is_handshake_target_complete(&self, records: &[TlsRecord]) -> bool {
        self.is_handshake_target_complete_with_hrr(records, None)
    }

    /// Variant of [`PreparedTlsProbe::is_handshake_target_complete`] accounting for an active
    /// single-connection `HelloRetryRequest` `ClientHello2` exchange.
    pub fn is_handshake_target_complete_with_hrr(
        &self,
        records: &[TlsRecord],
        ch2_record: Option<&[u8]>,
    ) -> bool {
        if records.iter().any(|r| r.content_type == 0x15) {
            return true;
        }
        let Ok(summary) = self.parse_server_records_with_hrr(records, ch2_record, None) else {
            return false;
        };
        if matches!(summary.cert_status, CertCollectionStatus::Incomplete { .. }) {
            return false;
        }
        // On TLS <= 1.2 ECDHE/DHE suites, keep reading until ServerKeyExchange (12) or ServerHelloDone (14)
        // arrives so `negotiated_group` / `dhe_prime_bits` are captured alongside `Certificate` (11).
        if summary.negotiated_version_code < 0x0304 && summary.cipher.kex.tls12_ske_alg().is_some()
        {
            let mut cleartext = Vec::new();
            for rec in records {
                if rec.content_type == 0x16 {
                    cleartext.extend_from_slice(&rec.payload);
                }
            }
            if let Ok(msgs) = split_handshake_messages(&cleartext) {
                return msgs.iter().any(|(t, _, _)| *t == 12 || *t == 14);
            }
        }
        true
    }

    pub fn parse_server_records(
        &self,
        records: &[TlsRecord],
    ) -> Result<TlsProbeSummary, TlsProberError> {
        self.parse_server_records_with_hrr(records, None, None)
    }

    /// Parses deframed server `TlsRecord`s into a `TlsProbeSummary`, propagating explicit
    /// truncation context if the transport hit a byte or deadline bound before `Certificate` finished.
    pub fn parse_server_records_with_truncation(
        &self,
        records: &[TlsRecord],
        transport_truncation: Option<&str>,
    ) -> Result<TlsProbeSummary, TlsProberError> {
        self.parse_server_records_with_hrr(records, None, transport_truncation)
    }

    /// Parses deframed server `TlsRecord`s into a `TlsProbeSummary`, supporting both direct 1-RTT
    /// handshakes and single-connection RFC 8446 §4.1.4 `HelloRetryRequest` retries when `ch2_record` is supplied.
    pub fn parse_server_records_with_hrr(
        &self,
        records: &[TlsRecord],
        ch2_record: Option<&[u8]>,
        transport_truncation: Option<&str>,
    ) -> Result<TlsProbeSummary, TlsProberError> {
        let mut cleartext_hs_bytes = Vec::new();
        let mut post_sh_records = Vec::new();
        let mut sh_count = 0usize;
        let mut post_hrr_cleartext_alert: Option<(u8, u8)> = None;

        for rec in records {
            match rec.content_type {
                0x15 => {
                    if rec.payload.len() >= 2 {
                        if sh_count == 0 {
                            return Err(TlsProberError::ServerAlert(
                                rec.payload[0],
                                rec.payload[1],
                            ));
                        } else if sh_count == 1 && ch2_record.is_some() {
                            post_hrr_cleartext_alert = Some((rec.payload[0], rec.payload[1]));
                        }
                    }
                }
                0x16 => {
                    cleartext_hs_bytes.extend_from_slice(&rec.payload);
                    let msgs = split_handshake_messages(&cleartext_hs_bytes)
                        .map_err(TlsProberError::Wire)?;
                    sh_count = msgs.iter().filter(|(t, _, _)| *t == 0x02).count();
                }
                0x14 | 0x17 if sh_count >= 1 => {
                    post_sh_records.push(rec.clone());
                }
                _ => {}
            }
        }

        let hs_msgs =
            split_handshake_messages(&cleartext_hs_bytes).map_err(TlsProberError::Wire)?;
        let sh_frames: Vec<_> = hs_msgs
            .iter()
            .filter(|(t, _, _)| *t == 0x02)
            .copied()
            .collect();
        let (_, first_sh_body, first_sh_full_hs) = sh_frames
            .first()
            .copied()
            .ok_or(TlsProberError::MissingServerHello)?;

        let first_sh = parse_server_hello_body(first_sh_body).map_err(TlsProberError::Wire)?;

        // Determine active ServerHello: if first_sh is an HRR AND we sent ClientHello2,
        // wait for ServerHello2 (`sh_frames[1]`) before attempting AEAD decryption!
        let (sh, active_sh_full_hs, hrr_first_hs) = if first_sh.is_hello_retry_request
            && ch2_record.is_some()
        {
            if let Some(&(_, sh2_body, sh2_full_hs)) = sh_frames.get(1) {
                let sh2 = parse_server_hello_body(sh2_body).map_err(TlsProberError::Wire)?;
                (sh2, sh2_full_hs, Some(first_sh_full_hs))
            } else if let Some((lvl, desc)) = post_hrr_cleartext_alert {
                return Err(TlsProberError::ServerAlert(lvl, desc));
            } else {
                let cipher = lookup_cipher(first_sh.cipher_suite);
                let negotiated_group = first_sh
                    .key_share_group
                    .map(format_named_group)
                    .map(String::from);
                let pqc_kex_mode = first_sh
                    .key_share_group
                    .map_or(PqcKexMode::None, |g| describe_named_group(g).pqc_mode);
                let base = "INCOMPLETE: awaiting ServerHello2 after HelloRetryRequest";
                let reason = match transport_truncation {
                    Some(lim) => format!("{base} ({lim})"),
                    None => base.to_string(),
                };
                return Ok(TlsProbeSummary {
                    probe_label: self.label.clone(),
                    negotiated_version_code: first_sh.negotiated_version,
                    negotiated_version: format_tls_version(first_sh.negotiated_version).to_string(),
                    cipher,
                    negotiated_group,
                    negotiated_group_code: first_sh.key_share_group,
                    dhe_prime_bits: None,
                    expected_sni: self.expected_sni.clone(),
                    is_pqc_hybrid_kex: first_sh.key_share_group.is_some_and(is_pqc_kex_group),
                    pqc_kex_mode,
                    cert_status: CertCollectionStatus::Incomplete {
                        reason: reason.clone(),
                    },
                    certificates: Vec::new(),
                    tls13_cert_stub_note: Some(reason),
                });
            }
        } else {
            (first_sh, first_sh_full_hs, None)
        };

        let cipher = lookup_cipher(sh.cipher_suite);
        let mut negotiated_group_code = sh.key_share_group;
        let mut negotiated_group = sh.key_share_group.map(format_named_group).map(String::from);
        let mut dhe_prime_bits = None;
        let is_pqc_hybrid_kex = sh.key_share_group.is_some_and(is_pqc_kex_group);
        let pqc_kex_mode = sh
            .key_share_group
            .map_or(PqcKexMode::None, |g| describe_named_group(g).pqc_mode);

        let mut certificates = Vec::new();
        let mut tls13_cert_stub_note = None;
        let cert_status: CertCollectionStatus;

        if sh.negotiated_version == 0x0304 {
            if sh.is_hello_retry_request {
                let reason = format!(
                    "Server issued HelloRetryRequest for unsupported group {:?}",
                    negotiated_group
                );
                tls13_cert_stub_note = Some(reason.clone());
                cert_status = CertCollectionStatus::StubPending { reason };
            } else if let (Some(keys), Some(grp)) = (&self.ephemeral_keys, sh.key_share_group) {
                match keys.compute_shared_secret(grp, &sh.key_share_bytes) {
                    Ok(shared_secret) => {
                        let ch1_hs = client_hello_handshake_slice(&self.client_hello_record)
                            .map_err(TlsProberError::Wire)?;
                        let transcript =
                            if let (Some(hrr_hs), Some(ch2_rec)) = (hrr_first_hs, ch2_record) {
                                let ch2_hs = client_hello_handshake_slice(ch2_rec)
                                    .map_err(TlsProberError::Wire)?;
                                Tls13Transcript::HelloRetry {
                                    client_hello1_hs: ch1_hs,
                                    hello_retry_request_hs: hrr_hs,
                                    client_hello2_hs: ch2_hs,
                                    server_hello2_hs: active_sh_full_hs,
                                }
                            } else {
                                Tls13Transcript::Direct {
                                    client_hello_hs: ch1_hs,
                                    server_hello_hs: active_sh_full_hs,
                                }
                            };
                        match try_decrypt_tls13_certificates_with_transcript(
                            sh.cipher_suite,
                            &shared_secret,
                            transcript,
                            &post_sh_records,
                        ) {
                            Tls13CertOutcome::Decrypted(certs) => {
                                certificates = certs;
                                cert_status = CertCollectionStatus::Complete;
                            }
                            Tls13CertOutcome::EmptyChain => {
                                cert_status = CertCollectionStatus::NotPresented;
                            }
                            Tls13CertOutcome::Incomplete { reason, .. } => {
                                let full_reason = match transport_truncation {
                                    Some(lim) => format!("{reason} ({lim})"),
                                    None => reason,
                                };
                                tls13_cert_stub_note = Some(full_reason.clone());
                                cert_status = CertCollectionStatus::Incomplete {
                                    reason: full_reason,
                                };
                            }
                            Tls13CertOutcome::StubPending { reason } => {
                                tls13_cert_stub_note = Some(reason.clone());
                                cert_status = CertCollectionStatus::StubPending { reason };
                            }
                        }
                    }
                    Err(reason) => {
                        tls13_cert_stub_note = Some(reason.clone());
                        cert_status = CertCollectionStatus::StubPending { reason };
                    }
                }
            } else {
                let reason = "TLS 1.3 negotiated without ephemeral key_share context".to_string();
                tls13_cert_stub_note = Some(reason.clone());
                cert_status = CertCollectionStatus::StubPending { reason };
            }
        } else {
            // TLS <= 1.2 path: Certificate (11) + optional ServerKeyExchange (12) are sent in cleartext
            if let (Some((_, ske_body, _)), Some(ske_alg)) = (
                hs_msgs.iter().find(|(t, _, _)| *t == 12),
                cipher.kex.tls12_ske_alg(),
            ) {
                match parse_tls12_server_key_exchange(ske_body, ske_alg) {
                    Ok(ParsedTls12ServerKeyExchange::Ecdhe { named_curve }) => {
                        negotiated_group_code = Some(named_curve);
                        negotiated_group = Some(format_named_group(named_curve).to_string());
                    }
                    Ok(ParsedTls12ServerKeyExchange::Dhe { prime_bits }) => {
                        dhe_prime_bits = Some(prime_bits);
                        negotiated_group = Some(format!("FFDHE-{prime_bits}"));
                    }
                    Err(_) => {}
                }
            }

            if let Some((_, cert_body, _)) = hs_msgs.iter().find(|(t, _, _)| *t == 11) {
                if let Ok(ders) = parse_certificate_message_der_list(cert_body, false) {
                    for (chain_idx, der) in ders.iter().enumerate() {
                        if let Ok(info) = inspect_der_certificate_in_chain(der, chain_idx) {
                            certificates.push(info);
                        }
                    }
                }
                cert_status = if certificates.is_empty() {
                    CertCollectionStatus::NotPresented
                } else {
                    CertCollectionStatus::Complete
                };
            } else if let Some(lim) = transport_truncation {
                let reason = format!(
                    "INCOMPLETE: TLS <= 1.2 Certificate message truncated before completion ({lim})"
                );
                tls13_cert_stub_note = Some(reason.clone());
                cert_status = CertCollectionStatus::Incomplete { reason };
            } else if hs_msgs.iter().any(|(t, _, _)| *t == 14) {
                cert_status = CertCollectionStatus::NotPresented;
            } else {
                cert_status = CertCollectionStatus::Incomplete {
                    reason:
                        "INCOMPLETE: Server closed stream before Certificate or ServerHelloDone"
                            .to_string(),
                };
            }
        }

        Ok(TlsProbeSummary {
            probe_label: self.label.clone(),
            negotiated_version_code: sh.negotiated_version,
            negotiated_version: format_tls_version(sh.negotiated_version).to_string(),
            cipher,
            negotiated_group,
            negotiated_group_code,
            dhe_prime_bits,
            expected_sni: self.expected_sni.clone(),
            is_pqc_hybrid_kex,
            pqc_kex_mode,
            cert_status,
            certificates,
            tls13_cert_stub_note,
        })
    }
}

#[cfg(test)]
mod pqc_offer_tests {
    use super::*;

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    fn be(codes: &[u16]) -> Vec<u8> {
        codes.iter().flat_map(|c| c.to_be_bytes()).collect()
    }

    /// `supported_groups` extension bytes: type `0x000a`, ext length, list length, groups.
    fn supported_groups_ext(groups: &[u16]) -> Vec<u8> {
        let list = be(groups);
        let mut ext = vec![0x00, 0x0a];
        ext.extend_from_slice(&((list.len() + 2) as u16).to_be_bytes());
        ext.extend_from_slice(&(list.len() as u16).to_be_bytes());
        ext.extend_from_slice(&list);
        ext
    }

    /// A synthetic TLS 1.3 HelloRetryRequest selecting `group`.
    fn hrr_record(group: u16) -> TlsRecord {
        const HRR_RANDOM: [u8; 32] = [
            0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65,
            0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2,
            0xC8, 0xA8, 0x33, 0x9C,
        ];
        let mut exts = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]; // supported_versions: TLS 1.3
        exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x02]); // key_share: selected_group
        exts.extend_from_slice(&group.to_be_bytes());
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&HRR_RANDOM);
        body.extend_from_slice(&[0x00, 0x13, 0x01, 0x00]); // no session id, TLS_AES_128_GCM_SHA256, null
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let mut hs = vec![0x02];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);
        TlsRecord {
            content_type: 0x16,
            legacy_version: 0x0303,
            payload: hs,
        }
    }

    #[test]
    fn hrr_client_hello2_repeats_the_client_hello1_group_list() {
        // RFC 8446 §4.1.2: only key_share (and cookie etc.) may change in ClientHello2.
        let probe = PreparedTlsProbe::new_primary_pqc_probe(Some("example.test")).unwrap();
        let ext = supported_groups_ext(PRIMARY_SUPPORTED_GROUPS);
        assert!(contains(&probe.client_hello_record, &ext));
        for &group in PRIMARY_SUPPORTED_GROUPS {
            let ch2 = probe
                .build_hrr_client_hello2(&[hrr_record(group)])
                .expect("ClientHello2 for any advertised group");
            assert!(
                contains(&ch2, &ext),
                "ClientHello2 for group {group:#06x} changed supported_groups"
            );
        }
    }

    #[test]
    fn primary_probe_and_hrr_client_hello2_share_groups_and_decrypt_all_pqc_hrr_shares() {
        use crate::cipher_catalog::EXTENSIVE_PROBE_CATALOG;
        use sentinel_verified::tls_wire::HELLO_RETRY_REQUEST_RANDOM;
        let probe = PreparedTlsProbe::new_primary_pqc_probe(Some("example.test")).unwrap();
        let expected_groups = be(&[
            0x11EC, 0x11EB, 0x11ED, 0x0201, 0x0202, 0x0200, 0x001D, 0x0017, 0x0018,
        ]);
        assert!(
            contains(&probe.client_hello_record, &expected_groups),
            "ClientHello1 must advertise all 9 PQC + classical NIST groups"
        );
        // Primary TLS 1.3 probe offers ML-DSA + all 12 SLH-DSA signature schemes contiguously
        assert!(contains(
            &probe.client_hello_record,
            &be(&[
                0x0905, 0x0904, 0x0906, 0x0911, 0x0912, 0x0913, 0x0914, 0x0915, 0x0916, 0x0917,
                0x0918, 0x0919, 0x091A, 0x091B, 0x091C,
            ])
        ));

        // TLS 1.2-only extensive probe MUST NOT advertise TLS 1.3-only ML-DSA / SLH-DSA schemes
        let tls12_probe =
            PreparedTlsProbe::new_cipher_group_probe(&EXTENSIVE_PROBE_CATALOG[0], None).unwrap();
        assert!(!contains(
            &tls12_probe.client_hello_record,
            &be(&[0x0905, 0x0904, 0x0906])
        ));

        // Every HRR group must build a compliant ClientHello2 carrying the exact same supported_groups
        // and the exact RFC 10024 / FIPS 203 / SEC1 key_share payload!
        for (group, expected_share_len) in [
            (0x11EB_u16, 65 + 1184), // SecP256r1MLKEM768
            (0x11ED_u16, 97 + 1568), // SecP384r1MLKEM1024
            (0x0200_u16, 800),       // MLKEM512
            (0x0201_u16, 1184),      // MLKEM768
            (0x0202_u16, 1568),      // MLKEM1024
            (0x0018_u16, 97),        // secp384r1
            (0x0017_u16, 65),        // secp256r1
        ] {
            let mut hrr_exts = vec![0x00, 0x2B, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 0x02];
            hrr_exts.extend_from_slice(&group.to_be_bytes());
            let mut hrr_body = vec![0x03, 0x03];
            hrr_body.extend_from_slice(&HELLO_RETRY_REQUEST_RANDOM);
            hrr_body.push(0x00);
            hrr_body.extend_from_slice(&0x1301_u16.to_be_bytes());
            hrr_body.push(0x00);
            hrr_body.extend_from_slice(&(hrr_exts.len() as u16).to_be_bytes());
            hrr_body.extend_from_slice(&hrr_exts);

            let mut hrr_hs = vec![0x02, 0x00, 0x00, hrr_body.len() as u8];
            hrr_hs.extend_from_slice(&hrr_body);
            let hrr_rec = TlsRecord {
                content_type: 0x16,
                legacy_version: 0x0303,
                payload: hrr_hs,
            };

            let ch2 = probe
                .build_hrr_client_hello2(&[hrr_rec])
                .unwrap_or_else(|| panic!("build_hrr_client_hello2 failed for group {group:#06x}"));
            assert!(
                contains(&ch2, &expected_groups),
                "ClientHello2 for group {group:#06x} mutated supported_groups (RFC 8446 §4.1.2 violation)"
            );
            let mut share_hdr = Vec::with_capacity(4);
            share_hdr.extend_from_slice(&group.to_be_bytes());
            share_hdr.extend_from_slice(&(expected_share_len as u16).to_be_bytes());
            assert!(
                contains(&ch2, &share_hdr),
                "ClientHello2 missing expected {expected_share_len}B key_share header for {group:#06x}"
            );
        }
    }

    #[test]
    fn pqc_group_classification() {
        for code in [0x11EB, 0x11EC, 0x11ED, 0x0200, 0x0201, 0x0202] {
            assert!(is_pqc_kex_group(code), "{code:#06x} should be post-quantum");
        }
        for code in [
            0x001D, 0x001E, 0x0017, 0x0018, 0x0019, 0x0100, 0x11EA, 0x11EE,
        ] {
            assert!(
                !is_pqc_kex_group(code),
                "{code:#06x} should not be post-quantum"
            );
        }
        assert_eq!(format_named_group(0x0201), "MLKEM768");
    }
}
