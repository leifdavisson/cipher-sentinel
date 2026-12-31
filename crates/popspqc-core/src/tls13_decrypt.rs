// Copyright (C) 2026 PopsPQC Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//! Pure-Rust TLS 1.3 `server_handshake_traffic_secret` derivation and `Certificate` record
//! decryption across all RFC 10024 PQ/T hybrids (`X25519MLKEM768`, `SecP256r1MLKEM768`,
//! `SecP384r1MLKEM1024`), standalone FIPS 203 `MLKEM512/768/1024` (`draft-ietf-tls-mlkem`),
//! and classical `X25519`, `secp256r1`, and `secp384r1` (`RFC 8446 §4.1.4, §4.4.1, §7.1`).
//!
//! RESILIENCE DESIGN:
//! If a target negotiates an unimplemented TLS 1.3 extension (e.g., RFC 8879
//! `compress_certificate` `0x001B` or CCM cipher suites), `Tls13HandshakeDecryptor`
//! never fails the probe: it returns `Tls13CertOutcome::StubPending` with the exact diagnostic
//! reason while preserving all cleartext `ServerHello` PQC group and cipher findings.

use std::sync::OnceLock;

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce as AesNonce, Tag};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, DecapsulationKey};
use ml_kem::{
    EncodedSizeUser, KemCore, MlKem1024, MlKem1024Params, MlKem512, MlKem512Params, MlKem768,
    MlKem768Params,
};
use p256::ecdh::EphemeralSecret as P256EphemeralSecret;
use p256::elliptic_curve::sec1::ToSec1Point as _;
use p256::elliptic_curve::Generate;
use p256::PublicKey as P256PublicKey;
use p384::ecdh::EphemeralSecret as P384EphemeralSecret;
use p384::PublicKey as P384PublicKey;
use popspqc_verified::tls_wire::{
    parse_certificate_message_der_list, split_handshake_messages, TlsRecord, GROUP_MLKEM1024,
    GROUP_MLKEM512, GROUP_MLKEM768, GROUP_SECP256R1, GROUP_SECP256R1_MLKEM768, GROUP_SECP384R1,
    GROUP_SECP384R1_MLKEM1024, GROUP_X25519, GROUP_X25519_MLKEM768,
};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256, Sha384};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::Zeroizing;

use crate::cert_inspector::{inspect_der_certificate_in_chain, PublicKeyInventory};

/// Ephemeral client key material retained solely for the lifetime of a single TLS 1.3 probe.
///
/// Only `X25519` and `ML-KEM-768` are generated eagerly for `ClientHello1`; `P-256`, `P-384`,
/// `ML-KEM-512`, and `ML-KEM-1024` are initialized lazily via `OnceLock` if the server requests
/// one of those groups in a single-connection `HelloRetryRequest`.
pub struct EphemeralClientKeys {
    x25519_secret: X25519Secret,
    pub x25519_public: [u8; 32],
    mlkem768_dk: DecapsulationKey<MlKem768Params>,
    mlkem768_ek_bytes: Vec<u8>,
    /// RFC 10024 `X25519MLKEM768` client share: `ML-KEM-768 ek (1184B) || X25519 pub (32B)` = 1216 bytes.
    pub x25519_mlkem768_share: Vec<u8>,
    p256: OnceLock<(P256EphemeralSecret, Vec<u8>)>,
    p384: OnceLock<(P384EphemeralSecret, Vec<u8>)>,
    mlkem512: OnceLock<(DecapsulationKey<MlKem512Params>, Vec<u8>)>,
    mlkem1024: OnceLock<(DecapsulationKey<MlKem1024Params>, Vec<u8>)>,
}

impl EphemeralClientKeys {
    pub fn generate() -> Self {
        let mut rng = OsRng;
        // x25519-dalek 3, p256 0.14, and p384 0.14 use rand_core 0.10; they draw from the OS RNG directly.
        let x25519_secret = X25519Secret::random();
        let x25519_public = X25519PublicKey::from(&x25519_secret).to_bytes();

        let (mlkem768_dk, mlkem768_ek) = MlKem768::generate(&mut rng);
        let mlkem768_ek_bytes = mlkem768_ek.as_bytes().to_vec();

        let mut hybrid_share = Vec::with_capacity(1216);
        // Per RFC 10024 §3: for X25519MLKEM768, ML-KEM-768 encapsulation key (1184B) comes FIRST, X25519 share (32B) SECOND.
        hybrid_share.extend_from_slice(&mlkem768_ek_bytes);
        hybrid_share.extend_from_slice(&x25519_public);

        Self {
            x25519_secret,
            x25519_public,
            mlkem768_dk,
            mlkem768_ek_bytes,
            x25519_mlkem768_share: hybrid_share,
            p256: OnceLock::new(),
            p384: OnceLock::new(),
            mlkem512: OnceLock::new(),
            mlkem1024: OnceLock::new(),
        }
    }

    fn ensure_p256(&self) -> &(P256EphemeralSecret, Vec<u8>) {
        self.p256.get_or_init(|| {
            let sk = P256EphemeralSecret::generate();
            let pk = P256PublicKey::from(&sk)
                .to_sec1_point(false)
                .as_bytes()
                .to_vec();
            (sk, pk)
        })
    }

    fn ensure_p384(&self) -> &(P384EphemeralSecret, Vec<u8>) {
        self.p384.get_or_init(|| {
            let sk = P384EphemeralSecret::generate();
            let pk = P384PublicKey::from(&sk)
                .to_sec1_point(false)
                .as_bytes()
                .to_vec();
            (sk, pk)
        })
    }

    fn ensure_mlkem512(&self) -> &(DecapsulationKey<MlKem512Params>, Vec<u8>) {
        self.mlkem512.get_or_init(|| {
            let (dk, ek) = MlKem512::generate(&mut OsRng);
            (dk, ek.as_bytes().to_vec())
        })
    }

    fn ensure_mlkem1024(&self) -> &(DecapsulationKey<MlKem1024Params>, Vec<u8>) {
        self.mlkem1024.get_or_init(|| {
            let (dk, ek) = MlKem1024::generate(&mut OsRng);
            (dk, ek.as_bytes().to_vec())
        })
    }

    /// Returns the wire `key_exchange` client share for `group` (generating lazy HRR keys on demand).
    pub fn client_key_share_for_group(&self, group: u16) -> Option<Vec<u8>> {
        match group {
            GROUP_X25519_MLKEM768 => Some(self.x25519_mlkem768_share.clone()),
            GROUP_SECP256R1_MLKEM768 => {
                // Per RFC 10024 §3: SecP256r1MLKEM768 = secp256r1 uncompressed SEC1 (65B) || ML-KEM-768 ek (1184B) = 1249B.
                let (_, p256_pub) = self.ensure_p256();
                let mut share = Vec::with_capacity(65 + 1184);
                share.extend_from_slice(p256_pub);
                share.extend_from_slice(&self.mlkem768_ek_bytes);
                Some(share)
            }
            GROUP_SECP384R1_MLKEM1024 => {
                // Per RFC 10024 §3: SecP384r1MLKEM1024 = secp384r1 uncompressed SEC1 (97B) || ML-KEM-1024 ek (1568B) = 1665B.
                let (_, p384_pub) = self.ensure_p384();
                let (_, mlkem1024_ek) = self.ensure_mlkem1024();
                let mut share = Vec::with_capacity(97 + 1568);
                share.extend_from_slice(p384_pub);
                share.extend_from_slice(mlkem1024_ek);
                Some(share)
            }
            GROUP_MLKEM512 => Some(self.ensure_mlkem512().1.clone()),
            GROUP_MLKEM768 => Some(self.mlkem768_ek_bytes.clone()),
            GROUP_MLKEM1024 => Some(self.ensure_mlkem1024().1.clone()),
            GROUP_X25519 => Some(self.x25519_public.to_vec()),
            GROUP_SECP256R1 => Some(self.ensure_p256().1.clone()),
            GROUP_SECP384R1 => Some(self.ensure_p384().1.clone()),
            _ => None,
        }
    }

    /// Computes the raw TLS 1.3 ECDHE, standalone ML-KEM, or RFC 10024 PQ/T hybrid shared secret from `ServerHello.key_share`.
    pub fn compute_shared_secret(
        &self,
        group: u16,
        server_share: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        match group {
            GROUP_X25519 => {
                let peer_bytes: [u8; 32] = server_share.try_into().map_err(|_| {
                    format!("invalid X25519 server key_share len {}", server_share.len())
                })?;
                let peer_pub = X25519PublicKey::from(peer_bytes);
                let ss = self.x25519_secret.diffie_hellman(&peer_pub);
                Ok(Zeroizing::new(ss.as_bytes().to_vec()))
            }
            GROUP_SECP256R1 => {
                let (p256_sk, _) = self.ensure_p256();
                let peer_pub = P256PublicKey::from_sec1_bytes(server_share).map_err(|_| {
                    format!(
                        "invalid secp256r1 SEC1 server key_share (len {})",
                        server_share.len()
                    )
                })?;
                let ss = p256_sk.diffie_hellman(&peer_pub);
                Ok(Zeroizing::new(ss.raw_secret_bytes().to_vec()))
            }
            GROUP_SECP384R1 => {
                let (p384_sk, _) = self.ensure_p384();
                let peer_pub = P384PublicKey::from_sec1_bytes(server_share).map_err(|_| {
                    format!(
                        "invalid secp384r1 SEC1 server key_share (len {})",
                        server_share.len()
                    )
                })?;
                let ss = p384_sk.diffie_hellman(&peer_pub);
                Ok(Zeroizing::new(ss.raw_secret_bytes().to_vec()))
            }
            GROUP_X25519_MLKEM768 => {
                // Per RFC 10024 §3: Server share is ML-KEM-768 ciphertext (1088B) || X25519 pub (32B) = 1120B.
                if server_share.len() != 1120 {
                    return Err(format!(
                        "invalid X25519MLKEM768 server key_share len {} (expected 1120)",
                        server_share.len()
                    ));
                }
                let ct = ml_kem::Ciphertext::<MlKem768>::try_from(&server_share[..1088])
                    .map_err(|_| "invalid ML-KEM-768 ciphertext length".to_string())?;
                let mlkem_ss = self
                    .mlkem768_dk
                    .decapsulate(&ct)
                    .map_err(|_| "ML-KEM-768 decapsulation failed".to_string())?;

                let x25519_slice: [u8; 32] = server_share[1088..1120]
                    .try_into()
                    .map_err(|_| "X25519 slice error".to_string())?;
                let x25519_ss = self
                    .x25519_secret
                    .diffie_hellman(&X25519PublicKey::from(x25519_slice));

                // Per RFC 10024 §3: X25519MLKEM768 combined secret = ML-KEM secret (32B) || X25519 secret (32B) = 64B.
                let mut combined = Zeroizing::new(Vec::with_capacity(64));
                combined.extend_from_slice(mlkem_ss.as_slice());
                combined.extend_from_slice(x25519_ss.as_bytes());
                Ok(combined)
            }
            GROUP_SECP256R1_MLKEM768 => {
                // Per RFC 10024 §3: SecP256r1MLKEM768 server share is secp256r1 SEC1 (65B) || ML-KEM-768 ct (1088B) = 1153B.
                if server_share.len() != 65 + 1088 {
                    return Err(format!(
                        "invalid SecP256r1MLKEM768 server key_share len {} (expected 1153)",
                        server_share.len()
                    ));
                }
                let (p256_sk, _) = self.ensure_p256();
                let peer_pub =
                    P256PublicKey::from_sec1_bytes(&server_share[..65]).map_err(|_| {
                        "invalid secp256r1 point in SecP256r1MLKEM768 share".to_string()
                    })?;
                let ecdh_ss = p256_sk.diffie_hellman(&peer_pub);

                let ct = ml_kem::Ciphertext::<MlKem768>::try_from(&server_share[65..]).map_err(
                    |_| "invalid ML-KEM-768 ciphertext in SecP256r1MLKEM768".to_string(),
                )?;
                let mlkem_ss = self
                    .mlkem768_dk
                    .decapsulate(&ct)
                    .map_err(|_| "ML-KEM-768 decapsulation failed".to_string())?;

                // Per RFC 10024 §3 (NIST SP 800-56C ordering): ECDH secret (32B) FIRST || ML-KEM secret (32B) SECOND = 64B.
                let mut combined = Zeroizing::new(Vec::with_capacity(64));
                combined.extend_from_slice(ecdh_ss.raw_secret_bytes().as_slice());
                combined.extend_from_slice(mlkem_ss.as_slice());
                Ok(combined)
            }
            GROUP_SECP384R1_MLKEM1024 => {
                // Per RFC 10024 §3: SecP384r1MLKEM1024 server share is secp384r1 SEC1 (97B) || ML-KEM-1024 ct (1568B) = 1665B.
                if server_share.len() != 97 + 1568 {
                    return Err(format!(
                        "invalid SecP384r1MLKEM1024 server key_share len {} (expected 1665)",
                        server_share.len()
                    ));
                }
                let (p384_sk, _) = self.ensure_p384();
                let peer_pub =
                    P384PublicKey::from_sec1_bytes(&server_share[..97]).map_err(|_| {
                        "invalid secp384r1 point in SecP384r1MLKEM1024 share".to_string()
                    })?;
                let ecdh_ss = p384_sk.diffie_hellman(&peer_pub);

                let (mlkem1024_dk, _) = self.ensure_mlkem1024();
                let ct = ml_kem::Ciphertext::<MlKem1024>::try_from(&server_share[97..]).map_err(
                    |_| "invalid ML-KEM-1024 ciphertext in SecP384r1MLKEM1024".to_string(),
                )?;
                let mlkem_ss = mlkem1024_dk
                    .decapsulate(&ct)
                    .map_err(|_| "ML-KEM-1024 decapsulation failed".to_string())?;

                // Per RFC 10024 §3: ECDH secret (48B) FIRST || ML-KEM secret (32B) SECOND = 80B.
                let mut combined = Zeroizing::new(Vec::with_capacity(80));
                combined.extend_from_slice(ecdh_ss.raw_secret_bytes().as_slice());
                combined.extend_from_slice(mlkem_ss.as_slice());
                Ok(combined)
            }
            GROUP_MLKEM512 => {
                if server_share.len() != 768 {
                    return Err(format!(
                        "invalid MLKEM512 server key_share len {} (expected 768)",
                        server_share.len()
                    ));
                }
                let (dk, _) = self.ensure_mlkem512();
                let ct = ml_kem::Ciphertext::<MlKem512>::try_from(server_share)
                    .map_err(|_| "invalid ML-KEM-512 ciphertext".to_string())?;
                let ss = dk
                    .decapsulate(&ct)
                    .map_err(|_| "ML-KEM-512 decapsulation failed".to_string())?;
                Ok(Zeroizing::new(ss.as_slice().to_vec()))
            }
            GROUP_MLKEM768 => {
                if server_share.len() != 1088 {
                    return Err(format!(
                        "invalid MLKEM768 server key_share len {} (expected 1088)",
                        server_share.len()
                    ));
                }
                let ct = ml_kem::Ciphertext::<MlKem768>::try_from(server_share)
                    .map_err(|_| "invalid ML-KEM-768 ciphertext".to_string())?;
                let ss = self
                    .mlkem768_dk
                    .decapsulate(&ct)
                    .map_err(|_| "ML-KEM-768 decapsulation failed".to_string())?;
                Ok(Zeroizing::new(ss.as_slice().to_vec()))
            }
            GROUP_MLKEM1024 => {
                if server_share.len() != 1568 {
                    return Err(format!(
                        "invalid MLKEM1024 server key_share len {} (expected 1568)",
                        server_share.len()
                    ));
                }
                let (dk, _) = self.ensure_mlkem1024();
                let ct = ml_kem::Ciphertext::<MlKem1024>::try_from(server_share)
                    .map_err(|_| "invalid ML-KEM-1024 ciphertext".to_string())?;
                let ss = dk
                    .decapsulate(&ct)
                    .map_err(|_| "ML-KEM-1024 decapsulation failed".to_string())?;
                Ok(Zeroizing::new(ss.as_slice().to_vec()))
            }
            other => Err(format!(
                "server selected unsupported TLS 1.3 group 0x{other:04X}"
            )),
        }
    }
}

/// Outcome of attempting to extract the server's X.509 certificate chain over TLS 1.3.
#[derive(Debug, Clone)]
pub enum Tls13CertOutcome {
    /// Successfully decrypted TLS 1.3 `Certificate` message and parsed X.509 certificates.
    Decrypted(Vec<PublicKeyInventory>),
    /// Valid TLS 1.3 `Certificate` message received with an empty `certificate_list`.
    EmptyChain,
    /// Reassembly stopped mid-handshake because the bounded byte cap or read deadline was reached
    /// before the complete `Certificate` handshake frame arrived.
    Incomplete {
        decrypted_bytes: usize,
        reason: String,
    },
    /// Handshake negotiated TLS 1.3 (so protocol, cipher, and PQC group ARE known),
    /// while certificate extraction hit a documented Sprint 1 fallback stub.
    StubPending { reason: String },
}

/// TLS 1.3 handshake transcript inputs up to `ServerHello` (either 1-RTT direct or RFC 8446 §4.4.1 `HelloRetryRequest`).
#[derive(Debug, Clone, Copy)]
pub enum Tls13Transcript<'a> {
    /// Standard 1-RTT handshake: `Transcript-Hash(ClientHello1 || ServerHello)`.
    Direct {
        client_hello_hs: &'a [u8],
        server_hello_hs: &'a [u8],
    },
    /// RFC 8446 §4.4.1 `HelloRetryRequest` handshake:
    /// `Transcript-Hash([0xFE, 0x00, 0x00, Hash.length] || Hash(ClientHello1) || HelloRetryRequest || ClientHello2 || ServerHello2)`.
    HelloRetry {
        client_hello1_hs: &'a [u8],
        hello_retry_request_hs: &'a [u8],
        client_hello2_hs: &'a [u8],
        server_hello2_hs: &'a [u8],
    },
}

/// Decrypts TLS 1.3 `ApplicationData` (`0x17`) handshake records using a direct 1-RTT transcript.
pub fn try_decrypt_tls13_certificates(
    cipher_suite: u16,
    shared_secret: &[u8],
    client_hello_hs: &[u8],
    server_hello_hs: &[u8],
    encrypted_records: &[TlsRecord],
) -> Tls13CertOutcome {
    try_decrypt_tls13_certificates_with_transcript(
        cipher_suite,
        shared_secret,
        Tls13Transcript::Direct {
            client_hello_hs,
            server_hello_hs,
        },
        encrypted_records,
    )
}

/// Decrypts TLS 1.3 `ApplicationData` (`0x17`) handshake records using RFC 8446 §7.1 key schedule
/// for either direct 1-RTT or RFC 8446 §4.4.1 `HelloRetryRequest` transcripts.
pub fn try_decrypt_tls13_certificates_with_transcript(
    cipher_suite: u16,
    shared_secret: &[u8],
    transcript: Tls13Transcript<'_>,
    encrypted_records: &[TlsRecord],
) -> Tls13CertOutcome {
    let key_material = match cipher_suite {
        0x1301 | 0x1303 => derive_sha256_hs_keys(cipher_suite, shared_secret, transcript),
        0x1302 => derive_sha384_hs_keys(shared_secret, transcript),
        other => {
            return Tls13CertOutcome::StubPending {
                reason: format!(
                    "Unsupported TLS 1.3 cipher 0x{other:04X} for certificate decryption"
                ),
            };
        }
    };

    let (key, iv) = match key_material {
        Ok(pair) => pair,
        Err(reason) => return Tls13CertOutcome::StubPending { reason },
    };

    let mut decrypted_hs_stream = Vec::new();
    let mut seq: u64 = 0;

    for rec in encrypted_records {
        if rec.content_type == 0x14 {
            // Middlebox compatibility ChangeCipherSpec record — ignore per RFC 8446 §5.
            continue;
        }
        if rec.content_type != 0x17 {
            continue;
        }

        match decrypt_single_tls13_record(cipher_suite, &key, &iv, seq, rec) {
            Ok((inner_type, plaintext)) => {
                seq += 1;
                if inner_type == 0x16 {
                    // Handshake plaintext
                    decrypted_hs_stream.extend_from_slice(&plaintext);
                    // Check if we already have HandshakeType::Certificate (11) or CompressedCertificate (25)
                    if let Ok(msgs) = split_handshake_messages(&decrypted_hs_stream) {
                        for (msg_type, body, _) in msgs {
                            if msg_type == 25 {
                                return Tls13CertOutcome::StubPending {
                                    reason: "Unsupported RFC 8879 CompressedCertificate (msg 25) extension".to_string(),
                                };
                            }
                            if msg_type == 11 {
                                match parse_certificate_message_der_list(body, true) {
                                    Ok(ders) => {
                                        if ders.is_empty() {
                                            return Tls13CertOutcome::EmptyChain;
                                        }
                                        let mut certs = Vec::new();
                                        for (chain_idx, der) in ders.iter().enumerate() {
                                            if let Ok(info) =
                                                inspect_der_certificate_in_chain(der, chain_idx)
                                            {
                                                certs.push(info);
                                            }
                                        }
                                        if !certs.is_empty() {
                                            return Tls13CertOutcome::Decrypted(certs);
                                        }
                                        return Tls13CertOutcome::StubPending {
                                            reason: "TLS 1.3 Certificate DER entries failed X.509 parsing".to_string(),
                                        };
                                    }
                                    Err(e) => {
                                        return Tls13CertOutcome::StubPending {
                                            reason: format!(
                                                "TLS 1.3 Certificate message framing error: {e:?}"
                                            ),
                                        };
                                    }
                                }
                            }
                        }
                    }
                } else if inner_type == 0x15 {
                    return Tls13CertOutcome::StubPending {
                        reason: "Server sent encrypted TLS 1.3 Alert before Certificate"
                            .to_string(),
                    };
                }
            }
            Err(reason) => {
                return Tls13CertOutcome::StubPending { reason };
            }
        }
    }

    Tls13CertOutcome::Incomplete {
        decrypted_bytes: decrypted_hs_stream.len(),
        reason: format!(
            "INCOMPLETE: TLS 1.3 Certificate handshake message still partial after {} decrypted handshake bytes across {} encrypted records",
            decrypted_hs_stream.len(),
            seq
        ),
    }
}

fn derive_sha256_hs_keys(
    cipher_suite: u16,
    shared_secret: &[u8],
    transcript_in: Tls13Transcript<'_>,
) -> Result<(Zeroizing<Vec<u8>>, [u8; 12]), String> {
    let empty_hash = Sha256::digest([]);
    let (_, early_secret) = Hkdf::<Sha256>::extract(Some(&[0u8; 32]), &[0u8; 32]);
    let derived = hkdf_expand_label_sha256(&early_secret, b"derived", &empty_hash, 32)?;

    let (_, hs_secret) = Hkdf::<Sha256>::extract(Some(&derived), shared_secret);

    let mut transcript = Sha256::new();
    match transcript_in {
        Tls13Transcript::Direct {
            client_hello_hs,
            server_hello_hs,
        } => {
            transcript.update(client_hello_hs);
            transcript.update(server_hello_hs);
        }
        Tls13Transcript::HelloRetry {
            client_hello1_hs,
            hello_retry_request_hs,
            client_hello2_hs,
            server_hello2_hs,
        } => {
            // RFC 8446 §4.4.1 synthetic message_hash = [0xFE, 0x00, 0x00, 32] || SHA-256(CH1)
            let ch1_hash = Sha256::digest(client_hello1_hs);
            transcript.update([0xFE, 0x00, 0x00, 32]);
            transcript.update(ch1_hash);
            transcript.update(hello_retry_request_hs);
            transcript.update(client_hello2_hs);
            transcript.update(server_hello2_hs);
        }
    }
    let ch_sh_hash = transcript.finalize();

    let s_hs_traffic_raw = hkdf_expand_label_sha256(&hs_secret, b"s hs traffic", &ch_sh_hash, 32)?;
    let s_hs_prk = Hkdf::<Sha256>::from_prk(&s_hs_traffic_raw)
        .map_err(|_| "invalid SHA-256 traffic PRK".to_string())?;

    let key_len = match cipher_suite {
        0x1301 => 16, // AES-128-GCM
        0x1303 => 32, // ChaCha20-Poly1305
        _ => return Err("unsupported SHA-256 cipher".to_string()),
    };
    let key = Zeroizing::new(hkdf_expand_label_sha256(&s_hs_prk, b"key", &[], key_len)?);
    let iv_vec = hkdf_expand_label_sha256(&s_hs_prk, b"iv", &[], 12)?;
    let iv: [u8; 12] = iv_vec
        .try_into()
        .map_err(|_| "IV len mismatch".to_string())?;
    Ok((key, iv))
}

fn derive_sha384_hs_keys(
    shared_secret: &[u8],
    transcript_in: Tls13Transcript<'_>,
) -> Result<(Zeroizing<Vec<u8>>, [u8; 12]), String> {
    let empty_hash = Sha384::digest([]);
    let (_, early_secret) = Hkdf::<Sha384>::extract(Some(&[0u8; 48]), &[0u8; 48]);
    let derived = hkdf_expand_label_sha384(&early_secret, b"derived", &empty_hash, 48)?;

    let (_, hs_secret) = Hkdf::<Sha384>::extract(Some(&derived), shared_secret);

    let mut transcript = Sha384::new();
    match transcript_in {
        Tls13Transcript::Direct {
            client_hello_hs,
            server_hello_hs,
        } => {
            transcript.update(client_hello_hs);
            transcript.update(server_hello_hs);
        }
        Tls13Transcript::HelloRetry {
            client_hello1_hs,
            hello_retry_request_hs,
            client_hello2_hs,
            server_hello2_hs,
        } => {
            // RFC 8446 §4.4.1 synthetic message_hash = [0xFE, 0x00, 0x00, 48] || SHA-384(CH1)
            let ch1_hash = Sha384::digest(client_hello1_hs);
            transcript.update([0xFE, 0x00, 0x00, 48]);
            transcript.update(ch1_hash);
            transcript.update(hello_retry_request_hs);
            transcript.update(client_hello2_hs);
            transcript.update(server_hello2_hs);
        }
    }
    let ch_sh_hash = transcript.finalize();

    let s_hs_traffic_raw = hkdf_expand_label_sha384(&hs_secret, b"s hs traffic", &ch_sh_hash, 48)?;
    let s_hs_prk = Hkdf::<Sha384>::from_prk(&s_hs_traffic_raw)
        .map_err(|_| "invalid SHA-384 traffic PRK".to_string())?;

    let key = Zeroizing::new(hkdf_expand_label_sha384(&s_hs_prk, b"key", &[], 32)?);
    let iv_vec = hkdf_expand_label_sha384(&s_hs_prk, b"iv", &[], 12)?;
    let iv: [u8; 12] = iv_vec
        .try_into()
        .map_err(|_| "IV len mismatch".to_string())?;
    Ok((key, iv))
}

fn build_hkdf_label(label: &[u8], context: &[u8], out_len: usize) -> Vec<u8> {
    let full_label_len = 6 + label.len();
    let mut info = Vec::with_capacity(4 + full_label_len + context.len());
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    info
}

fn hkdf_expand_label_sha256(
    hkdf: &Hkdf<Sha256>,
    label: &[u8],
    context: &[u8],
    out_len: usize,
) -> Result<Vec<u8>, String> {
    let info = build_hkdf_label(label, context, out_len);
    let mut okm = vec![0u8; out_len];
    hkdf.expand(&info, &mut okm)
        .map_err(|_| "HKDF-SHA256 expand failed".to_string())?;
    Ok(okm)
}

fn hkdf_expand_label_sha384(
    hkdf: &Hkdf<Sha384>,
    label: &[u8],
    context: &[u8],
    out_len: usize,
) -> Result<Vec<u8>, String> {
    let info = build_hkdf_label(label, context, out_len);
    let mut okm = vec![0u8; out_len];
    hkdf.expand(&info, &mut okm)
        .map_err(|_| "HKDF-SHA384 expand failed".to_string())?;
    Ok(okm)
}

fn decrypt_single_tls13_record(
    cipher_suite: u16,
    key: &[u8],
    iv: &[u8; 12],
    seq: u64,
    rec: &TlsRecord,
) -> Result<(u8, Vec<u8>), String> {
    if rec.payload.len() < 17 {
        return Err("TLS 1.3 ciphertext record shorter than AEAD tag".to_string());
    }
    let mut nonce = *iv;
    let seq_bytes = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= seq_bytes[i];
    }

    // AAD per RFC 8446 §5.2: opaque_type (0x17) || legacy_record_version (0x0303) || uint16 length
    let mut aad = [0u8; 5];
    aad[0] = rec.content_type;
    aad[1..3].copy_from_slice(&rec.legacy_version.to_be_bytes());
    aad[3..5].copy_from_slice(&(rec.payload.len() as u16).to_be_bytes());

    let tag_offset = rec.payload.len() - 16;
    let mut buffer = rec.payload[..tag_offset].to_vec();
    let tag_bytes = &rec.payload[tag_offset..];

    match cipher_suite {
        0x1301 => {
            let cipher = Aes128Gcm::new_from_slice(key).map_err(|_| "AES-128 key init error")?;
            let tag = Tag::from_slice(tag_bytes);
            cipher
                .decrypt_in_place_detached(AesNonce::from_slice(&nonce), &aad, &mut buffer, tag)
                .map_err(|_| "TLS 1.3 AES-128-GCM authentication tag mismatch".to_string())?;
        }
        0x1302 => {
            let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "AES-256 key init error")?;
            let tag = Tag::from_slice(tag_bytes);
            cipher
                .decrypt_in_place_detached(AesNonce::from_slice(&nonce), &aad, &mut buffer, tag)
                .map_err(|_| "TLS 1.3 AES-256-GCM authentication tag mismatch".to_string())?;
        }
        0x1303 => {
            let cipher =
                ChaCha20Poly1305::new_from_slice(key).map_err(|_| "ChaCha20 key init error")?;
            let tag = chacha20poly1305::Tag::from_slice(tag_bytes);
            cipher
                .decrypt_in_place_detached(ChaChaNonce::from_slice(&nonce), &aad, &mut buffer, tag)
                .map_err(|_| "TLS 1.3 ChaCha20-Poly1305 authentication tag mismatch".to_string())?;
        }
        _ => return Err("unsupported TLS 1.3 AEAD cipher".to_string()),
    }

    // Strip TLSInnerPlaintext zero padding from end to find inner ContentType byte (RFC 8446 §5.4)
    while buffer.last() == Some(&0) {
        buffer.pop();
    }
    let inner_type = buffer
        .pop()
        .ok_or_else(|| "malformed TLSInnerPlaintext (all zeros)".to_string())?;
    Ok((inner_type, buffer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_pending_diagnostics_do_not_leak_internal_todo_markers() {
        let outcome =
            try_decrypt_tls13_certificates(0x1304, &[0x11; 32], &[0x01; 8], &[0x02; 8], &[]);
        match outcome {
            Tls13CertOutcome::StubPending { reason } => {
                assert!(
                    !reason.contains("TODO"),
                    "production StubPending reason leaked internal TODO marker: {reason}"
                );
                assert!(reason.contains("0x1304"), "{reason}");
            }
            other => panic!("expected StubPending for 0x1304, got {other:?}"),
        }
    }
}
