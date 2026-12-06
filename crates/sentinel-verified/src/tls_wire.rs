// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

use alloc::vec::Vec;

/// Maximum buffered TLS handshake bytes accepted from any target (`128 KiB`),
/// sized to accommodate PQC certificate chains (`ML-DSA-65` / `SLH-DSA`) while preventing OOM.
pub const MAX_HANDSHAKE_BYTES: usize = 131_072;

/// Maximum TLS record payload length per RFC 8446 §5.1 (`16384 + 256` ciphertext overhead).
pub const MAX_TLS_RECORD_LEN: usize = 16_640;

/// Named group codepoints (IANA TLS Supported Groups Registry / RFC 10024 / draft-ietf-tls-mlkem).
pub const GROUP_MLKEM512: u16 = 0x0200;
pub const GROUP_MLKEM768: u16 = 0x0201;
pub const GROUP_MLKEM1024: u16 = 0x0202;
pub const GROUP_SECP256R1_MLKEM768: u16 = 0x11EB;
pub const GROUP_X25519_MLKEM768: u16 = 0x11EC;
pub const GROUP_SECP384R1_MLKEM1024: u16 = 0x11ED;
pub const GROUP_X25519: u16 = 0x001D;
pub const GROUP_SECP256R1: u16 = 0x0017;
pub const GROUP_SECP384R1: u16 = 0x0018;

/// TLS 1.3 post-quantum SignatureScheme codepoints (draft-ietf-tls-mldsa & draft-reddy-tls-slhdsa).
pub const SIG_MLDSA44: u16 = 0x0904;
pub const SIG_MLDSA65: u16 = 0x0905;
pub const SIG_MLDSA87: u16 = 0x0906;
pub const SIG_SLHDSA_SHA2_128S: u16 = 0x0911;
pub const SIG_SLHDSA_SHA2_128F: u16 = 0x0912;
pub const SIG_SLHDSA_SHA2_192S: u16 = 0x0913;
pub const SIG_SLHDSA_SHA2_192F: u16 = 0x0914;
pub const SIG_SLHDSA_SHA2_256S: u16 = 0x0915;
pub const SIG_SLHDSA_SHA2_256F: u16 = 0x0916;
pub const SIG_SLHDSA_SHAKE_128S: u16 = 0x0917;
pub const SIG_SLHDSA_SHAKE_128F: u16 = 0x0918;
pub const SIG_SLHDSA_SHAKE_192S: u16 = 0x0919;
pub const SIG_SLHDSA_SHAKE_192F: u16 = 0x091A;
pub const SIG_SLHDSA_SHAKE_256S: u16 = 0x091B;
pub const SIG_SLHDSA_SHAKE_256F: u16 = 0x091C;

/// SHA-256 of `"HelloRetryRequest"` stored in `ServerHello.random` per RFC 8446 §4.1.3.
pub const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// Key share entry included in `ClientHello`.
#[derive(Debug, Clone)]
pub struct KeyShareOffer<'a> {
    pub group: u16,
    pub key_exchange: &'a [u8],
}

/// Parameters controlling RFC 8446 / TLS 1.2 `ClientHello` serialization.
#[derive(Debug, Clone)]
pub struct ClientHelloSpec<'a> {
    pub record_legacy_version: u16,
    pub client_version: u16,
    pub random: [u8; 32],
    pub session_id: &'a [u8],
    pub cipher_suites: &'a [u16],
    pub sni: Option<&'a str>,
    pub supported_versions: &'a [u16],
    pub supported_groups: &'a [u16],
    pub signature_algorithms: &'a [u16],
    pub key_shares: &'a [KeyShareOffer<'a>],
    pub cookie: Option<&'a [u8]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    EmptyCipherSuites,
    SessionIdTooLong,
    InvalidSni,
    PayloadTooLarge,
    Truncated,
    MalformedRecord,
    MalformedHandshake,
    BufferLimitExceeded,
}

/// Builds a wire-valid TLS `ClientHello` record (Record Header + 4-byte Handshake Header + Body),
/// eliminating all 5 RFC 8446 framing defects from the v1 draft.
pub fn build_client_hello_record(spec: &ClientHelloSpec<'_>) -> Result<Vec<u8>, WireError> {
    if spec.cipher_suites.is_empty() || spec.cipher_suites.len() > 256 {
        return Err(WireError::EmptyCipherSuites);
    }
    if spec.session_id.len() > 32 {
        return Err(WireError::SessionIdTooLong);
    }
    if let Some(host) = spec.sni {
        if host.is_empty() || host.len() > 253 || !host.is_ascii() {
            return Err(WireError::InvalidSni);
        }
    }

    let mut body = Vec::with_capacity(1600);
    // legacy_version (MUST be 0x0303 for TLS 1.2/1.3 per RFC 8446 §4.1.2; configurable for SSLv3/TLS1.0/1.1 extensive probes)
    body.extend_from_slice(&spec.client_version.to_be_bytes());
    // random (32 bytes)
    body.extend_from_slice(&spec.random);
    // legacy_session_id
    body.push(spec.session_id.len() as u8);
    body.extend_from_slice(spec.session_id);

    // cipher_suites
    let cs_byte_len = (spec.cipher_suites.len() * 2) as u16;
    body.extend_from_slice(&cs_byte_len.to_be_bytes());
    for &cs in spec.cipher_suites {
        body.extend_from_slice(&cs.to_be_bytes());
    }

    // legacy_compression_methods: 1 byte length, null compression (0x00)
    body.extend_from_slice(&[0x01, 0x00]);

    // Extensions block
    let mut exts = Vec::with_capacity(1400);

    // 0x0000: server_name (SNI)
    if let Some(host) = spec.sni {
        let host_bytes = host.as_bytes();
        let list_len = (3 + host_bytes.len()) as u16;
        let ext_len = 2 + list_len;
        exts.extend_from_slice(&0x0000_u16.to_be_bytes());
        exts.extend_from_slice(&ext_len.to_be_bytes());
        exts.extend_from_slice(&list_len.to_be_bytes());
        exts.push(0x00); // host_name type
        exts.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
        exts.extend_from_slice(host_bytes);
    }

    // 0x000A: supported_groups
    if !spec.supported_groups.is_empty() {
        let list_len = (spec.supported_groups.len() * 2) as u16;
        let ext_len = 2 + list_len;
        exts.extend_from_slice(&0x000A_u16.to_be_bytes());
        exts.extend_from_slice(&ext_len.to_be_bytes());
        exts.extend_from_slice(&list_len.to_be_bytes());
        for &g in spec.supported_groups {
            exts.extend_from_slice(&g.to_be_bytes());
        }
    }

    // 0x000D: signature_algorithms
    if !spec.signature_algorithms.is_empty() {
        let list_len = (spec.signature_algorithms.len() * 2) as u16;
        let ext_len = 2 + list_len;
        exts.extend_from_slice(&0x000D_u16.to_be_bytes());
        exts.extend_from_slice(&ext_len.to_be_bytes());
        exts.extend_from_slice(&list_len.to_be_bytes());
        for &sig in spec.signature_algorithms {
            exts.extend_from_slice(&sig.to_be_bytes());
        }
    }

    // 0x002B: supported_versions
    if !spec.supported_versions.is_empty() {
        let list_len = (spec.supported_versions.len() * 2) as u8;
        let ext_len = 1 + (list_len as u16);
        exts.extend_from_slice(&0x002B_u16.to_be_bytes());
        exts.extend_from_slice(&ext_len.to_be_bytes());
        exts.push(list_len);
        for &v in spec.supported_versions {
            exts.extend_from_slice(&v.to_be_bytes());
        }
    }

    // 0x002C: cookie (RFC 8446 §4.2.2 — echoed in ClientHello2 after HelloRetryRequest)
    if let Some(cookie) = spec.cookie {
        if cookie.is_empty() || cookie.len() + 2 > u16::MAX as usize {
            return Err(WireError::PayloadTooLarge);
        }
        let cookie_len = cookie.len() as u16;
        let ext_len = 2 + cookie_len;
        exts.extend_from_slice(&0x002C_u16.to_be_bytes());
        exts.extend_from_slice(&ext_len.to_be_bytes());
        exts.extend_from_slice(&cookie_len.to_be_bytes());
        exts.extend_from_slice(cookie);
    }

    // 0x0033: key_share (ClientHello format includes outer u16 client_shares length)
    if !spec.key_shares.is_empty() {
        let mut shares_buf = Vec::with_capacity(1300);
        for ks in spec.key_shares {
            if ks.key_exchange.len() > u16::MAX as usize {
                return Err(WireError::PayloadTooLarge);
            }
            shares_buf.extend_from_slice(&ks.group.to_be_bytes());
            shares_buf.extend_from_slice(&(ks.key_exchange.len() as u16).to_be_bytes());
            shares_buf.extend_from_slice(ks.key_exchange);
        }
        if shares_buf.len() + 2 > u16::MAX as usize {
            return Err(WireError::PayloadTooLarge);
        }
        let client_shares_len = shares_buf.len() as u16;
        let ext_len = 2 + client_shares_len;
        exts.extend_from_slice(&0x0033_u16.to_be_bytes());
        exts.extend_from_slice(&ext_len.to_be_bytes());
        exts.extend_from_slice(&client_shares_len.to_be_bytes());
        exts.extend_from_slice(&shares_buf);
    }

    if !exts.is_empty() {
        if exts.len() > u16::MAX as usize {
            return Err(WireError::PayloadTooLarge);
        }
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
    }

    // Handshake message: [0x01 (ClientHello), u24 body_len, body...]
    let hs_total_len = 4 + body.len();
    if hs_total_len > MAX_TLS_RECORD_LEN {
        return Err(WireError::PayloadTooLarge);
    }

    let mut record = Vec::with_capacity(5 + hs_total_len);
    record.push(0x16); // ContentType::Handshake
    record.extend_from_slice(&spec.record_legacy_version.to_be_bytes());
    record.extend_from_slice(&(hs_total_len as u16).to_be_bytes());

    // 4-byte Handshake header
    record.push(0x01); // HandshakeType::ClientHello
    let body_len = body.len();
    record.push(((body_len >> 16) & 0xFF) as u8);
    record.push(((body_len >> 8) & 0xFF) as u8);
    record.push((body_len & 0xFF) as u8);
    record.extend_from_slice(&body);

    Ok(record)
}

/// Returns the handshake payload slice (`ClientHello` starting at `0x01`) inside a record built by `build_client_hello_record`,
/// used as the initial input to the TLS 1.3 transcript hash.
pub fn client_hello_handshake_slice(record: &[u8]) -> Result<&[u8], WireError> {
    if record.len() < 9 || record[0] != 0x16 {
        return Err(WireError::MalformedRecord);
    }
    let rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if record.len() != 5 + rec_len {
        return Err(WireError::MalformedRecord);
    }
    Ok(&record[5..])
}

/// Parsed TLS record view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsRecord {
    pub content_type: u8,
    pub legacy_version: u16,
    pub payload: Vec<u8>,
}

/// Bounded Sans-I/O TLS record deframer reassembling TCP chunks without exceeding `max_bytes` (`<= MAX_HANDSHAKE_BYTES`).
#[derive(Debug)]
pub struct TlsRecordDeframer {
    buf: Vec<u8>,
    total_ingested: usize,
    max_bytes: usize,
}

impl Default for TlsRecordDeframer {
    fn default() -> Self {
        Self::new()
    }
}

impl TlsRecordDeframer {
    pub fn new() -> Self {
        Self {
            buf: Vec::new(),
            total_ingested: 0,
            max_bytes: MAX_HANDSHAKE_BYTES,
        }
    }

    pub fn with_max_bytes(limit: usize) -> Self {
        Self {
            buf: Vec::new(),
            total_ingested: 0,
            max_bytes: limit.clamp(64, MAX_HANDSHAKE_BYTES),
        }
    }

    pub const fn total_ingested(&self) -> usize {
        self.total_ingested
    }

    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    pub fn push_bytes(&mut self, chunk: &[u8]) -> Result<(), WireError> {
        let next_total = self.total_ingested.saturating_add(chunk.len());
        if next_total > self.max_bytes {
            return Err(WireError::BufferLimitExceeded);
        }
        self.total_ingested = next_total;
        self.buf.extend_from_slice(chunk);
        Ok(())
    }

    pub fn pop_record(&mut self) -> Result<Option<TlsRecord>, WireError> {
        if self.buf.len() < 5 {
            return Ok(None);
        }
        let content_type = self.buf[0];
        let legacy_version = u16::from_be_bytes([self.buf[1], self.buf[2]]);
        let len = u16::from_be_bytes([self.buf[3], self.buf[4]]) as usize;
        if len > MAX_TLS_RECORD_LEN {
            return Err(WireError::MalformedRecord);
        }
        if self.buf.len() < 5 + len {
            return Ok(None);
        }
        let payload = self.buf[5..5 + len].to_vec();
        self.buf.drain(..5 + len);
        Ok(Some(TlsRecord {
            content_type,
            legacy_version,
            payload,
        }))
    }
}

/// Parsed `ServerHello` fields extracted from cleartext handshake bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedServerHello {
    pub negotiated_version: u16,
    pub cipher_suite: u16,
    pub is_hello_retry_request: bool,
    pub key_share_group: Option<u16>,
    pub key_share_bytes: Vec<u8>,
    pub hrr_cookie: Option<Vec<u8>>,
}

/// Parses a `ServerHello` handshake body (starting right after the 4-byte `[0x02, len24]` header).
/// Provably panic-free on arbitrary malformed or truncated inputs.
pub fn parse_server_hello_body(body: &[u8]) -> Result<ParsedServerHello, WireError> {
    // legacy_version (2) + random (32) + session_id_len (1) = minimum 35 bytes
    if body.len() < 35 {
        return Err(WireError::Truncated);
    }
    let legacy_version = u16::from_be_bytes([body[0], body[1]]);
    let is_hrr = body[2..34] == HELLO_RETRY_REQUEST_RANDOM;
    let sid_len = body[34] as usize;
    if sid_len > 32 {
        return Err(WireError::MalformedHandshake);
    }

    let mut pos = 35 + sid_len;
    // cipher_suite (2) + compression_method (1)
    if body.len() < pos + 3 {
        return Err(WireError::Truncated);
    }
    let cipher_suite = u16::from_be_bytes([body[pos], body[pos + 1]]);
    pos += 3; // skip cipher_suite (2) + compression (1)

    let mut negotiated_version = legacy_version;
    let mut key_share_group = None;
    let mut key_share_slice: &[u8] = &[];
    let mut hrr_cookie_slice: Option<&[u8]> = None;

    if pos == body.len() {
        return Ok(ParsedServerHello {
            negotiated_version,
            cipher_suite,
            is_hello_retry_request: is_hrr,
            key_share_group,
            key_share_bytes: Vec::new(),
            hrr_cookie: None,
        });
    }

    if body.len() < pos + 2 {
        return Err(WireError::Truncated);
    }
    let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if body.len() < pos + exts_len {
        return Err(WireError::Truncated);
    }
    let exts_end = pos + exts_len;

    while pos + 4 <= exts_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > exts_end {
            return Err(WireError::MalformedHandshake);
        }
        let ext_data = &body[pos..pos + ext_len];
        match ext_type {
            0x002B => {
                // supported_versions (ServerHello: 2 bytes selected_version)
                if ext_data.len() == 2 {
                    negotiated_version = u16::from_be_bytes([ext_data[0], ext_data[1]]);
                }
            }
            0x002C => {
                // cookie (RFC 8446 §4.2.2): u16 cookie_len + cookie<1..2^16-1>
                if ext_data.len() >= 3 {
                    let clen = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                    if clen > 0 && 2 + clen == ext_data.len() {
                        hrr_cookie_slice = Some(&ext_data[2..]);
                    }
                }
            }
            0x0033 => {
                // key_share: HRR has 2-byte selected_group; normal ServerHello has group (2) + len (2) + key_exchange
                if is_hrr && ext_data.len() == 2 {
                    key_share_group = Some(u16::from_be_bytes([ext_data[0], ext_data[1]]));
                } else if ext_data.len() >= 4 {
                    let grp = u16::from_be_bytes([ext_data[0], ext_data[1]]);
                    let klen = u16::from_be_bytes([ext_data[2], ext_data[3]]) as usize;
                    if 4 + klen == ext_data.len() {
                        key_share_group = Some(grp);
                        key_share_slice = &ext_data[4..];
                    }
                }
            }
            _ => {}
        }
        pos += ext_len;
    }

    if pos != exts_end {
        return Err(WireError::MalformedHandshake);
    }

    Ok(ParsedServerHello {
        negotiated_version,
        cipher_suite,
        is_hello_retry_request: is_hrr,
        key_share_group,
        key_share_bytes: key_share_slice.to_vec(),
        hrr_cookie: hrr_cookie_slice.map(|s| s.to_vec()),
    })
}

/// Handshake frame tuple: `(msg_type, body_slice, full_header_plus_body_slice)`.
pub type HandshakeFrame<'a> = (u8, &'a [u8], &'a [u8]);

/// Splits concatenated handshake messages (`[msg_type: u8, len: u24, body...]`) inside a reassembled buffer.
pub fn split_handshake_messages(buf: &[u8]) -> Result<Vec<HandshakeFrame<'_>>, WireError> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < buf.len() {
        if pos + 4 > buf.len() {
            break;
        }
        let msg_type = buf[pos];
        let len = ((buf[pos + 1] as usize) << 16)
            | ((buf[pos + 2] as usize) << 8)
            | (buf[pos + 3] as usize);
        if pos + 4 + len > buf.len() {
            break;
        }
        let full_msg = &buf[pos..pos + 4 + len];
        let body = &buf[pos + 4..pos + 4 + len];
        out.push((msg_type, body, full_msg));
        pos += 4 + len;
    }
    Ok(out)
}

/// Parses a TLS 1.2 (cleartext) or TLS 1.3 (decrypted) `Certificate` handshake message body into DER certificate slices.
pub fn parse_certificate_message_der_list(
    body: &[u8],
    is_tls13: bool,
) -> Result<Vec<Vec<u8>>, WireError> {
    let mut pos = 0;
    if is_tls13 {
        // certificate_request_context<0..2^8-1>
        if body.is_empty() {
            return Err(WireError::Truncated);
        }
        let ctx_len = body[0] as usize;
        pos = 1 + ctx_len;
    }

    if body.len() < pos + 3 {
        return Err(WireError::Truncated);
    }
    let list_len =
        ((body[pos] as usize) << 16) | ((body[pos + 1] as usize) << 8) | (body[pos + 2] as usize);
    pos += 3;
    if body.len() < pos + list_len {
        return Err(WireError::Truncated);
    }
    let list_end = pos + list_len;
    let mut certs = Vec::new();

    while pos < list_end {
        if pos + 3 > list_end {
            return Err(WireError::MalformedHandshake);
        }
        let cert_len = ((body[pos] as usize) << 16)
            | ((body[pos + 1] as usize) << 8)
            | (body[pos + 2] as usize);
        pos += 3;
        if cert_len == 0 || pos + cert_len > list_end {
            return Err(WireError::MalformedHandshake);
        }
        certs.push(body[pos..pos + cert_len].to_vec());
        pos += cert_len;

        if is_tls13 {
            // CertificateEntry extensions<0..2^16-1>
            if pos + 2 > list_end {
                return Err(WireError::MalformedHandshake);
            }
            let ext_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
            pos += 2;
            if pos + ext_len > list_end {
                return Err(WireError::MalformedHandshake);
            }
            pos += ext_len;
        }
    }

    Ok(certs)
}

/// Ephemeral key-exchange family negotiated in a TLS ≤ 1.2 `ServerHello` cipher suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tls12KeyExchangeAlg {
    Ecdhe,
    Dhe,
}

/// Computes the exact unsigned big-endian bit length of `bytes` after stripping leading `0x00` bytes.
/// Returns `None` if `bytes` is empty, all zeros, or exceeds `u32::MAX` bits.
pub fn compute_unsigned_be_bits(bytes: &[u8]) -> Option<u32> {
    let mut nz_idx = 0usize;
    while nz_idx < bytes.len() && bytes[nz_idx] == 0 {
        nz_idx += 1;
    }
    if nz_idx == bytes.len() {
        return None;
    }
    let rem = bytes.len() - nz_idx;
    let msb = bytes[nz_idx];
    let byte_bits = u32::try_from(rem - 1).ok()?.checked_mul(8)?;
    byte_bits.checked_add(8 - msb.leading_zeros())
}

/// Zero-copy parsed view of a TLS 1.2 `ServerKeyExchange` (Handshake message `12`) body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParsedTls12ServerKeyExchange {
    /// RFC 8422 §5.4 `ECDiffieHellman` `ServerECDHParams` (`curve_type == 3`).
    Ecdhe { named_curve: u16 },
    /// RFC 5246 §7.4.3 `DiffieHellman` `ServerDHParams` with exact `dh_p` prime bit length.
    Dhe { prime_bits: u32 },
}

/// Parses a TLS ≤ 1.2 `ServerKeyExchange` handshake body without heap allocation.
///
/// - For [`Tls12KeyExchangeAlg::Ecdhe`], parses `ServerECDHParams` (`curve_type = 3`, `named_curve`, `public<1..2^8-1>`).
/// - For [`Tls12KeyExchangeAlg::Dhe`], parses `ServerDHParams` (`dh_p<1..2^16-1>`, `dh_g<1..2^16-1>`, `dh_Ys<1..2^16-1>`)
///   and returns the exact unsigned big-endian bit length of `dh_p` (to detect `< 2048`-bit Logjam primes).
pub fn parse_tls12_server_key_exchange(
    body: &[u8],
    alg: Tls12KeyExchangeAlg,
) -> Result<ParsedTls12ServerKeyExchange, WireError> {
    match alg {
        Tls12KeyExchangeAlg::Ecdhe => {
            if body.len() < 5 {
                return Err(WireError::Truncated);
            }
            let curve_type = body[0];
            if curve_type != 0x03 {
                return Err(WireError::MalformedHandshake);
            }
            let named_curve = u16::from_be_bytes([body[1], body[2]]);
            let point_len = body[3] as usize;
            if point_len == 0 || 4 + point_len > body.len() {
                return Err(WireError::MalformedHandshake);
            }
            Ok(ParsedTls12ServerKeyExchange::Ecdhe { named_curve })
        }
        Tls12KeyExchangeAlg::Dhe => {
            if body.len() < 6 {
                return Err(WireError::Truncated);
            }
            let p_len = u16::from_be_bytes([body[0], body[1]]) as usize;
            if p_len == 0 || 2 + p_len > body.len() {
                return Err(WireError::MalformedHandshake);
            }
            let p_slice = &body[2..2 + p_len];
            let mut pos = 2 + p_len;

            if pos + 2 > body.len() {
                return Err(WireError::Truncated);
            }
            let g_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
            pos += 2;
            if g_len == 0 || pos + g_len > body.len() {
                return Err(WireError::MalformedHandshake);
            }
            pos += g_len;

            if pos + 2 > body.len() {
                return Err(WireError::Truncated);
            }
            let ys_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
            pos += 2;
            if ys_len == 0 || pos + ys_len > body.len() {
                return Err(WireError::MalformedHandshake);
            }

            let prime_bits =
                compute_unsigned_be_bits(p_slice).ok_or(WireError::MalformedHandshake)?;
            Ok(ParsedTls12ServerKeyExchange::Dhe { prime_bits })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn client_hello_has_valid_rfc8446_headers() {
        let share = [0x42u8; 32];
        let offers = [KeyShareOffer {
            group: GROUP_X25519,
            key_exchange: &share,
        }];
        let sid = [0x11u8; 32];
        let spec = ClientHelloSpec {
            record_legacy_version: 0x0301,
            client_version: 0x0303,
            random: [0xAA; 32],
            session_id: &sid,
            cipher_suites: &[0x1301, 0x1302, 0xC02F],
            sni: Some("example.com"),
            supported_versions: &[0x0304, 0x0303],
            supported_groups: &[GROUP_X25519_MLKEM768, GROUP_X25519],
            signature_algorithms: &[0x0403, 0x0804],
            key_shares: &offers,
            cookie: None,
        };
        let rec = build_client_hello_record(&spec).unwrap();
        assert_eq!(rec[0], 0x16);
        let rec_len = u16::from_be_bytes([rec[3], rec[4]]) as usize;
        assert_eq!(rec.len(), 5 + rec_len);
        // 4-byte Handshake header: 0x01 (ClientHello) + u24 length
        assert_eq!(rec[5], 0x01);
        let hs_len = ((rec[6] as usize) << 16) | ((rec[7] as usize) << 8) | (rec[8] as usize);
        assert_eq!(rec_len, 4 + hs_len);
        // legacy_version == 0x0303
        assert_eq!(&rec[9..11], &[0x03, 0x03]);
    }

    #[test]
    fn parses_tls12_ecdhe_and_dhe_server_key_exchange() {
        // ECDHE X25519 (0x001D), 32-byte public share + trailing signature
        let mut ecdhe = vec![0x03, 0x00, 0x1D, 32];
        ecdhe.extend_from_slice(&[0x55; 32]);
        ecdhe.extend_from_slice(&[0x08, 0x04, 0x00, 0x02, 0xAA, 0xBB]);
        assert_eq!(
            parse_tls12_server_key_exchange(&ecdhe, Tls12KeyExchangeAlg::Ecdhe),
            Ok(ParsedTls12ServerKeyExchange::Ecdhe {
                named_curve: 0x001D
            })
        );

        // FFDHE 1024-bit prime (128 bytes, MSB 0x80)
        let mut dhe = Vec::new();
        dhe.extend_from_slice(&128u16.to_be_bytes());
        let mut p = vec![0u8; 128];
        p[0] = 0x80;
        p[127] = 0x01;
        dhe.extend_from_slice(&p);
        dhe.extend_from_slice(&1u16.to_be_bytes());
        dhe.push(0x02); // g = 2
        dhe.extend_from_slice(&128u16.to_be_bytes());
        dhe.extend_from_slice(&[0x33; 128]);
        assert_eq!(
            parse_tls12_server_key_exchange(&dhe, Tls12KeyExchangeAlg::Dhe),
            Ok(ParsedTls12ServerKeyExchange::Dhe { prime_bits: 1024 })
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(36)]
    fn prove_server_hello_parser_no_panic() {
        let raw: [u8; 48] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 48);
        let _ = parse_server_hello_body(&raw[..len]);
    }

    #[kani::proof]
    #[kani::unwind(12)]
    fn prove_certificate_der_list_parser_bounded() {
        let raw: [u8; 24] = kani::any();
        let len: usize = kani::any();
        let is_tls13: bool = kani::any();
        kani::assume(len <= 24);

        if let Ok(certs) = parse_certificate_message_der_list(&raw[..len], is_tls13) {
            let mut total_bytes: usize = 0;
            let mut idx: usize = 0;
            while idx < certs.len() {
                assert!(!certs[idx].is_empty());
                total_bytes += certs[idx].len();
                idx += 1;
            }
            assert!(total_bytes <= len);
        }
    }

    #[kani::proof]
    #[kani::unwind(28)]
    fn prove_tls12_server_key_exchange_parser_no_panic() {
        let raw: [u8; 24] = kani::any();
        let len: usize = kani::any();
        let alg = if kani::any::<bool>() {
            Tls12KeyExchangeAlg::Ecdhe
        } else {
            Tls12KeyExchangeAlg::Dhe
        };
        kani::assume(len <= 24);

        if let Ok(ParsedTls12ServerKeyExchange::Dhe { prime_bits }) =
            parse_tls12_server_key_exchange(&raw[..len], alg)
        {
            assert!(prime_bits >= 1 && prime_bits <= (len as u32) * 8);
        }
    }

    #[kani::proof]
    fn prove_deframer_bounded_and_panic_free() {
        let mut deframer = TlsRecordDeframer::new();
        let chunk: [u8; 16] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 16);

        assert!(deframer.push_bytes(&chunk[..len]).is_ok());
        assert!(deframer.total_ingested() <= MAX_HANDSHAKE_BYTES);
        let _ = deframer.pop_record();
    }

    #[kani::proof]
    fn prove_client_hello_rfc8446_framing() {
        let cs1: u16 = kani::any();
        let ciphers = [cs1];
        let sid = [0u8; 32];
        let share = [1u8; 32];
        let offers = [KeyShareOffer {
            group: GROUP_X25519,
            key_exchange: &share,
        }];
        let spec = ClientHelloSpec {
            record_legacy_version: 0x0301,
            client_version: 0x0303,
            random: [0u8; 32],
            session_id: &sid,
            cipher_suites: &ciphers,
            sni: Some("a.example"),
            supported_versions: &[0x0304, 0x0303],
            supported_groups: &[GROUP_X25519],
            signature_algorithms: &[0x0403],
            key_shares: &offers,
            cookie: None,
        };
        let rec = build_client_hello_record(&spec).unwrap();
        assert_eq!(rec[0], 0x16);
        assert_eq!(rec[5], 0x01);
        assert_eq!(&rec[9..11], &[0x03, 0x03]);
        let rec_len = u16::from_be_bytes([rec[3], rec[4]]) as usize;
        let hs_len = ((rec[6] as usize) << 16) | ((rec[7] as usize) << 8) | (rec[8] as usize);
        assert_eq!(rec.len(), 5 + rec_len);
        assert_eq!(rec_len, 4 + hs_len);
    }
}
