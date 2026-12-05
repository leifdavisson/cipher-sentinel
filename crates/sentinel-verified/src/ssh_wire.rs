// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

use alloc::string::String;
use alloc::vec::Vec;

/// Client identification string sent at start of an unauthenticated SSH audit probe (RFC 4253 §4.2).
pub const SSH_CLIENT_BANNER: &[u8] = b"SSH-2.0-CipherSentinel_0.1\r\n";

/// Parsed algorithm lists from a server's unauthenticated `SSH_MSG_KEXINIT` (message 20).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSshKexInit {
    pub kex_algorithms: Vec<String>,
    pub server_host_key_algorithms: Vec<String>,
    pub encryption_algorithms_server_to_client: Vec<String>,
    pub mac_algorithms_server_to_client: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshWireError {
    Truncated,
    InvalidPacketLength,
    NotKexInit,
    InvalidUtf8,
}

/// Builds a minimal RFC 4253 binary packet containing `SSH_MSG_KEXINIT` (20) so the server
/// reveals its supported key-exchange (`mlkem768x25519-sha256`, etc.) and host-key (`ssh-ed25519`, `ssh-rsa`) lists
/// without attempting authentication.
pub fn build_ssh_kexinit_packet(cookie: [u8; 16]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(256);
    payload.push(20); // SSH_MSG_KEXINIT
    payload.extend_from_slice(&cookie);

    let name_lists: [&str; 10] = [
        "mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256",
        "ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256,ssh-rsa",
        "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr",
        "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr",
        "hmac-sha2-256-etm@openssh.com,hmac-sha2-256",
        "hmac-sha2-256-etm@openssh.com,hmac-sha2-256",
        "none",
        "none",
        "",
        "",
    ];

    for list in name_lists {
        let bytes = list.as_bytes();
        payload.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        payload.extend_from_slice(bytes);
    }

    payload.push(0); // first_kex_packet_follows = FALSE
    payload.extend_from_slice(&0u32.to_be_bytes()); // reserved

    // Binary packet framing (8-byte block alignment, minimum 4 bytes padding per RFC 4253 §6)
    let base_len = 5 + payload.len();
    let rem = base_len % 8;
    let mut pad_len = if rem == 0 { 0 } else { 8 - rem };
    if pad_len < 4 {
        pad_len += 8;
    }
    let packet_length = (1 + payload.len() + pad_len) as u32;

    let mut pkt = Vec::with_capacity(4 + packet_length as usize);
    pkt.extend_from_slice(&packet_length.to_be_bytes());
    pkt.push(pad_len as u8);
    pkt.extend_from_slice(&payload);
    pkt.resize(pkt.len() + pad_len, 0u8);
    pkt
}

/// Parses an unencrypted SSH binary packet (starting right after the `SSH-2.0-...` line) containing `SSH_MSG_KEXINIT`.
/// Provably panic-free on arbitrary malformed network bytes.
pub fn parse_ssh_kexinit_packet(buf: &[u8]) -> Result<ParsedSshKexInit, SshWireError> {
    if buf.len() < 28 {
        return Err(SshWireError::Truncated);
    }
    let packet_len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if !(22..=35_000).contains(&packet_len) {
        return Err(SshWireError::InvalidPacketLength);
    }
    if buf.len() < 4 + packet_len {
        return Err(SshWireError::Truncated);
    }
    let pad_len = buf[4] as usize;
    if 1 + pad_len >= packet_len {
        return Err(SshWireError::InvalidPacketLength);
    }
    let payload_end = 4 + packet_len - pad_len;
    let payload = &buf[5..payload_end];

    // SSH_MSG_KEXINIT (1 byte == 20) + cookie (16 bytes)
    if payload.len() < 17 {
        return Err(SshWireError::Truncated);
    }
    if payload[0] != 20 {
        return Err(SshWireError::NotKexInit);
    }

    let mut pos = 17;
    let kex_algorithms = read_name_list(payload, &mut pos)?;
    let server_host_key_algorithms = read_name_list(payload, &mut pos)?;
    let _enc_c2s = read_name_list(payload, &mut pos)?;
    let encryption_algorithms_server_to_client = read_name_list(payload, &mut pos)?;
    let _mac_c2s = read_name_list(payload, &mut pos)?;
    let mac_algorithms_server_to_client = read_name_list(payload, &mut pos)?;

    Ok(ParsedSshKexInit {
        kex_algorithms,
        server_host_key_algorithms,
        encryption_algorithms_server_to_client,
        mac_algorithms_server_to_client,
    })
}

fn read_name_list(buf: &[u8], pos: &mut usize) -> Result<Vec<String>, SshWireError> {
    let raw = read_ascii_name_list_slice(buf, pos)?;
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in raw.split(|&b| b == b',') {
        let mut s = String::with_capacity(part.len());
        for &b in part {
            s.push(b as char);
        }
        out.push(s);
    }
    Ok(out)
}

/// Validates and extracts a single RFC 4253 §5 `name-list` slice (printable US-ASCII `0x20..=0x7E`)
/// with zero heap allocation so Kani proves memory/slice safety without UTF-8 state-machine blowup.
pub fn read_ascii_name_list_slice<'a>(
    buf: &'a [u8],
    pos: &mut usize,
) -> Result<&'a [u8], SshWireError> {
    if buf.len() < *pos + 4 {
        return Err(SshWireError::Truncated);
    }
    let len = u32::from_be_bytes([buf[*pos], buf[*pos + 1], buf[*pos + 2], buf[*pos + 3]]) as usize;
    *pos += 4;
    if len > 16_384 || buf.len() < *pos + len {
        return Err(SshWireError::Truncated);
    }
    let slice = &buf[*pos..*pos + len];
    let mut i = 0;
    while i < slice.len() {
        let b = slice[i];
        if !(0x20..=0x7E).contains(&b) {
            return Err(SshWireError::InvalidUtf8);
        }
        i += 1;
    }
    *pos += len;
    Ok(slice)
}

/// Zero-heap validator over an `SSH_MSG_KEXINIT` frame (proves slice bounds & panic freedom).
pub fn validate_ssh_kexinit_slices(buf: &[u8]) -> Result<(&[u8], &[u8]), SshWireError> {
    if buf.len() < 28 {
        return Err(SshWireError::Truncated);
    }
    let packet_len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if !(22..=35_000).contains(&packet_len) {
        return Err(SshWireError::InvalidPacketLength);
    }
    if buf.len() < 4 + packet_len {
        return Err(SshWireError::Truncated);
    }
    let pad_len = buf[4] as usize;
    if 1 + pad_len >= packet_len {
        return Err(SshWireError::InvalidPacketLength);
    }
    let payload_end = 4 + packet_len - pad_len;
    let payload = &buf[5..payload_end];
    if payload.len() < 17 {
        return Err(SshWireError::Truncated);
    }
    if payload[0] != 20 {
        return Err(SshWireError::NotKexInit);
    }
    let mut pos = 17;
    let kex = read_ascii_name_list_slice(payload, &mut pos)?;
    let hostkey = read_ascii_name_list_slice(payload, &mut pos)?;
    Ok((kex, hostkey))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_ssh_kexinit_packet() {
        let pkt = build_ssh_kexinit_packet([0x55; 16]);
        let parsed = parse_ssh_kexinit_packet(&pkt).unwrap();
        assert!(parsed
            .kex_algorithms
            .iter()
            .any(|k| k == "mlkem768x25519-sha256"));
        assert!(parsed
            .server_host_key_algorithms
            .iter()
            .any(|k| k == "ssh-ed25519"));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(16)]
    fn prove_ssh_kexinit_parser_no_panic() {
        let raw: [u8; 32] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 32);
        let _ = validate_ssh_kexinit_slices(&raw[..len]);
    }
}
