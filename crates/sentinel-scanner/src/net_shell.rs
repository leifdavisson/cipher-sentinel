// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//! Sole module in the workspace permitted to open `std::net::TcpStream` sockets.
//! Every public function requires `(SafeSocketAddr, ConnectionPermit, ProbeSlot)` by value,
//! proving at compile time that IP filtering, rate limiting, and per-target connection budgets
//! were enforced prior to any network syscall.

#![allow(clippy::disallowed_types)]

use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::{Duration, Instant};

use sentinel_verified::permits::{ConnectionPermit, ProbeSlot, SafeSocketAddr};
use sentinel_verified::tls_wire::{split_handshake_messages, TlsRecord, TlsRecordDeframer};

#[derive(Debug, thiserror::Error)]
pub enum NetShellError {
    #[error("TCP I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TLS wire deframing error: {0:?}")]
    Wire(sentinel_verified::tls_wire::WireError),
}

/// Sends a single TLS `ClientHello` record over a bounded TCP connection and reassembles
/// response records until `Certificate` / `ServerHelloDone` / TLS 1.3 handshake records arrive or `timeout` elapses.
pub fn exchange_tls_records(
    addr: SafeSocketAddr,
    _permit: ConnectionPermit,
    _slot: ProbeSlot,
    client_hello: &[u8],
    timeout: Duration,
) -> Result<Vec<TlsRecord>, NetShellError> {
    let deadline = Instant::now() + timeout;
    let mut stream = TcpStream::connect_timeout(&addr.as_socket_addr(), timeout)?;
    stream.set_nodelay(true).ok();
    stream.set_write_timeout(Some(timeout))?;
    stream.set_read_timeout(Some(timeout))?;

    stream.write_all(client_hello)?;
    stream.flush()?;

    let mut deframer = TlsRecordDeframer::new();
    let mut records = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut saw_server_hello = false;
    let mut saw_tls12_cert = false;
    let mut encrypted_record_count = 0usize;

    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        stream.set_read_timeout(Some(remaining.min(Duration::from_millis(800))))?;

        match stream.read(&mut chunk) {
            Ok(0) => break, // Clean EOF from server
            Ok(n) => {
                deframer
                    .push_bytes(&chunk[..n])
                    .map_err(NetShellError::Wire)?;
                while let Some(rec) = deframer.pop_record().map_err(NetShellError::Wire)? {
                    match rec.content_type {
                        0x15 => {
                            // TLS Alert — stop immediately
                            records.push(rec);
                            graceful_close(stream);
                            return Ok(records);
                        }
                        0x16 => {
                            if let Ok(msgs) = split_handshake_messages(&rec.payload) {
                                for (mtype, _, _) in msgs {
                                    if mtype == 0x02 {
                                        saw_server_hello = true;
                                    }
                                    if mtype == 11 || mtype == 14 {
                                        saw_tls12_cert = true;
                                    }
                                }
                            }
                            records.push(rec);
                        }
                        0x17 => {
                            encrypted_record_count += 1;
                            records.push(rec);
                        }
                        _ => records.push(rec),
                    }
                }

                // Stop reading as soon as we have TLS <= 1.2 Certificate, or sufficient TLS 1.3 encrypted records
                if saw_tls12_cert || (saw_server_hello && encrypted_record_count >= 3) {
                    break;
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                if saw_server_hello {
                    break;
                }
                return Err(NetShellError::Io(e));
            }
            Err(e) => {
                if saw_server_hello {
                    break;
                }
                return Err(NetShellError::Io(e));
            }
        }
    }

    graceful_close(stream);
    Ok(records)
}

/// Performs an unauthenticated SSH-2.0 banner + `SSH_MSG_KEXINIT` exchange capped at 32 KiB.
pub fn exchange_ssh_kexinit(
    addr: SafeSocketAddr,
    _permit: ConnectionPermit,
    _slot: ProbeSlot,
    outbound_banner_and_kex: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, NetShellError> {
    let deadline = Instant::now() + timeout;
    let mut stream = TcpStream::connect_timeout(&addr.as_socket_addr(), timeout)?;
    stream.set_nodelay(true).ok();
    stream.set_write_timeout(Some(timeout))?;
    stream.set_read_timeout(Some(timeout))?;

    stream.write_all(outbound_banner_and_kex)?;
    stream.flush()?;

    let mut out = Vec::with_capacity(4096);
    let mut buf = [0u8; 4096];
    while Instant::now() < deadline && out.len() < 32_768 {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        stream.set_read_timeout(Some(remaining.min(Duration::from_millis(800))))?;
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                // Stop once we have `SSH-` newline AND a complete binary KEXINIT frame
                if let Some(nl) = out.iter().position(|&b| b == b'\n') {
                    let rem = &out[nl + 1..];
                    if rem.len() >= 5 {
                        let pkt_len = u32::from_be_bytes([rem[0], rem[1], rem[2], rem[3]]) as usize;
                        if rem.len() >= 4 + pkt_len {
                            break;
                        }
                    }
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                if !out.is_empty() {
                    break;
                }
                return Err(NetShellError::Io(e));
            }
            Err(e) => {
                if !out.is_empty() {
                    break;
                }
                return Err(NetShellError::Io(e));
            }
        }
    }

    let _ = stream.shutdown(Shutdown::Both);
    Ok(out)
}

fn graceful_close(mut stream: TcpStream) {
    // Best-effort unencrypted TLS close_notify alert before TCP shutdown
    let close_notify: [u8; 7] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00];
    let _ = stream.write_all(&close_notify);
    let _ = stream.shutdown(Shutdown::Both);
}
