// Copyright (C) 2026 PopsPQC Contributors
// SPDX-License-Identifier: AGPL-3.0-only

//! Sole module in the workspace permitted to open `std::net::TcpStream` sockets.
//!
//! Every public function requires `(SafeSocketAddr, ConnectionPermit, ProbeSlot)` by value,
//! proving at compile time that IP filtering, rate limiting, and per-target connection budgets
//! were enforced prior to any network syscall.
//!
//! Early Probe Exit Semantics:
//! Because PopsPQC stops intentionally after collecting `ServerHello` and `Certificate`
//! (prior to sending `ClientKeyExchange` or `ClientFinished`), teardown closes the TCP transport
//! (`Shutdown::Both`) as an intentional early probe exit rather than injecting an unencrypted
//! TLS `close_notify` alert that would mismatch an active TLS 1.3 AEAD protection state.

#![allow(clippy::disallowed_types)]

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::{Duration, Instant};

use popspqc_core::tls_prober::PreparedTlsProbe;
use popspqc_verified::permits::{ConnectionPermit, ProbeSlot, SafeSocketAddr};
use popspqc_verified::tls_wire::{TlsRecord, TlsRecordDeframer, WireError, MAX_HANDSHAKE_BYTES};

#[derive(Debug, thiserror::Error)]
pub enum NetShellError {
    #[error("TCP connect refused by target: {0}")]
    ConnectRefused(std::io::Error),
    #[error("TCP connect timed out: {0}")]
    ConnectTimedOut(std::io::Error),
    #[error("TCP network/host unreachable: {0}")]
    ConnectUnreachable(std::io::Error),
    #[error("post-connect handshake I/O error: {0}")]
    PostConnectIo(std::io::Error),
    /// The TCP connection was accepted but the server sent nothing before the read timeout.
    #[error(
        "timed out: server accepted the TCP connection but sent no reply within {waited_ms} ms"
    )]
    NoReplyTimeout { waited_ms: u128 },
    #[error("TLS wire deframing error: {0:?}")]
    Wire(WireError),
}

impl NetShellError {
    pub const fn is_connect_refused_or_unreachable(&self) -> bool {
        matches!(
            self,
            NetShellError::ConnectRefused(_) | NetShellError::ConnectUnreachable(_)
        )
    }

    pub const fn is_connect_timeout(&self) -> bool {
        matches!(self, NetShellError::ConnectTimedOut(_))
    }

    /// `true` when the server accepted the connection but stayed silent until the timeout.
    /// Further probes to it would only wait out the same timeout again.
    pub const fn is_silent_server(&self) -> bool {
        matches!(self, NetShellError::NoReplyTimeout { .. })
    }
}

fn classify_connect_error(err: std::io::Error) -> NetShellError {
    match err.kind() {
        ErrorKind::ConnectionRefused => NetShellError::ConnectRefused(err),
        ErrorKind::TimedOut | ErrorKind::WouldBlock => NetShellError::ConnectTimedOut(err),
        _ => NetShellError::ConnectUnreachable(err),
    }
}

#[derive(Debug)]
pub struct TlsExchangeOutcome {
    pub records: Vec<TlsRecord>,
    pub hrr_client_hello2_record: Option<Vec<u8>>,
    pub truncation_note: Option<String>,
}

/// Sends a prepared TLS `ClientHello` and reassembles handshake records up to `MAX_HANDSHAKE_BYTES`
/// and `timeout` until the target `Certificate` (or `Alert` / `ServerHelloDone`) message is complete.
pub fn exchange_tls_probe(
    addr: SafeSocketAddr,
    permit: ConnectionPermit,
    slot: ProbeSlot,
    probe: &PreparedTlsProbe,
    timeout: Duration,
) -> Result<TlsExchangeOutcome, NetShellError> {
    exchange_tls_probe_bounded(addr, permit, slot, probe, timeout, MAX_HANDSHAKE_BYTES)
}

/// Bounded variant of `exchange_tls_probe` allowing tests or callers to configure `max_bytes` (`<= MAX_HANDSHAKE_BYTES`).
pub fn exchange_tls_probe_bounded(
    addr: SafeSocketAddr,
    _permit: ConnectionPermit,
    _slot: ProbeSlot,
    probe: &PreparedTlsProbe,
    timeout: Duration,
    max_bytes: usize,
) -> Result<TlsExchangeOutcome, NetShellError> {
    let deadline = Instant::now() + timeout;
    let mut stream = TcpStream::connect_timeout(&addr.as_socket_addr(), timeout)
        .map_err(classify_connect_error)?;
    stream.set_nodelay(true).ok();
    stream
        .set_write_timeout(Some(timeout))
        .map_err(NetShellError::PostConnectIo)?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(NetShellError::PostConnectIo)?;

    stream
        .write_all(&probe.client_hello_record)
        .map_err(NetShellError::PostConnectIo)?;
    stream.flush().map_err(NetShellError::PostConnectIo)?;

    let mut deframer = TlsRecordDeframer::with_max_bytes(max_bytes);
    let mut records = Vec::new();
    let mut hrr_client_hello2_record: Option<Vec<u8>> = None;
    let mut truncation_note = None;
    let mut chunk = [0u8; 4096];

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            if !records.is_empty() {
                truncation_note = Some(format!(
                    "read deadline ({}ms) reached after {} bytes ({} records collected)",
                    timeout.as_millis(),
                    deframer.total_ingested(),
                    records.len()
                ));
                break;
            }
            early_probe_transport_exit(stream);
            return Err(NetShellError::NoReplyTimeout {
                waited_ms: timeout.as_millis(),
            });
        }
        stream
            .set_read_timeout(Some(remaining))
            .map_err(NetShellError::PostConnectIo)?;

        match stream.read(&mut chunk) {
            Ok(0) => break, // Server closed TCP stream
            Ok(n) => {
                let headroom = deframer
                    .max_bytes()
                    .saturating_sub(deframer.total_ingested());
                if n > headroom {
                    if headroom > 0 {
                        let _ = deframer.push_bytes(&chunk[..headroom]);
                        while let Ok(Some(rec)) = deframer.pop_record() {
                            records.push(rec);
                        }
                    }
                    truncation_note = Some(format!(
                        "byte limit ({} bytes) reached before Certificate finished",
                        deframer.max_bytes()
                    ));
                    break;
                }

                deframer
                    .push_bytes(&chunk[..n])
                    .map_err(NetShellError::Wire)?;
                while let Some(rec) = deframer.pop_record().map_err(NetShellError::Wire)? {
                    let is_alert = rec.content_type == 0x15;
                    records.push(rec);
                    if is_alert {
                        early_probe_transport_exit(stream);
                        return Ok(TlsExchangeOutcome {
                            records,
                            hrr_client_hello2_record,
                            truncation_note: None,
                        });
                    }
                }

                // Single-connection RFC 8446 §4.1.4 HelloRetryRequest handling (at most 1 retry per probe)
                if hrr_client_hello2_record.is_none() {
                    if let Some(ch2_rec) = probe.build_hrr_client_hello2(&records) {
                        let rem_write = deadline.saturating_duration_since(Instant::now());
                        if !rem_write.is_zero() {
                            stream
                                .set_write_timeout(Some(rem_write))
                                .map_err(NetShellError::PostConnectIo)?;
                            stream
                                .write_all(&ch2_rec)
                                .map_err(NetShellError::PostConnectIo)?;
                            stream.flush().map_err(NetShellError::PostConnectIo)?;
                            hrr_client_hello2_record = Some(ch2_rec);
                        }
                    }
                }

                if probe.is_handshake_target_complete_with_hrr(
                    &records,
                    hrr_client_hello2_record.as_deref(),
                ) {
                    early_probe_transport_exit(stream);
                    return Ok(TlsExchangeOutcome {
                        records,
                        hrr_client_hello2_record,
                        truncation_note: None,
                    });
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                if Instant::now() < deadline {
                    continue;
                }
                if !records.is_empty() {
                    truncation_note = Some(format!(
                        "read deadline ({}ms) reached after {} bytes ({} records collected)",
                        timeout.as_millis(),
                        deframer.total_ingested(),
                        records.len()
                    ));
                    break;
                }
                early_probe_transport_exit(stream);
                return Err(NetShellError::NoReplyTimeout {
                    waited_ms: timeout.as_millis(),
                });
            }
            Err(e) => {
                if !records.is_empty() {
                    truncation_note = Some(format!("stream closed early: {e}"));
                    break;
                }
                early_probe_transport_exit(stream);
                return Err(NetShellError::PostConnectIo(e));
            }
        }
    }

    early_probe_transport_exit(stream);
    Ok(TlsExchangeOutcome {
        records,
        hrr_client_hello2_record,
        truncation_note,
    })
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
    let mut stream = TcpStream::connect_timeout(&addr.as_socket_addr(), timeout)
        .map_err(classify_connect_error)?;
    stream.set_nodelay(true).ok();
    stream
        .set_write_timeout(Some(timeout))
        .map_err(NetShellError::PostConnectIo)?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(NetShellError::PostConnectIo)?;

    stream
        .write_all(outbound_banner_and_kex)
        .map_err(NetShellError::PostConnectIo)?;
    stream.flush().map_err(NetShellError::PostConnectIo)?;

    const MAX_SSH_READ_BYTES: usize = 32_768;
    let mut out = Vec::with_capacity(4096);
    let mut buf = [0u8; 4096];
    loop {
        if out.len() >= MAX_SSH_READ_BYTES {
            break;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            if !out.is_empty() {
                break;
            }
            early_probe_transport_exit(stream);
            return Err(NetShellError::NoReplyTimeout {
                waited_ms: timeout.as_millis(),
            });
        }
        stream
            .set_read_timeout(Some(remaining))
            .map_err(NetShellError::PostConnectIo)?;
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let headroom = MAX_SSH_READ_BYTES.saturating_sub(out.len());
                let take = n.min(headroom);
                out.extend_from_slice(&buf[..take]);

                // Per RFC 4253 §4.2, ignore optional pre-banner warning lines until `SSH-` arrives
                if let Some(ssh_pos) = out.windows(4).position(|w| w == b"SSH-") {
                    let after_ssh = &out[ssh_pos..];
                    if let Some(nl_rel) = after_ssh.iter().position(|&b| b == b'\n') {
                        let rem = &after_ssh[nl_rel + 1..];
                        if rem.len() >= 5 {
                            let pkt_len =
                                u32::from_be_bytes([rem[0], rem[1], rem[2], rem[3]]) as usize;
                            if rem.len() >= pkt_len.saturating_add(4) {
                                break;
                            }
                        }
                    }
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                if Instant::now() < deadline {
                    continue;
                }
                if !out.is_empty() {
                    break;
                }
                early_probe_transport_exit(stream);
                return Err(NetShellError::NoReplyTimeout {
                    waited_ms: timeout.as_millis(),
                });
            }
            Err(e) => {
                if !out.is_empty() {
                    break;
                }
                early_probe_transport_exit(stream);
                return Err(NetShellError::PostConnectIo(e));
            }
        }
    }

    early_probe_transport_exit(stream);
    Ok(out)
}

/// Intentional early probe transport teardown.
/// Does NOT transmit a plaintext TLS `close_notify` alert, which would violate the active
/// AEAD record protection state after a TLS 1.3 `ServerHello`.
fn early_probe_transport_exit(stream: TcpStream) {
    let _ = stream.shutdown(Shutdown::Both);
}
