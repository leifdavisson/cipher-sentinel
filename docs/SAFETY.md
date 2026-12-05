# Threat Model & Safety Architecture (`docs/SAFETY.md`)

## Trust Boundaries
1. **Operator Host (Trusted Execution):** `sentinel` runs under the invoking administrator's user account (or unprivileged UID `65532` inside Docker).
2. **Remote Network Targets (Untrusted / Adversarial):** Remote TLS/SSH endpoints may send truncated records, oversized PQC certificate chains, malformed ASN.1/SSH frames, or stall connections (slowloris).
3. **Scanned Local Filesystems (Untrusted Input):** Mounted container layers, developer directories, and firmware extracts may contain symlink loops (`/proc`, `/dev/zero`), oversized binaries, or live private keys that **must never** be exfiltrated or echoed into scan reports.

## Defense-in-Depth Controls
- **Linear Capability Gating (`sentinel-verified::permits`):** `sentinel_scanner::net_shell::exchange_tcp` is the *only* function in the workspace permitted by `clippy.toml` to construct `std::net::TcpStream`. Its signature consumes `(SafeSocketAddr, ConnectionPermit, ProbeSlot)` by value—making un-throttled, un-filtered, or unbounded TCP connections a compile-time error.
- **Zero Private Key Leakage:** `local_fs.rs` wraps private key file reads in [`zeroize::Zeroizing`](https://docs.rs/zeroize/) buffers, extracts only public metadata (algorithm + bit length), and immediately zeroes key material on scope exit.
- **OS Kernel Sandboxing (`--local` Mode):** On Linux, [`rust-landlock`](https://github.com/landlock-lsm/rust-landlock) restricts TCP bind/connect rights when running local-only scans; inside Docker, `--network=none --read-only --cap-drop=ALL` provides namespace-level isolation.
