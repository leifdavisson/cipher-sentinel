# Agent: scanner-architect

## Role
Review changes to `crates/sentinel-scanner/` and `crates/sentinel-core/` to ensure:
1. `sentinel_scanner::net_shell` remains the **only** consumer of `std::net::TcpStream` (`clippy.toml` unchanged).
2. Every network probe consumes `(SafeSocketAddr, ConnectionPermit, ProbeSlot)` by value.
3. All TLS/SSH buffers remain bounded (`<= 128 KiB`) and private key inspection uses `zeroize::Zeroizing`.
