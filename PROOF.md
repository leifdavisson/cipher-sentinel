# Proof & Safety Invariant Status (`PROOF.md`)

All formal proofs are executed via the **[Kani Rust Verifier](https://github.com/model-checking/kani)** ([Documentation](https://model-checking.github.io/kani/)) against the pure Sans-I/O crate `crates/sentinel-verified` and enforced across the workspace via `clippy.toml` and [`cargo-deny`](https://github.com/EmbarkStudios/cargo-deny).

| ID | Safety Invariant | Verification Mechanism | Harness / Gate | Status |
|----|------------------|------------------------|----------------|--------|
| **S1a** | `Fast` mode mints **at most 1** `ProbeSlot` per target | Linear capability `TargetBudget` + Kani | `permits::kani_proofs::prove_fast_mode_at_most_one_connection` | VERIFIED |
| **S1b** | `Audit` mode mints **at most 3** `ProbeSlot`s per target | Linear capability `TargetBudget` + Kani | `permits::kani_proofs::prove_audit_mode_bounded_by_three` | VERIFIED |
| **S1c** | `Extensive` mode mints **at most `MAX_EXTENSIVE_PROBES` (12)** `ProbeSlot`s | Linear capability `TargetBudget` + Kani | `permits::kani_proofs::prove_extensive_mode_strictly_bounded` | VERIFIED |
| **S2** | `RateLimiter` grants **at most `max_rps`** `ConnectionPermit`s in any 1000ms window | Sliding-window state + Kani | `rate_limiter::kani_proofs::prove_rate_limiter_sliding_window_bound` | VERIFIED |
| **S3a** | Loopback (`127/8`, `::1`), IMDS (`169.254/16`), and mapped-v6 (`::ffff:169.254.169.254`) are **blocked in ALL policies** | `ip_filter::is_safe_ip` + Kani | `ip_filter::kani_proofs::prove_loopback_and_imds_always_blocked` | VERIFIED |
| **S3b** | `PublicOnly` blocks RFC 1918, RFC 6598 CGNAT (`100.64/10`), and IPv6 ULA (`fc00::/7`) while allowing public IPv6 | `ip_filter::is_safe_ip` + Kani | `ip_filter::kani_proofs::prove_public_only_excludes_private_cgnat_ula` | VERIFIED |
| **S4** | `TlsRecordDeframer` never buffers more than `MAX_HANDSHAKE_BYTES` (128 KB) | Bounded deframer + Kani | `tls_wire::kani_proofs::prove_deframer_bounded_and_panic_free` | VERIFIED |
| **S5** | Zero unauthorized network sockets, subprocesses, or HTTP client crates | `clippy::disallowed_types` + `deny.toml` + Linux [Landlock](https://landlock.io/) | `cargo clippy` + `cargo deny check bans` | VERIFIED |
| **S6** | `build_client_hello` emits valid RFC 8446 record + handshake length headers | Wire invariant + Kani | `tls_wire::kani_proofs::prove_client_hello_rfc8446_framing` | VERIFIED |
| **S7** | `ServerHello` and `SSH_MSG_KEXINIT` parsers never panic on arbitrary malformed bytes | Symbolic byte-array fuzz/proof + Kani | `tls_wire::kani_proofs::prove_server_hello_parser_no_panic`, `ssh_wire::kani_proofs::prove_ssh_kexinit_parser_no_panic` | VERIFIED |
| **S8** | Zero `unsafe` code in any first-party crate | Rust compiler lint | `[workspace.lints.rust] unsafe_code = "forbid"` | VERIFIED |
