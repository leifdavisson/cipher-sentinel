# Third-Party Notices, Credits & Project Attributions

`cipher-sentinel` is distributed as a combined work under **[GNU AGPLv3 (`AGPL-3.0-only`)](https://www.gnu.org/licenses/agpl-3.0.html)**. It stands on the shoulders of the open-source Rust, cryptography, and formal-methods ecosystems. Below are direct attributions and links to the official repositories, documentation, and homepages of the projects we build upon.

---

## 1. Pure-Rust Cryptography & Certificate Parsing Libraries

| Project | License | Official Repository | Documentation | Homepage / Organization |
|---------|---------|---------------------|---------------|-------------------------|
| **`ml-kem`** (FIPS 203 ML-KEM) | `Apache-2.0 OR MIT` | [RustCrypto/KEMs](https://github.com/RustCrypto/KEMs) | [docs.rs/ml-kem](https://docs.rs/ml-kem/) | [RustCrypto](https://github.com/RustCrypto) |
| **`x25519-dalek`** (X25519 ECDH) | `BSD-3-Clause` | [dalek-cryptography/curve25519-dalek](https://github.com/dalek-cryptography/curve25519-dalek) | [docs.rs/x25519-dalek](https://docs.rs/x25519-dalek/) | [dalek.rs](https://dalek.rs/) |
| **`p256` & `p384`** (FIPS 186-5 `secp256r1` / `secp384r1` ECDH) | `Apache-2.0 OR MIT` | [RustCrypto/elliptic-curves](https://github.com/RustCrypto/elliptic-curves) | [docs.rs/p256](https://docs.rs/p256/) / [docs.rs/p384](https://docs.rs/p384/) | [RustCrypto](https://github.com/RustCrypto) |
| **`aes-gcm` & `chacha20poly1305`** | `Apache-2.0 OR MIT` | [RustCrypto/AEADs](https://github.com/RustCrypto/AEADs) | [docs.rs/aes-gcm](https://docs.rs/aes-gcm/) / [docs.rs/chacha20poly1305](https://docs.rs/chacha20poly1305/) | [RustCrypto](https://github.com/RustCrypto) |
| **`hkdf`** (RFC 5869 HKDF) | `Apache-2.0 OR MIT` | [RustCrypto/KDFs](https://github.com/RustCrypto/KDFs) | [docs.rs/hkdf](https://docs.rs/hkdf/) | [RustCrypto](https://github.com/RustCrypto) |
| **`sha2`** (SHA-256 / SHA-384) | `Apache-2.0 OR MIT` | [RustCrypto/hashes](https://github.com/RustCrypto/hashes) | [docs.rs/sha2](https://docs.rs/sha2/) | [RustCrypto](https://github.com/RustCrypto) |
| **`zeroize`** (Secret memory scrubbing) | `Apache-2.0 OR MIT` | [RustCrypto/utils](https://github.com/RustCrypto/utils) | [docs.rs/zeroize](https://docs.rs/zeroize/) | [RustCrypto](https://github.com/RustCrypto) |
| **`x509-parser`** (ASN.1 / X.509) | `MIT OR Apache-2.0` | [rusticata/x509-parser](https://github.com/rusticata/x509-parser) | [docs.rs/x509-parser](https://docs.rs/x509-parser/) | [Rusticata](https://github.com/rusticata) |

---

## 2. OS Sandboxing, Serialization & CLI Libraries

| Project | License | Official Repository | Documentation | Homepage |
|---------|---------|---------------------|---------------|----------|
| **`rust-landlock`** (Linux LSM sandbox) | `Apache-2.0 OR MIT` | [landlock-lsm/rust-landlock](https://github.com/landlock-lsm/rust-landlock) | [docs.rs/landlock](https://docs.rs/landlock/) | [landlock.io](https://landlock.io/) |
| **`serde` & `serde_json`** | `MIT OR Apache-2.0` | [serde-rs/serde](https://github.com/serde-rs/serde) | [docs.rs/serde](https://docs.rs/serde/) | [serde.rs](https://serde.rs/) |
| **`clap`** (CLI parser) | `MIT OR Apache-2.0` | [clap-rs/clap](https://github.com/clap-rs/clap) | [docs.rs/clap](https://docs.rs/clap/) | [clap.rs](https://docs.rs/clap/) |
| **`toml`** (`toml-rs`) | `MIT OR Apache-2.0` | [toml-rs/toml](https://github.com/toml-rs/toml) | [docs.rs/toml](https://docs.rs/toml/) | [toml.io](https://toml.io/) |
| **`thiserror`** | `MIT OR Apache-2.0` | [dtolnay/thiserror](https://github.com/dtolnay/thiserror) | [docs.rs/thiserror](https://docs.rs/thiserror/) | [github.com/dtolnay](https://github.com/dtolnay/thiserror) |
| **`chrono`** | `MIT OR Apache-2.0` | [chronotope/chrono](https://github.com/chronotope/chrono) | [docs.rs/chrono](https://docs.rs/chrono/) | [github.com/chronotope](https://github.com/chronotope/chrono) |
| **`uuid`** | `Apache-2.0 OR MIT` | [uuid-rs/uuid](https://github.com/uuid-rs/uuid) | [docs.rs/uuid](https://docs.rs/uuid/) | [github.com/uuid-rs](https://github.com/uuid-rs/uuid) |
| **`base64`** (`rust-base64`) | `MIT OR Apache-2.0` | [marshallpierce/rust-base64](https://github.com/marshallpierce/rust-base64) | [docs.rs/base64](https://docs.rs/base64/) | [github.com/marshallpierce](https://github.com/marshallpierce/rust-base64) |
| **`rand`** | `MIT OR Apache-2.0` | [rust-random/rand](https://github.com/rust-random/rand) | [docs.rs/rand](https://docs.rs/rand/) | [rust-random.github.io](https://rust-random.github.io/book/) |
| **`libc`** | `MIT OR Apache-2.0` | [rust-lang/libc](https://github.com/rust-lang/libc) | [docs.rs/libc](https://docs.rs/libc/) | [rust-lang.org](https://www.rust-lang.org/) |

---

## 3. Formal Verification, Policy & Cross-Compilation Tooling

| Project | Role in Cipher Sentinel | Official Repository | Documentation / Homepage |
|---------|-------------------------|---------------------|--------------------------|
| **[Kani Rust Verifier](https://github.com/model-checking/kani)** | Bit-precise bounded model checking of `sentinel-verified` | [model-checking/kani](https://github.com/model-checking/kani) | [model-checking.github.io/kani](https://model-checking.github.io/kani/) |
| **[CBMC](https://github.com/diffblue/cbmc)** & **[CaDiCaL](https://github.com/arminbiere/cadical)** | Underlying C Bounded Model Checker & SAT solver driving Kani | [diffblue/cbmc](https://github.com/diffblue/cbmc), [arminbiere/cadical](https://github.com/arminbiere/cadical) | [cprover.org/cbmc](https://www.cprover.org/cbmc/) |
| **[cargo-deny](https://github.com/EmbarkStudios/cargo-deny)** | Enforces `AGPL-3.0-only` license compatibility and bans HTTP crates | [EmbarkStudios/cargo-deny](https://github.com/EmbarkStudios/cargo-deny) | [embarkstudios.github.io/cargo-deny](https://embarkstudios.github.io/cargo-deny/) |
| **[cargo-vet](https://github.com/mozilla/cargo-vet)** | Cryptographic supply-chain auditing of `Cargo.lock` against Mozilla, Google, ISRG & Bytecode Alliance | [mozilla/cargo-vet](https://github.com/mozilla/cargo-vet) | [mozilla.github.io/cargo-vet](https://mozilla.github.io/cargo-vet/) |
| **[cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild)** & **[Zig](https://github.com/ziglang/zig)** | Cross-platform static musl & MinGW Windows binary linking | [rust-cross/cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild), [ziglang/zig](https://github.com/ziglang/zig) | [ziglang.org](https://ziglang.org/) ([Docs](https://ziglang.org/documentation/master/)) |

Run `cargo deny check licenses` in the repository root at any time to verify the full transitive dependency tree.
