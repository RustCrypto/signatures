# [RustCrypto]: ML-DSA

[![crate][crate-image]][crate-link]
[![Docs][docs-image]][docs-link]
[![Build Status][build-image]][build-link]
![Apache2/MIT licensed][license-image]
![MSRV][rustc-image]
[![Project Chat][chat-image]][chat-link]

Pure Rust implementation of the Module-Lattice-Based Digital Signature Standard
(ML-DSA) as described in the [FIPS 204] (final).

## About

ML-DSA is a digital signature algorithm (formerly known as [CRYSTALS-Dilithium])
which provides post-quantum security, i.e. it is designed to remain secure
against attacks using future sufficiently powerful quantum computers.

Three parameter sets (i.e. security levels) are supported:
- ML-DSA-44 (NIST Category 2)
- ML-DSA-65 (NIST Category 3)
- ML-DSA-87 (NIST Category 5)

Higher categories provide a larger security margin at the cost of larger keys
and signatures.

## Implementation

Polynomial and vector types, together with reusable modular SIMD operations,
come from [`module-lattice`]. ML-DSA retains its matrix storage, FIPS 204
transform schedules, sampling, rounding, and hint operations. Runtime CPU
detection selects AVX2 transforms and `UseHint` on supported x86-64 processors.
AArch64 has NEON transforms, and portable implementations remain available for
other targets.

## ⚠️ Security Warning

The implementation contained in this crate has never been independently audited!

USE AT YOUR OWN RISK!

## License

All crates licensed under either of

* [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0)
* [MIT license](https://opensource.org/licenses/MIT)

at your option.

## Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.

[crate-image]: https://img.shields.io/crates/v/ml-dsa?logo=rust
[crate-link]: https://crates.io/crates/ml-dsa
[docs-image]: https://docs.rs/ml-dsa/badge.svg
[docs-link]: https://docs.rs/ml-dsa/
[build-image]: https://github.com/RustCrypto/signatures/actions/workflows/ml-dsa.yml/badge.svg
[build-link]: https://github.com/RustCrypto/signatures/actions/workflows/ml-dsa.yml
[license-image]: https://img.shields.io/badge/license-Apache2.0/MIT-blue.svg
[rustc-image]: https://img.shields.io/badge/rustc-1.91+-blue.svg
[chat-image]: https://img.shields.io/badge/zulip-join_chat-blue.svg
[chat-link]: https://rustcrypto.zulipchat.com/#narrow/stream/260048-signatures

[//]: # (links)

[RustCrypto]: https://github.com/RustCrypto
[FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
[CRYSTALS-Dilithium]: https://pq-crystals.org/dilithium/
[`module-lattice`]: https://github.com/RustCrypto/KEMs/tree/master/module-lattice
