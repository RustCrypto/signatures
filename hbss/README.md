# [RustCrypto]: Hash-Based Signature Schemes

[![crate][crate-image]][crate-link]
[![Docs][docs-image]][docs-link]
[![Workspace Build Status][build-image]][build-link]
![Apache2/MIT licensed][license-image]
![MSRV][rustc-image]
[![Project Chat][chat-image]][chat-link]

Pure Rust building blocks for implementing hash-based signature schemes.
`hbss` supports `no_std` and requires no heap allocation by default.

The [`winternitz`] module provides shared code for Winternitz one-time
signatures (WOTS). The [`merkle`] module computes Merkle roots and
authentication paths, with an optional traversal cache for sequential signing.

For signing and verifying messages, see [`lms-signature`], [`xmss`], and
[`slh-dsa`].

## Cargo Features

No features are enabled by default.

- `spki` lets you decode verifying keys from X.509 SubjectPublicKeyInfo (SPKI).
- With both `spki` and `alloc`, you can encode verifying keys as DER documents.

## Minimum Supported Rust Version

This crate requires **Rust 1.85** or later.

## License

All crates licensed under either of

 * [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0)
 * [MIT license](https://opensource.org/licenses/MIT)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.

[//]: # (badges)

[crate-image]: https://img.shields.io/crates/v/hbss?logo=rust
[crate-link]: https://crates.io/crates/hbss
[docs-image]: https://docs.rs/hbss/badge.svg
[docs-link]: https://docs.rs/hbss/
[build-image]: https://github.com/RustCrypto/signatures/actions/workflows/workspace.yml/badge.svg
[build-link]: https://github.com/RustCrypto/signatures/actions/workflows/workspace.yml
[license-image]: https://img.shields.io/badge/license-Apache2.0/MIT-blue.svg
[rustc-image]: https://img.shields.io/badge/rustc-1.85+-blue.svg
[chat-image]: https://img.shields.io/badge/zulip-join_chat-blue.svg
[chat-link]: https://rustcrypto.zulipchat.com/#narrow/stream/260048-signatures

[//]: # (links)

[RustCrypto]: https://github.com/RustCrypto
[`winternitz`]: https://docs.rs/hbss/latest/hbss/winternitz/
[`merkle`]: https://docs.rs/hbss/latest/hbss/merkle/
[`lms-signature`]: https://docs.rs/lms-signature/
[`xmss`]: https://docs.rs/xmss/
[`slh-dsa`]: https://docs.rs/slh-dsa/
