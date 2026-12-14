# [RustCrypto]: Hash-Based Signature Utilities

[![Workspace Build Status][build-image]][build-link]
![Apache2/MIT licensed][license-image]
[![Project Chat][chat-image]][chat-link]

Pure Rust, `no_std` building blocks for implementing hash-based signature
schemes. The crate provides Winternitz one-time signature (WOTS) traits,
Merkle tree traversal and authentication paths, and a shared verifying key type.

For signing and verifying messages, consider implementations such as [`lms-signature`], [`xmss`], and
[`slh-dsa`].

## Cargo Features

No features are enabled by default.

- `spki` enables decoding verifying keys from SubjectPublicKeyInfo (SPKI).
- `alloc` enables DER encoding of verifying keys when used with `spki`.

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

[build-image]: https://github.com/RustCrypto/signatures/actions/workflows/workspace.yml/badge.svg
[build-link]: https://github.com/RustCrypto/signatures/actions/workflows/workspace.yml
[license-image]: https://img.shields.io/badge/license-Apache2.0/MIT-blue.svg
[chat-image]: https://img.shields.io/badge/zulip-join_chat-blue.svg
[chat-link]: https://rustcrypto.zulipchat.com/#narrow/stream/260048-signatures

[//]: # (links)

[RustCrypto]: https://github.com/RustCrypto
[`lms-signature`]: https://docs.rs/lms-signature/
[`xmss`]: https://docs.rs/xmss/
[`slh-dsa`]: https://docs.rs/slh-dsa/
