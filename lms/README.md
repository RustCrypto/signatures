# [RustCrypto]: Leighton-Micali Signatures

[![crate][crate-image]][crate-link]
[![Docs][docs-image]][docs-link]
[![Build Status][build-image]][build-link]
![Apache2/MIT licensed][license-image]
![MSRV][rustc-image]
[![Project Chat][chat-image]][chat-link]

Pure Rust, `no_std` implementation of [Leighton-Micali Hash-Based Signatures
(RFC 8554)](https://datatracker.ietf.org/doc/html/rfc8554), including LM-OTS,
single-tree LMS, and the Hierarchical Signature System (HSS).

## Security Notice

LMS and HSS are stateful. Each signature consumes a one-time key, and each
successful signing operation advances the signing state. If you persist a key,
save the advanced state before releasing each signature. Restoring an earlier
state or signing from multiple copies of the same state can reuse a one-time
key and compromise security.

For a stateless hash-based signature algorithm, see [SLH-DSA].

## Usage

Supply a cryptographic random number generator to generate an LMS key and sign
a message.

```rust
use digest::common::Generate;
use lms_signature::lms::{LmsSha256M32H5, SigningKey};
use signature::{Keypair, RandomizedSignerMut, Verifier, rand_core::TryCryptoRng};

fn sign_and_verify(rng: &mut impl TryCryptoRng) {
    let mut key = SigningKey::<LmsSha256M32H5>::try_generate_from_rng(rng).expect("generate key");
    let public_key = key.verifying_key();
    let signature = key.try_sign_with_rng(rng, b"example").expect("sign");
    public_key.verify(b"example", &signature).expect("verify");
}
```

The LMS parameter aliases default to 4-bit LM-OTS digits and also support widths
of 1, 2, and 8 bits. For example, `LmsSha256M32H5<8>` selects 8-bit digits.

## Cargo Features

No features are enabled by default.

- `spki` enables DER encoding and decoding of HSS verifying keys as SubjectPublicKeyInfo (SPKI).

## License

All crates licensed under either of

* [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0)
* [MIT license](https://opensource.org/licenses/MIT)

at your option.

## Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.

[//]: # (badges)

[crate-image]: https://img.shields.io/crates/v/lms-signature?logo=rust
[crate-link]: https://crates.io/crates/lms-signature
[docs-image]: https://docs.rs/lms-signature/badge.svg
[docs-link]: https://docs.rs/lms-signature/
[build-image]: https://github.com/RustCrypto/signatures/actions/workflows/lms.yml/badge.svg
[build-link]: https://github.com/RustCrypto/signatures/actions/workflows/lms.yml
[license-image]: https://img.shields.io/badge/license-Apache2.0/MIT-blue.svg
[rustc-image]: https://img.shields.io/badge/rustc-1.85+-blue.svg
[chat-image]: https://img.shields.io/badge/zulip-join_chat-blue.svg
[chat-link]: https://rustcrypto.zulipchat.com/#narrow/stream/260048-signatures

[//]: # (links)

[RustCrypto]: https://github.com/RustCrypto
[SLH-DSA]: https://github.com/RustCrypto/signatures/tree/master/slh-dsa
