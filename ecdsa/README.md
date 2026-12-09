# [RustCrypto]: ECDSA

[![crate][crate-image]][crate-link]
[![Docs][docs-image]][docs-link]
[![Build Status][build-image]][build-link]
![Apache2/MIT licensed][license-image]
![MSRV][rustc-image]
[![Project Chat][chat-image]][chat-link]

[Elliptic Curve Digital Signature Algorithm (ECDSA)][1] as specified in
[FIPS 186-4][2] (Digital Signature Standard).

[Documentation][docs-link]

## About

This crate provides generic ECDSA support which can be used in the following
ways:

- Generic implementation of ECDSA usable with the following crates:
  - [`k256`] (secp256k1)
  - [`p256`] (NIST P-256)
  - [`p384`] (NIST P-384)
- Other crates which provide their own complete implementations of ECDSA can
  also leverage the types from this crate to export ECDSA functionality in a
  generic, interoperable way by leveraging [`ecdsa::Signature`] with the
  [`signature::Signer`] and [`signature::Verifier`] traits.

## ⚠️ Security Warning

The ECDSA implementation contained in this crate has never been independently
audited for security!

This crate contains a generic implementation of ECDSA which must be
instantiated using a separate crate providing a concrete implementation of
arithmetic for a particular curve. It's possible timing variability can exist
in concrete curve implementations, and thus this crate's security can only be
properly assessed for a specific elliptic curve.

USE AT YOUR OWN RISK!

### 🚨WARNING: P-521 keys used with prehash signing may need to be rotated!

**Rotate a P-521 key before signing again if any signer used it with `ecdsa`
0.17.0-rc.23 or 0.17.0 to deterministically sign a prehash of 66 bytes or more,
or if you cannot rule out that use.**

**Keys used exclusively for ordinary P-521/SHA-512 signing can stay in use.**
`Signer::sign` hashes messages of any length to 64 bytes. The same guidance
applies if every prehash signed deterministically with the key was at most
65 bytes, including an unpadded SHA-512 digest passed to `sign_prehash`.

Check the resolved `ecdsa` version in `Cargo.lock` for each signer that shared
the key, including applications using `p521` 0.14.0.

The affected path includes `PrehashSigner::sign_prehash`,
`SigningKey::sign_prehash_recoverable`, and `DigestSigner` with a digest that
produces 66 bytes or more. Left-padding a SHA-512 digest to 66 bytes also
takes this path. Pass the original 64-byte digest to the prehash API.

On an affected version, an attacker who can obtain signatures on two specially
chosen long prehashes can force RFC 6979 nonce reuse and recover the key.
Constructing such a pair by choosing messages for a fixed cryptographic hash
would require two distinct digest outputs that RFC 6979 maps to the same nonce
input.

Across the upgrade, signing the same long prehash once with each version can
expose the key to anyone with both signatures and the prehash. For example,
this can happen with `DigestSigner` when the same key signs the same message
on both versions using SHAKE256 configured for 66 bytes of output. An old
signature on a specially chosen long prehash can also share a nonce with an
ordinary SHA-512 signature under the same key.

For keys requiring rotation, stop all old signers, update the resolved
`ecdsa` dependency to 0.17.1 or later, and resume signing with a fresh key.
Replace or revoke the old signing credential wherever it is trusted.

Fresh randomized signing avoids this deterministic nonce reuse. Old signatures
over long prehashes, including randomized signatures, can still fail
verification after the upgrade. See [the original report][p521-prehash].

## License

All crates licensed under either of

- [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0)
- [MIT license](https://opensource.org/licenses/MIT)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.

[//]: # (badges)

[crate-image]: https://img.shields.io/crates/v/ecdsa?logo=rust
[crate-link]: https://crates.io/crates/ecdsa
[docs-image]: https://docs.rs/ecdsa/badge.svg
[docs-link]: https://docs.rs/ecdsa/
[build-image]: https://github.com/RustCrypto/signatures/actions/workflows/ecdsa.yml/badge.svg
[build-link]: https://github.com/RustCrypto/signatures/actions/workflows/ecdsa.yml
[license-image]: https://img.shields.io/badge/license-Apache2.0/MIT-blue.svg
[rustc-image]: https://img.shields.io/badge/rustc-1.87+-blue.svg
[chat-image]: https://img.shields.io/badge/zulip-join_chat-blue.svg
[chat-link]: https://rustcrypto.zulipchat.com/#narrow/stream/260048-signatures

[//]: # (links)

[RustCrypto]: https://github.com/RustCrypto
[p521-prehash]: https://github.com/RustCrypto/signatures/issues/1450

[//]: # (footnotes)

[1]: https://en.wikipedia.org/wiki/Elliptic_Curve_Digital_Signature_Algorithm
[2]: https://csrc.nist.gov/publications/detail/fips/186/4/final

[//]: # (docs.rs definitions)

[`ecdsa::Signature`]: https://docs.rs/ecdsa/latest/ecdsa/struct.Signature.html
[`k256`]: https://docs.rs/k256
[`p256`]: https://docs.rs/p256
[`p384`]: https://docs.rs/p384
[`signature::Signer`]: https://docs.rs/signature/latest/signature/trait.Signer.html
[`signature::Verifier`]: https://docs.rs/signature/latest/signature/trait.Verifier.html
