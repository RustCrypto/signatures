# [RustCrypto]: XMSS

[![crate][crate-image]][crate-link]
[![Docs][docs-image]][docs-link]
[![Build Status][build-image]][build-link]
![Apache2/MIT licensed][license-image]
[![Project Chat][chat-image]][chat-link]

Pure Rust, `no_std` implementation of the eXtended Merkle Signature Scheme (XMSS)
and its multi-tree variant (XMSS^MT).

The [`rfc`] module provides [RFC 8391] parameter sets. The [`nist`] module provides
[NIST SP 800-208] parameter sets.

## Security Notice

XMSS and XMSS^MT are stateful. Each signature consumes a one-time signing key.
If you persist a signing key, persist its advanced state before releasing each signature.
Restoring an earlier state or signing from multiple copies of the same state can reuse a
one-time key and compromise security.

This implementation has never been independently audited.

## Usage

This example uses the RFC 8391 XMSS-SHA2_10_256 parameter set. Generate each seed
independently with a cryptographic random number generator.

```no_run
use signature::{SignerMut, Verifier};
use xmss::{SigningKey, rfc::XmssSha2_10_256};

fn sign_and_verify(private_seed: [u8; 32], prf_seed: [u8; 32], public_seed: [u8; 32]) {
    let mut key = SigningKey::<XmssSha2_10_256>::new(
        private_seed.into(),
        prf_seed.into(),
        public_seed.into(),
        0,
    );
    let message = b"example";
    let signature = key.try_sign(message).expect("sign message");
    key.verifying_key
        .verify(message, &signature)
        .expect("verify signature");
}
```

## Cargo Features

No features are enabled by default.

- `spki` enables decoding verifying keys from SubjectPublicKeyInfo (SPKI).
- `alloc` enables DER encoding of verifying keys when used with `spki`.
- `rand_core` enables randomized signing and key generation from a caller-supplied RNG
  through the `Generate` trait from `crypto-common`.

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

[crate-image]: https://img.shields.io/crates/v/xmss?logo=rust
[crate-link]: https://crates.io/crates/xmss
[docs-image]: https://docs.rs/xmss/badge.svg
[docs-link]: https://docs.rs/xmss/
[build-image]: https://github.com/RustCrypto/signatures/actions/workflows/xmss.yml/badge.svg
[build-link]: https://github.com/RustCrypto/signatures/actions/workflows/xmss.yml
[license-image]: https://img.shields.io/badge/license-Apache2.0/MIT-blue.svg
[chat-image]: https://img.shields.io/badge/zulip-join_chat-blue.svg
[chat-link]: https://rustcrypto.zulipchat.com/#narrow/stream/260048-signatures

[//]: # (links)

[RustCrypto]: https://github.com/RustCrypto
[`rfc`]: https://docs.rs/xmss/latest/xmss/rfc/
[`nist`]: https://docs.rs/xmss/latest/xmss/nist/
[RFC 8391]: https://www.rfc-editor.org/rfc/rfc8391
[NIST SP 800-208]: https://csrc.nist.gov/pubs/sp/800/208/final
