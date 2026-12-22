# [RustCrypto]: Mithril

[![crate][crate-image]][crate-link]
[![Docs][docs-image]][docs-link]
[![Build Status][build-image]][build-link]
![MIT licensed][license-image]
![MSRV][rustc-image]
[![Project Chat][chat-image]][chat-link]

Experimental Rust implementation of [Mithril], a threshold signing
protocol that produces ML-DSA signatures. The protocol is described in
[Efficient Threshold ML-DSA] by Celi et al.

**Research use only.** This implementation is unaudited. Do not
use it with production keys.

The signing protocol comes from [Tectonic Labs] at
[`7560adede0163d2f55ceb551611fdcfdb6598d4b`][source]. RustCrypto's
[`ml-dsa`] provides the parameter sets, keys, signatures, and verifier.
Mithril uses [`module-lattice`] for the polynomial arithmetic and NTTs
needed to work with individual shares and commitments.

The workspace currently pins `module-lattice` to a Git revision for the
shared NTT traits. Build this checkout from the `signatures` workspace
until a release of `module-lattice` includes them.

## Usage

- `mithril::thml_dsa::SigningParticipant` drives a participant through
  the signing rounds. The caller supplies message transport and handles
  retries.
- `threshold_keygen_from_seed` returns an `AggregationKey` and the parties'
  shares. The seed determines every share. Tectonic's separate distributed
  key generation crate is outside this import.
- The coordinator calls `thml_dsa::aggregate` with the aggregation key,
  openings, and responses. If all candidates are rejected
  (`SigningError::SignatureGenerationFailed`), every party restarts at
  round one with fresh randomness.

### Verifying a signature

Give verifiers the group public key from `aggregation_key.verifying_key()`.
They only need the `ml-dsa` crate. The bytes in `SigningOutput::signature`
are a standard ML-DSA signature. Use the same parameter set, message, and
context as the signers.

```rust
use ml_dsa::{MlDsa65, Signature, VerifyingKey};

fn verify(
    key: &VerifyingKey<MlDsa65>,
    message: &[u8],
    context: &[u8],
    bytes: &[u8],
) -> bool {
    let Ok(signature) = Signature::<MlDsa65>::try_from(bytes) else {
        return false;
    };
    key.verify_with_context(message, context, &signature)
}
```

A coordinator that only has the group's ML-DSA public key can reconstruct
its public state once with `AggregationKey::from(verifying_key)`. The parties
and coordinator created by a single key generation share their public
precomputations. No signing shares are needed for aggregation.

Run `cargo test --release --test signing` from this directory to exercise
both paths with 2-of-3 and 3-of-5 groups for all three parameter sets.
Mithril requires the Rust standard library.

### Migrating from 0.0.1

- `mithril::ml_dsa` now re-exports the upstream crate. Import the shared
  arithmetic types from `mithril::module_lattice`. Use `SigningKey` for
  seed-based keys and `ExpandedSigningKey` for expanded signing operations.
  Use the `MlDsaParams` bound in place of the old `ParameterSet` trait.
- Pass the `AggregationKey` from key generation to the coordinator.
  Borrow its `VerifyingKey` for ordinary verification.
- `Round1State::w_packed` and `Round2BroadcastData::w_packed` now share
  an `Arc<[u8]>`. Use `bytes.into()` when constructing a message from a
  `Vec<u8>` and `message.w_packed.as_ref()` to borrow its bytes. The
  Serde representation is unchanged.
- Version 0.0.1 could produce signatures with incorrect hints. Verify
  stored signatures and regenerate any that fail. The group public key
  and signature encodings are unchanged.

See the [changelog](CHANGELOG.md) for changes to the Serde and share APIs.

## Benchmarks

Run the Criterion suite from the workspace root with
`cargo bench --locked -p mithril --bench mithril`. It covers ML-DSA-44,
ML-DSA-65, and ML-DSA-87 with 2-of-3 and 3-of-5 signing groups.

| Benchmark | Work per iteration |
| --- | --- |
| `keygen` | Generate the aggregation key and all parties' shares from a seed. |
| `round1` | Sample fresh commitments and hash them for one signer. |
| `round2` | Record the signers' hashes and reveal one signer's commitments. |
| `round3` | Check the openings and compute one signer's responses. |
| `aggregate` | Combine all signers' broadcasts into an encoded signature. |
| `verify` | Verify a decoded signature with the ML-DSA verifying key. |

Setup runs the three rounds for all active signers and verifies the resulting
signature. If no candidate succeeds, setup retries with fresh randomness.
The timings exclude setup, retries, and transport. Replaying round states
and using fixed seeds are strictly for benchmarking.

To compare one group across two revisions containing the benchmark, save
a baseline, switch revisions, and run the comparison in the same target
directory on the same machine.

```sh
cargo bench --locked -p mithril --bench mithril -- 'ML-DSA-65/2-of-3' --save-baseline before
cargo bench --locked -p mithril --bench mithril -- 'ML-DSA-65/2-of-3' --baseline before
```

## Minimum Supported Rust Version

Rust **1.91** or newer is required.

## License

The [upstream manifest] declares the MIT license. See [LICENSE-MIT]
and [NOTICE] for the terms and third-party attributions.

## Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this crate by you shall be licensed under the MIT license,
without any additional terms or conditions.

[crate-image]: https://img.shields.io/crates/v/mithril?logo=rust
[crate-link]: https://crates.io/crates/mithril
[docs-image]: https://docs.rs/mithril/badge.svg
[docs-link]: https://docs.rs/mithril/
[build-image]: https://github.com/RustCrypto/signatures/actions/workflows/mithril.yml/badge.svg
[build-link]: https://github.com/RustCrypto/signatures/actions/workflows/mithril.yml
[license-image]: https://img.shields.io/badge/license-MIT-blue.svg
[rustc-image]: https://img.shields.io/badge/rustc-1.91+-blue.svg
[chat-image]: https://img.shields.io/badge/zulip-join_chat-blue.svg
[chat-link]: https://rustcrypto.zulipchat.com/#narrow/stream/260048-signatures

[RustCrypto]: https://github.com/RustCrypto
[Mithril]: https://mithril-th.org/
[`ml-dsa`]: https://docs.rs/ml-dsa/
[`module-lattice`]: https://github.com/RustCrypto/KEMs/tree/master/module-lattice
[Efficient Threshold ML-DSA]: https://eprint.iacr.org/2026/013
[Tectonic Labs]: https://github.com/tectonic-labs/thmldsa-rs
[source]: https://github.com/tectonic-labs/thmldsa-rs/tree/7560adede0163d2f55ceb551611fdcfdb6598d4b/thml-dsa
[upstream manifest]: https://github.com/tectonic-labs/thmldsa-rs/blob/7560adede0163d2f55ceb551611fdcfdb6598d4b/thml-dsa/Cargo.toml
[LICENSE-MIT]: LICENSE-MIT
[NOTICE]: NOTICE
