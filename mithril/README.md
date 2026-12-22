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

**Research use only.** The upstream implementation is unaudited. Do not
use it with production keys.

This crate imports the signing code from [Tectonic Labs] at
[`7560adede0163d2f55ceb551611fdcfdb6598d4b`][source]. Its embedded ML-DSA
implementation uses RustCrypto's [`module-lattice`] for field and polynomial
arithmetic, number-theoretic transforms (NTTs), and coefficient encodings.
Mithril keeps its own hyperball sampler and threshold protocol.

The workspace currently pins `module-lattice` to a Git revision for the
shared NTT traits. Build this checkout from the `signatures` workspace
until a release of `module-lattice` includes them.

## Usage

- `mithril::thml_dsa::SigningParticipant` drives a participant through
  the signing rounds. The caller supplies message transport and handles
  retries.
- `mithril::ml_dsa` contains the embedded signature implementation.
- `mithril::ml_dsa::module_lattice` re-exports the shared types and traits
  under their original paths.
- `mithril::thml_dsa::threshold_keygen_from_seed` generates shares from
  a single seed. Tectonic's separate distributed key generation crate
  is outside this import.

The signing tests exercise 2-of-3 groups with ML-DSA-44, ML-DSA-65, and
ML-DSA-87. Run them from this directory with `cargo test --lib`.
The crate uses the Rust standard library.

## Benchmarks

Run the Criterion suite from the workspace root with
`cargo bench --locked -p mithril --bench mithril`. It covers ML-DSA-44,
ML-DSA-65, and ML-DSA-87 with 2-of-3 and 3-of-5 signing groups.

| Benchmark | Work per iteration |
| --- | --- |
| `keygen` | Generate the verifying key and all parties' shares from a seed. |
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
[`module-lattice`]: https://github.com/RustCrypto/KEMs/tree/master/module-lattice
[Efficient Threshold ML-DSA]: https://eprint.iacr.org/2026/013
[Tectonic Labs]: https://github.com/tectonic-labs/thmldsa-rs
[source]: https://github.com/tectonic-labs/thmldsa-rs/tree/7560adede0163d2f55ceb551611fdcfdb6598d4b/thml-dsa
[upstream manifest]: https://github.com/tectonic-labs/thmldsa-rs/blob/7560adede0163d2f55ceb551611fdcfdb6598d4b/thml-dsa/Cargo.toml
[LICENSE-MIT]: LICENSE-MIT
[NOTICE]: NOTICE
