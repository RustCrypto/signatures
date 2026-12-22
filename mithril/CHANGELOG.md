# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

### Added

- Add `AggregationKey` for threshold aggregation. Its `verifying_key()`
  method returns the group's standard ML-DSA verifying key. Construct an
  aggregation key from that verifying key on a separate coordinator.
- Check successful signatures with `ml-dsa` for all three parameter sets
  and both 2-of-3 and 3-of-5 groups. Only retry exhausted candidate sets.
- Add Criterion benchmarks for threshold key generation, each signing
  round, aggregation, and verification for all three ML-DSA parameter
  sets with 2-of-3 and 3-of-5 signing groups.

### Changed

- Replace the embedded ML-DSA implementation with the `ml-dsa` crate.
  `mithril::ml_dsa` now re-exports the crate, including its key and
  signature types. The `alloc`, `pkcs8`, `rand_core`, and `zeroize`
  features forward to `ml-dsa`.
- Key generation now returns an `AggregationKey` in place of the old
  verifying key. Pass it to `aggregate` or `aggregate_with_key`.
  `ThresholdSigningKey::aggregation_key` replaces the per-party `A_hat`
  field and shares public precomputations across the group.
- Replace the embedded module-lattice implementation with the shared
  `module-lattice` crate, re-exported under `mithril::module_lattice`.
- Accumulate matrix products by row and decode commitments one candidate
  at a time. Pack eight 23-bit coefficients into each 23-byte block.
  `Round1State::w_packed` and `Round2BroadcastData::w_packed` now share
  the same `Arc<[u8]>`, preserving the serialized bytes.
- Use the workspace `shake` dependency for the threshold protocol and
  read full SHAKE blocks when expanding matrices and secret shares.
- Replace the `hashbrown` dependency with `std::collections::HashMap`, including
  the public `ThresholdSigningKey::shares` field.

### Removed

- Remove the embedded signer, verifier, PKCS#8 implementation, parameter
  definitions, and duplicate test data. Use the upstream `ml_dsa::Keypair`
  trait and `ml_dsa::ExpandedSigningKey` for ordinary signing.
- Remove the `statrs` test dependency. The hyperball sampler's isotropy test
  now evaluates the standard normal CDF locally.
- Remove the `postcard` dependency and the `to_bytes` and `from_bytes`
  methods on `Round1BroadcastData`, `Round2BroadcastData`,
  `Round3BroadcastData`, and `SigningOutput`. Applications that need
  the 0.0.1 wire format can call
  `postcard::to_allocvec(&message)` and `postcard::from_bytes(bytes)`
  directly.

### Fixed

- Fix threshold hint generation by comparing the high bits of the joint
  commitment with the high bits reconstructed by the verifier. Verify
  signatures stored by 0.0.1 and regenerate any that fail.
- Remove the README's stale description of version 0.0.0 as an unreleased
  placeholder.

## 0.0.1 (2026-12-20)

### Added

- Initial RustCrypto release, importing Tectonic Labs' signing implementation
  at [`7560ade`]. Retain its sampler, protocol, and embedded ML-DSA and
  module-lattice code ([#1603]).

[`7560ade`]: https://github.com/tectonic-labs/thmldsa-rs/tree/7560adede0163d2f55ceb551611fdcfdb6598d4b/thml-dsa
[#1603]: https://github.com/RustCrypto/signatures/pull/1603
