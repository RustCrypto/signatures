# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

### Changed

- Use the workspace `shake` dependency. The public `MuBuilder`, `compute_mu`,
  and digest signing and verification APIs now use `shake::Shake256` in
  place of `sha3::Shake256`.
- Replace the `hashbrown` dependency with `std::collections::HashMap`, including
  the public `ThresholdSigningKey::shares` field.

### Removed

- Remove the `statrs` test dependency. The hyperball sampler's isotropy test
  now evaluates the standard normal CDF locally.
- Remove the `postcard` dependency and the `to_bytes` and `from_bytes`
  methods on `Round1BroadcastData`, `Round2BroadcastData`,
  `Round3BroadcastData`, and `SigningOutput`. The Serde implementations
  are unchanged. Applications that need the 0.0.1 wire format can call
  `postcard::to_allocvec(&message)` and `postcard::from_bytes(bytes)`
  directly.

### Fixed

- Remove the README's stale description of version 0.0.0 as an unreleased
  placeholder.

## 0.0.1 (2026-12-20)

### Added

- Initial RustCrypto release, importing Tectonic Labs' signing implementation
  at [`7560ade`]. Retain its sampler, protocol, and embedded ML-DSA and
  module-lattice code ([#1603]).

[`7560ade`]: https://github.com/tectonic-labs/thmldsa-rs/tree/7560adede0163d2f55ceb551611fdcfdb6598d4b/thml-dsa
[#1603]: https://github.com/RustCrypto/signatures/pull/1603
