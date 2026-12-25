//! Checks that the `zeroize` feature reaches the hash functions which process secrets
//! (`SK.seed` in `PRF`, `SK.prf` in `PRF_msg`).
//!
//! Mirrors `ml-kem/tests/zeroize.rs` (RustCrypto/KEMs#474) and the `ml-dsa` SHAKE check
//! (RustCrypto/signatures#1473).

#![cfg(feature = "zeroize")]

use hmac::EagerHash;
use sha2::{Sha256, Sha512};
use shake::Shake256;
use zeroize::ZeroizeOnDrop;

fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

#[test]
fn hash_states_are_zeroize_on_drop() {
    // SHAKE parameter sets: `PRF_msg` absorbs `SK.prf`, `PRF` absorbs `SK.seed`.
    assert_zeroize_on_drop::<Shake256>();

    // SHA2 parameter sets: `PRF` absorbs `SK.seed` into a buffered `Sha256` at categories
    // 3 and 5 (cloned from the cached `PK.seed` state); `Sha256` and `Sha512` also back
    // `PRF_msg` (`HMAC-SHA-256` / `HMAC-SHA-512`) and `H_msg` / `T_l` / `H`.
    assert_zeroize_on_drop::<Sha256>();
    assert_zeroize_on_drop::<Sha512>();

    // SHA2 parameter sets: `PRF_msg` is `HMAC-SHA-256`/`HMAC-SHA-512` keyed with `SK.prf`.
    // `hmac::Hmac` keeps the key-dependent inner and outer states as two `D::Core` values,
    // which are only wiped on drop when `sha2/zeroize` is enabled.
    assert_zeroize_on_drop::<<Sha256 as EagerHash>::Core>();
    assert_zeroize_on_drop::<<Sha512 as EagerHash>::Core>();
}
