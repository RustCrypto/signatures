#[cfg(test)]
use crate::algebra::{AlgebraExt, Decompose, high_bits_array};
use crate::{
    algebra::{BaseField, Elem, Polynomial, Vector, decompose_array_inline},
    param::{EncodedHint, SignatureParams},
};
#[cfg(test)]
use ctutils::{Choice, CtEq, CtGt, CtSelect};
use hybrid_array::{
    Array,
    typenum::{U256, Unsigned},
};
#[cfg(test)]
use module_lattice::montgomery;
use module_lattice::{Field, MaybeBox, Truncate};

/// Algorithm 39 `MakeHint`: computes hint bit indicating whether adding `z` to `r` alters the high
/// bits of `r`. Test reference for [`Hint::new`].
#[cfg(test)]
fn make_hint<TwoGamma2: Unsigned>(z: Elem, r: Elem) -> bool {
    let r1 = r.high_bits::<TwoGamma2>();
    let v1 = (r + z).high_bits::<TwoGamma2>();
    r1 != v1
}

/// Algorithm 40 `UseHint`: returns the high bits of `r` adjusted according to hint `h`.
///
/// All branches are replaced with constant-time selection to avoid
/// leaking information about `r0` through branch timing. Test reference for
/// [`Hint::use_hint`].
#[cfg(test)]
#[allow(clippy::integer_division_remainder_used, reason = "params are public")]
fn use_hint<TwoGamma2: Unsigned>(h: bool, r: Elem) -> Elem {
    let m: u32 = (BaseField::Q - 1) / TwoGamma2::U32;
    let (r1, r0) = r.decompose::<TwoGamma2>();
    let gamma2 = TwoGamma2::U32 / 2;

    // Compute both possible hint-adjusted results unconditionally
    let r1_inc = Elem::new((r1.0 + 1) % m);
    let r1_dec = Elem::new((r1.0 + m - 1) % m);

    // r0 is "positive" when r0 > 0 AND r0 <= gamma2
    let r0_positive = !r0.0.ct_eq(&0) & !r0.0.ct_gt(&gamma2);
    let hinted = Elem::new(u32::ct_select(&r1_dec.0, &r1_inc.0, r0_positive));

    // Apply hint only when h is set
    Elem::new(u32::ct_select(
        &r1.0,
        &hinted.0,
        Choice::from_u8_lsb(u8::from(h)),
    ))
}

/// Returns whether `w0 - cs2 + ct0` leaves `(-gamma2, gamma2]`, or equals `-gamma2` with a
/// nonzero `w1`, per coefficient. Out of line to keep its arrays off the signer's stack.
#[inline(never)]
fn hint_from_low_bits<TwoGamma2: Unsigned>(low: &Polynomial, w1: &Polynomial) -> Array<bool, U256> {
    let gamma2 = TwoGamma2::U32 >> 1;
    let minus_gamma2 = BaseField::Q - gamma2;
    // 1 where `low` stands for a value above `gamma2` or below `-gamma2`.
    let mut outside: [u32; 256] = core::array::from_fn(|j| {
        let x = low.0[j].0;
        (gamma2.wrapping_sub(x) & x.wrapping_sub(minus_gamma2)) >> 31
    });
    // 1 where `low` is `-gamma2` and `w1` is not zero.
    let mut edge: [u32; 256] = core::array::from_fn(|j| {
        let is_edge = (low.0[j].0 ^ minus_gamma2).wrapping_sub(1);
        (is_edge & w1.0[j].0.wrapping_neg()) >> 31
    });
    core::hint::black_box(&mut outside);
    core::hint::black_box(&mut edge);
    Array::from_fn(|j| outside[j] | edge[j] == 1)
}

/// Algorithm 39 `MakeHint` per coefficient. Test reference for [`hint_from_low_bits`].
#[cfg(test)]
fn make_hint_polynomial<TwoGamma2: Unsigned>(z: &Polynomial, r: &Polynomial) -> Array<bool, U256> {
    let r1 = high_bits_array::<TwoGamma2>(r.0.as_ref());
    let v1 = high_bits_array::<TwoGamma2>(montgomery::add(&r.0, &z.0).as_ref());
    // Both are below 44, so the negated xor has its top bit set exactly when they differ.
    Array::from_fn(|j| (r1[j] ^ v1[j]).wrapping_neg() >> 31 == 1)
}

/// Algorithm 40 `UseHint` applied in place to one polynomial.
#[inline(always)]
#[allow(clippy::integer_division_remainder_used, reason = "params are public")]
fn use_hint_inline<TwoGamma2: Unsigned>(h: &Array<bool, U256>, r: &mut Polynomial) {
    let m = (BaseField::Q - 1) / TwoGamma2::U32;
    let gamma2 = TwoGamma2::U32 / 2;
    let (r1, r0) = decompose_array_inline::<TwoGamma2>(r.0.as_ref());
    for (j, coeff) in r.0.iter_mut().enumerate() {
        let hinted = u32::from(h[j]);
        // r0 in (0, gamma2].
        let up = u32::from(r0[j].wrapping_sub(1) < gamma2);
        // r1 + 1 or r1 - 1, mod m.
        let moved = r1[j] + hinted * (up + (1 - up) * (m - 1));
        *coeff = Elem::new(moved - m * u32::from(moved >= m));
    }
}

/// [`use_hint_inline`], compiled for AVX2 as well and run that way where the CPU supports it.
/// Out of line to keep its arrays off the verifier's stack.
#[inline(never)]
fn use_hint_polynomial<TwoGamma2: Unsigned>(h: &Array<bool, U256>, r: &mut Polynomial) {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if crate::ntt::has_avx2() {
        #[target_feature(enable = "avx2")]
        fn avx2<TwoGamma2: Unsigned>(h: &Array<bool, U256>, r: &mut Polynomial) {
            use_hint_inline::<TwoGamma2>(h, r);
        }

        #[allow(unsafe_code)]
        // SAFETY: AVX2 support was detected above.
        unsafe {
            avx2::<TwoGamma2>(h, r);
        }
        return;
    }

    use_hint_inline::<TwoGamma2>(h, r);
}

#[derive(Clone, PartialEq, Debug)]
pub(crate) struct Hint<P>(pub MaybeBox<Array<Array<bool, U256>, P::K>>)
where
    P: SignatureParams;

impl<P> Default for Hint<P>
where
    P: SignatureParams,
{
    fn default() -> Self {
        Self(MaybeBox::new(Array::default()))
    }
}

impl<P> Hint<P>
where
    P: SignatureParams,
{
    /// Returns the hints of a signing attempt from `low = w0 - cs2 + ct0` and the high bits `w1`
    /// of `w`.
    ///
    /// Equals `MakeHint(-ct0, w - cs2 + ct0)` where `w0 - cs2` is below `gamma2 - beta` and `ct0`
    /// below `gamma2`, the two bounds signing checks.
    pub(crate) fn from_low_bits(low: &Vector<P::K>, w1: &Vector<P::K>) -> Self {
        Self(MaybeBox::new(Array::from_fn(|i| {
            hint_from_low_bits::<P::TwoGamma2>(&low.0[i], &w1.0[i])
        })))
    }

    /// Algorithm 39 `MakeHint` per coefficient. Test reference for [`Hint::from_low_bits`].
    #[cfg(test)]
    pub(crate) fn new(z: &Vector<P::K>, r: &Vector<P::K>) -> Self {
        Self(MaybeBox::new(Array::from_fn(|i| {
            make_hint_polynomial::<P::TwoGamma2>(&z.0[i], &r.0[i])
        })))
    }

    pub(crate) fn hamming_weight(&self) -> usize {
        self.0
            .iter()
            .map(|x| x.iter().filter(|x| **x).count())
            .sum()
    }

    pub(crate) fn use_hint(&self, r: &mut Vector<P::K>) {
        for (hint, poly) in self.0.iter().zip(r.0.iter_mut()) {
            use_hint_polynomial::<P::TwoGamma2>(hint, poly);
        }
    }

    pub(crate) fn bit_pack(&self) -> EncodedHint<P> {
        let mut y: EncodedHint<P> = Array::default();
        let mut index = 0;
        let omega = P::Omega::USIZE;
        for i in 0..P::K::U8 {
            let i_usize: usize = i.into();
            for j in 0..256 {
                if self.0[i_usize][j] {
                    y[index] = Truncate::truncate(j);
                    index += 1;
                }
            }

            y[omega + i_usize] = Truncate::truncate(index);
        }

        y
    }

    pub(crate) fn bit_unpack(y: &EncodedHint<P>) -> Option<Self> {
        let (indices, cuts) = P::split_hint(y);
        let cuts: Array<usize, P::K> = cuts.iter().map(|x| usize::from(*x)).collect();

        let indices: Array<usize, P::Omega> = indices.iter().map(|x| usize::from(*x)).collect();
        let max_cut: usize = cuts.iter().copied().max().expect("should have a maximum");

        // cuts must be monotonic but can repeat
        if !cuts.windows(2).all(|w| w[0] <= w[1])
            || max_cut > indices.len()
            || indices[max_cut..].iter().copied().max().unwrap_or(0) > 0
        {
            return None;
        }

        let mut h = Self::default();
        let mut start = 0;
        for (i, &end) in cuts.iter().enumerate() {
            let indices = &indices[start..end];

            // indices must be strictly increasing
            if !indices.windows(2).all(|w| w[0] < w[1]) {
                return None;
            }

            for &j in indices {
                h.0[i][j] = true;
            }

            start = end;
        }

        Some(h)
    }
}

#[cfg(test)]
#[allow(clippy::integer_division_remainder_used, reason = "tests")]
mod test {
    use super::*;
    use crate::{MlDsa44, MlDsa65, MlDsa87, ParameterSet};

    /// `SplitMix64` with a fixed seed per test.
    struct TestRng(u64);

    impl TestRng {
        fn below(&mut self, bound: u32) -> u32 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut x = self.0;
            x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            u32::try_from((x ^ (x >> 31)) % u64::from(bound)).expect("below bound")
        }

        /// Uniform, or within 3 of a `HighBits` boundary.
        fn near_boundaries<P: SignatureParams>(&mut self) -> Vector<P::K> {
            let (q, two_gamma2) = (BaseField::Q, P::TwoGamma2::U32);
            Vector::new(Array::from_fn(|_| {
                Polynomial::new(Array::from_fn(|_| {
                    if self.below(2) == 0 {
                        Elem::new(self.below(q))
                    } else {
                        let boundary = self.below(q / two_gamma2 + 1) * two_gamma2 + two_gamma2 / 2;
                        Elem::new((boundary + q - 3 + self.below(7)) % q)
                    }
                }))
            }))
        }

        /// Mostly `|z| < gamma2`, like `-c * t0`.
        fn small<P: SignatureParams>(&mut self) -> Vector<P::K> {
            let (q, two_gamma2) = (BaseField::Q, P::TwoGamma2::U32);
            Vector::new(Array::from_fn(|_| {
                Polynomial::new(Array::from_fn(|_| {
                    if self.below(8) == 0 {
                        Elem::new(self.below(q))
                    } else {
                        Elem::new((q - two_gamma2 / 2 + self.below(two_gamma2)) % q)
                    }
                }))
            }))
        }
    }

    /// `Hint::new` against the scalar `MakeHint`.
    #[test]
    fn hint_new_matches_make_hint() {
        fn check<P: SignatureParams>(seed: u64) {
            let mut rng = TestRng(seed);
            for _ in 0..16 {
                let (r, z) = (rng.near_boundaries::<P>(), rng.small::<P>());
                let hint = Hint::<P>::new(&z, &r);
                for i in 0..P::K::USIZE {
                    for j in 0..256 {
                        let expected = make_hint::<P::TwoGamma2>(z.0[i].0[j], r.0[i].0[j]);
                        assert_eq!(
                            hint.0[i][j], expected,
                            "seed {seed:#x}, poly {i}, coefficient {j}"
                        );
                    }
                }
            }
        }
        check::<MlDsa44>(0x4844_0044);
        check::<MlDsa65>(0x4844_0065);
        check::<MlDsa87>(0x4844_0087);
    }

    /// `Hint::use_hint` against the scalar `UseHint`.
    #[test]
    fn use_hint_matches_scalar() {
        fn check<P: SignatureParams>(seed: u64) {
            let mut rng = TestRng(seed);
            for _ in 0..16 {
                let r = rng.near_boundaries::<P>();
                let mut hint = Hint::<P>::default();
                for row in hint.0.iter_mut() {
                    for h in row.iter_mut() {
                        *h = rng.below(2) == 1;
                    }
                }
                let mut used = r.clone();
                hint.use_hint(&mut used);
                for i in 0..P::K::USIZE {
                    for j in 0..256 {
                        let expected = use_hint::<P::TwoGamma2>(hint.0[i][j], r.0[i].0[j]);
                        assert_eq!(
                            used.0[i].0[j], expected,
                            "seed {seed:#x}, poly {i}, coefficient {j}"
                        );
                    }
                }
            }
        }
        check::<MlDsa44>(0x5548_0044);
        check::<MlDsa65>(0x5548_0065);
        check::<MlDsa87>(0x5548_0087);
    }

    #[test]
    fn use_hint_arithmetic() {
        type TwoGamma2 = <MlDsa65 as ParameterSet>::TwoGamma2;
        let gamma2 = TwoGamma2::U32 / 2;
        let m = (BaseField::Q - 1) / TwoGamma2::U32;

        // h=false returns r1 unchanged
        let r = Elem::new(1000);
        let (expected_r1, _) = r.decompose::<TwoGamma2>();
        assert_eq!(use_hint::<TwoGamma2>(false, r), expected_r1);

        // h=true with positive r0: increment r1 mod m
        for test_r in 1..TwoGamma2::U32 {
            let r = Elem::new(test_r);
            let (r1, r0) = r.decompose::<TwoGamma2>();
            if r0.0 > 0 && r0.0 <= gamma2 {
                let result = use_hint::<TwoGamma2>(true, r);
                assert_eq!(result, Elem::new((r1.0 + 1) % m));
                break;
            }
        }

        // h=true with negative r0: decrement r1
        for test_r in (BaseField::Q - TwoGamma2::U32)..BaseField::Q {
            let r = Elem::new(test_r);
            let (r1, r0) = r.decompose::<TwoGamma2>();
            if r0.0 >= BaseField::Q - gamma2 {
                let result = use_hint::<TwoGamma2>(true, r);
                assert_eq!(result, Elem::new((r1.0 + m - 1) % m));
                break;
            }
        }

        // Test modular wrapping at m-1
        let r_at_max = Elem::new(TwoGamma2::U32 * (m - 1) + 1);
        let (r1_max, r0_max) = r_at_max.decompose::<TwoGamma2>();
        if r1_max.0 == m - 1 && r0_max.0 > 0 && r0_max.0 <= gamma2 {
            assert_eq!(use_hint::<TwoGamma2>(true, r_at_max).0, 0);
        }

        // Test with r=1
        let r_one = Elem::new(1);
        let (r1_one, _) = r_one.decompose::<TwoGamma2>();
        assert_eq!(use_hint::<TwoGamma2>(true, r_one).0, (r1_one.0 + 1) % m);

        // Test with r=Q-1
        let r_qm1 = Elem::new(BaseField::Q - 1);
        let (r1_qm1, r0_qm1) = r_qm1.decompose::<TwoGamma2>();
        if r0_qm1.0 >= BaseField::Q - gamma2 {
            assert_eq!(use_hint::<TwoGamma2>(true, r_qm1).0, (r1_qm1.0 + m - 1) % m);
        }
    }

    #[test]
    fn use_hint_m_wraparound() {
        type TwoGamma2 = <MlDsa65 as ParameterSet>::TwoGamma2;
        let m = (BaseField::Q - 1) / TwoGamma2::U32;

        let r_base = TwoGamma2::U32 * (m - 1);
        for offset in 1..100 {
            let r = Elem::new(r_base + offset);
            let (r1, r0) = r.decompose::<TwoGamma2>();
            if r1.0 == m - 1 && r0.0 > 0 && r0.0 <= TwoGamma2::U32 / 2 {
                assert_eq!(use_hint::<TwoGamma2>(true, r).0, 0);
                return;
            }
        }
        panic!("Could not find suitable test value");
    }

    #[test]
    fn use_hint_r0_is_zero() {
        type TwoGamma2 = <MlDsa65 as ParameterSet>::TwoGamma2;
        let m = (BaseField::Q - 1) / TwoGamma2::U32;
        let r = Elem::new(0);
        let (r1, r0) = r.decompose::<TwoGamma2>();
        assert_eq!(r0.0, 0);

        let result = use_hint::<TwoGamma2>(true, r);
        assert_eq!(result, Elem::new((r1.0 + m - 1) % m));
    }

    #[test]
    fn use_hint_threshold() {
        type TwoGamma2 = <MlDsa65 as ParameterSet>::TwoGamma2;
        let gamma2 = TwoGamma2::U32 / 2;
        let m = (BaseField::Q - 1) / TwoGamma2::U32;

        let threshold = BaseField::Q - gamma2;
        for test_r in (threshold - 100)..(threshold + 100) {
            if test_r >= BaseField::Q {
                continue;
            }
            let r = Elem::new(test_r);
            let (r1, r0) = r.decompose::<TwoGamma2>();
            if r0.0 == threshold {
                let expected = (r1.0 + m - 1) % m;
                assert_eq!(use_hint::<TwoGamma2>(true, r).0, expected);
                return;
            }
        }
    }

    #[test]
    fn decompose_produces_valid_r0() {
        type TwoGamma2 = <MlDsa65 as ParameterSet>::TwoGamma2;
        let gamma2 = TwoGamma2::U32 / 2;

        for test_r in [
            0,
            1000,
            BaseField::Q / 2,
            BaseField::Q - 1000,
            BaseField::Q - 1,
        ] {
            let r = Elem::new(test_r);
            let (r1, r0) = r.decompose::<TwoGamma2>();

            let in_positive_range = r0.0 <= gamma2;
            let in_negative_range = r0.0 >= BaseField::Q - gamma2;
            assert!(in_positive_range || in_negative_range);

            let reconstructed = TwoGamma2::U32 * r1.0 + r0.0;
            assert_eq!(reconstructed % BaseField::Q, test_r % BaseField::Q);
        }
    }

    #[test]
    fn make_hint_correctness() {
        type TwoGamma2 = <MlDsa65 as ParameterSet>::TwoGamma2;

        for test_r in [0, 1000, BaseField::Q / 2, BaseField::Q - 1] {
            let r = Elem::new(test_r);
            let r1 = r.high_bits::<TwoGamma2>();

            assert!(!make_hint::<TwoGamma2>(Elem::new(0), r));

            for test_z in [0, 1, TwoGamma2::U32 / 2, TwoGamma2::U32] {
                let z = Elem::new(test_z);
                let h = make_hint::<TwoGamma2>(z, r);
                let v1 = (r + z).high_bits::<TwoGamma2>();
                assert_eq!(h, r1 != v1);
            }
        }
    }

    #[test]
    fn hint_round_trip() {
        fn test<P: SignatureParams + PartialEq + core::fmt::Debug>() {
            let mut h = Hint::<P>::default();
            for i in 0..P::K::USIZE {
                if i < h.0.len() {
                    h.0[i][0] = true;
                    h.0[i][10] = true;
                    if i > 0 {
                        h.0[i][i * 5] = true;
                    }
                }
            }
            let packed = h.bit_pack();
            let unpacked = Hint::<P>::bit_unpack(&packed).unwrap();
            assert_eq!(h, unpacked);
        }
        test::<MlDsa44>();
        test::<MlDsa65>();
    }

    fn spec_use_hint(h: bool, r: i64, two_gamma2: i64) -> i64 {
        let m = (i64::from(BaseField::Q) - 1) / two_gamma2;
        let (r1, r0) = crate::algebra::test::spec_decompose(r, two_gamma2);
        match (h, r0 > 0) {
            (true, true) => (r1 + 1).rem_euclid(m),
            (true, false) => (r1 - 1).rem_euclid(m),
            (false, _) => r1,
        }
    }

    fn use_hint_matches_fips204<M: Unsigned>() {
        for r in 0..BaseField::Q {
            for h in [false, true] {
                let expected = spec_use_hint(h, i64::from(r), M::I64);
                let actual = use_hint::<M>(h, Elem::new(r));
                assert_eq!(i64::from(actual.0), expected, "r = {r}, h = {h}");
            }
        }
    }

    #[test]
    fn use_hint_matches_fips204_for_every_field_element_and_hint() {
        use_hint_matches_fips204::<<MlDsa44 as ParameterSet>::TwoGamma2>();
        use_hint_matches_fips204::<<MlDsa65 as ParameterSet>::TwoGamma2>();
    }

    fn make_hint_agrees_with_use_hint<M: Unsigned>() {
        let two_gamma2 = M::I64;
        for r in (0..BaseField::Q).step_by(97) {
            for z in [1, two_gamma2 / 2 - 1, two_gamma2 / 2] {
                for z in [z, -z] {
                    let z =
                        Elem::new(u32::try_from(z.rem_euclid(i64::from(BaseField::Q))).unwrap());
                    let r = Elem::new(r);
                    let h = make_hint::<M>(z, r);
                    assert_eq!(
                        use_hint::<M>(h, r),
                        (r + z).high_bits::<M>(),
                        "r = {r:?}, z = {z:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn hint_recovers_high_bits_of_the_shifted_value() {
        make_hint_agrees_with_use_hint::<<MlDsa44 as ParameterSet>::TwoGamma2>();
        make_hint_agrees_with_use_hint::<<MlDsa65 as ParameterSet>::TwoGamma2>();
    }

    fn use_hint_polynomial_matches_fips204<M: Unsigned>() {
        for h in [false, true] {
            let hints = Array::<bool, U256>::from_fn(|_| h);
            let mut next = 0u32;
            while next < BaseField::Q {
                let r = Polynomial::new(Array::from_fn(|_| {
                    let v = next.min(BaseField::Q - 1);
                    next += 1;
                    Elem::new(v)
                }));
                let mut used = r.clone();
                use_hint_polynomial::<M>(&hints, &mut used);
                for (x, y) in r.0.iter().zip(used.0.iter()) {
                    let expected = spec_use_hint(h, i64::from(x.0), M::I64);
                    assert_eq!(i64::from(y.0), expected, "r = {}, h = {h}", x.0);
                }
            }
        }
    }

    #[test]
    fn use_hint_polynomial_matches_fips204_for_every_field_element_and_hint() {
        use_hint_polynomial_matches_fips204::<<MlDsa44 as ParameterSet>::TwoGamma2>();
        use_hint_polynomial_matches_fips204::<<MlDsa65 as ParameterSet>::TwoGamma2>();
    }

    fn consecutive(next: &mut u32) -> Polynomial {
        Polynomial::new(Array::from_fn(|_| {
            let x = (*next).min(BaseField::Q - 1);
            *next += 1;
            Elem::new(x)
        }))
    }

    fn constant(x: i64) -> Polynomial {
        let q = i64::from(BaseField::Q);
        let x = Elem::new(u32::try_from(x.rem_euclid(q)).unwrap());
        Polynomial::new(Array::from_fn(|_| x))
    }

    fn signing_from_low_bits_matches_fips204<P: SignatureParams>() {
        use crate::algebra::{
            decompose,
            test::{add, sub},
        };
        use hybrid_array::typenum::U1;

        let vector = |p: Polynomial| Vector::<U1>::new(Array::from([p]));
        let (beta, gamma2) = (i64::from(P::BETA), i64::from(P::Gamma2::U32));
        let cs2_values = [-beta, -1, 0, 1, beta];
        let ct0_values = [1 - gamma2, -beta, -1, 0, 1, beta, gamma2 - 1];

        let mut next = 0;
        while next < BaseField::Q {
            let w = vector(consecutive(&mut next));
            let mut w0 = w.clone();
            let mut w1 = Vector::<U1>::default();
            decompose::<U1, P::TwoGamma2>(&mut w1, &mut w0);
            for cs2 in cs2_values {
                let cs2 = vector(constant(cs2));
                let r0 = sub(&w0, &cs2);
                let w_cs2 = sub(&w, &cs2);
                let expected_r0 = w_cs2.low_bits::<P::TwoGamma2>();

                let mut is_accepted = [false; 256];
                for (j, is_accepted) in is_accepted.iter_mut().enumerate() {
                    let (r0, expected) = (r0.0[0].0[j], expected_r0.0[0].0[j]);
                    *is_accepted = r0.infinity_norm() < P::GAMMA2_MINUS_BETA;
                    assert_eq!(
                        *is_accepted,
                        expected.infinity_norm() < P::GAMMA2_MINUS_BETA,
                        "w = {}",
                        w.0[0].0[j].0
                    );
                    assert!(!*is_accepted || r0 == expected, "w = {}", w.0[0].0[j].0);
                }

                for ct0 in ct0_values {
                    let ct0 = vector(constant(ct0));
                    let low = add(&r0, &ct0);
                    let hint = hint_from_low_bits::<P::TwoGamma2>(&low.0[0], &w1.0[0]);
                    let (z, r) = (-&ct0, add(&w_cs2, &ct0));
                    let expected = make_hint_polynomial::<P::TwoGamma2>(&z.0[0], &r.0[0]);
                    for j in (0..256).filter(|j| is_accepted[*j]) {
                        assert_eq!(hint[j], expected[j], "w = {}", w.0[0].0[j].0);
                    }
                }
            }
        }
    }

    #[test]
    fn signing_from_low_bits_matches_fips204_for_every_field_element() {
        signing_from_low_bits_matches_fips204::<MlDsa44>();
        signing_from_low_bits_matches_fips204::<MlDsa65>();
        signing_from_low_bits_matches_fips204::<MlDsa87>();
    }

    fn make_hint_polynomial_matches_fips204<M: Unsigned>() {
        let q = i64::from(BaseField::Q);
        let two_gamma2 = M::I64;
        let high = |x: i64| crate::algebra::test::spec_decompose(x.rem_euclid(q), two_gamma2).0;
        for z in [1, two_gamma2 / 2 - 1, two_gamma2 / 2] {
            for z in [z, -z] {
                let zp = Polynomial::new(Array::from_fn(|_| {
                    Elem::new(u32::try_from(z.rem_euclid(q)).unwrap())
                }));
                let mut next = 0u32;
                while next < BaseField::Q {
                    let r = Polynomial::new(Array::from_fn(|_| {
                        let v = next.min(BaseField::Q - 1);
                        next += 1;
                        Elem::new(v)
                    }));
                    let hints = make_hint_polynomial::<M>(&zp, &r);
                    for (x, h) in r.0.iter().zip(hints.iter()) {
                        let x = i64::from(x.0);
                        assert_eq!(*h, high(x) != high(x + z), "r = {x}, z = {z}");
                    }
                }
            }
        }
    }

    #[test]
    fn make_hint_polynomial_matches_fips204_for_every_field_element() {
        make_hint_polynomial_matches_fips204::<<MlDsa44 as ParameterSet>::TwoGamma2>();
        make_hint_polynomial_matches_fips204::<<MlDsa65 as ParameterSet>::TwoGamma2>();
    }
}
