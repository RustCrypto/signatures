//! Benchmark each phase of Mithril with the first T of N parties signing.
//! The fixed seeds and replayed round states are for benchmarking only.

use criterion::{criterion_group, criterion_main, Criterion};
use mithril::{
    get_threshold_params_for_type,
    thml_dsa::{
        aggregate, round1::round1, round2::round2, round3::round3, SigningError, SigningParams,
        ThmldsaVariantMarker,
    },
    threshold_keygen_from_seed, MlDsa44, MlDsa65, MlDsa87, Seed, Signature,
};
use rand::{rngs::StdRng, SeedableRng};
use std::hint::black_box;

fn bench<P: ThmldsaVariantMarker>(c: &mut Criterion, variant: &str, t: u8, n: u8) {
    let params = get_threshold_params_for_type::<P>(t, n).unwrap();
    let seed = Seed::from([0; 32]);
    let (pk, keys) = threshold_keygen_from_seed::<P>(&seed, &params).unwrap();
    let signers: Vec<_> = keys[..usize::from(t)]
        .iter()
        .map(|key| key.as_ref().unwrap())
        .collect();
    let signing = SigningParams {
        message: b"Mithril benchmark".to_vec(),
        context: Vec::new(),
        active_signers: (1 << t) - 1,
    };

    // All three rounds must belong to the same attempt. If aggregation rejects
    // every candidate, generate fresh commitments for the entire signing set.
    // Do this before timing so the cost of retries stays out of each phase.
    let mut rng = StdRng::from_seed([1; 32]);
    let (messages1, states1, messages2, states2, messages3, signature) = (0..64)
        .find_map(|_| {
            let (messages1, states1): (Vec<_>, Vec<_>) = signers
                .iter()
                .map(|sk| round1(sk, &params, &signing, &mut rng).unwrap())
                .unzip();
            let (messages2, states2): (Vec<_>, Vec<_>) = signers
                .iter()
                .zip(&states1)
                .map(|(sk, state)| round2(sk, &messages1, state, &signing, &params).unwrap())
                .unzip();
            let messages3: Vec<_> = signers
                .iter()
                .zip(&states1)
                .zip(&states2)
                .map(|((sk, first), second)| {
                    round3(sk, &messages2, first, second, &params, &signing).unwrap()
                })
                .collect();

            let output = match aggregate(&pk, &messages2, &messages3, &signing, &params) {
                Err(SigningError::SignatureGenerationFailed) => return None,
                result => result.unwrap(),
            };
            let signature = Signature::<P>::try_from(output.signature.as_slice()).unwrap();
            assert!(pk.verifying_key().verify_with_context(
                &signing.message,
                &signing.context,
                &signature
            ));
            Some((messages1, states1, messages2, states2, messages3, signature))
        })
        .expect("no valid signature in 64 attempts");

    let mut group = c.benchmark_group(format!("{variant}/{t}-of-{n}"));
    group.bench_function("keygen", |b| {
        b.iter(|| threshold_keygen_from_seed::<P>(black_box(&seed), &params).unwrap());
    });

    // Measure one participant with a complete set of incoming broadcasts.
    // Round one draws fresh randomness. Later rounds replay the valid transcript.
    let sk = signers[0];
    group.bench_function("round1", |b| {
        b.iter(|| round1(black_box(sk), &params, &signing, &mut rng).unwrap());
    });
    group.bench_function("round2", |b| {
        b.iter(|| round2(sk, black_box(&messages1), &states1[0], &signing, &params).unwrap());
    });
    group.bench_function("round3", |b| {
        b.iter(|| {
            round3(
                sk,
                black_box(&messages2),
                &states1[0],
                &states2[0],
                &params,
                &signing,
            )
            .unwrap()
        });
    });

    // The coordinator consumes every response. Verification starts with the
    // decoded signature, just as it would for an ordinary ML-DSA signature.
    group.bench_function("aggregate", |b| {
        b.iter(|| aggregate(&pk, &messages2, black_box(&messages3), &signing, &params).unwrap());
    });
    group.bench_function("verify", |b| {
        b.iter(|| {
            assert!(pk.verifying_key().verify_with_context(
                &signing.message,
                &signing.context,
                black_box(&signature)
            ))
        });
    });
    group.finish();
}

fn benchmarks(c: &mut Criterion) {
    for (t, n) in [(2, 3), (3, 5)] {
        bench::<MlDsa44>(c, "ML-DSA-44", t, n);
        bench::<MlDsa65>(c, "ML-DSA-65", t, n);
        bench::<MlDsa87>(c, "ML-DSA-87", t, n);
    }
}

criterion_group!(benches, benchmarks);
criterion_main!(benches);
