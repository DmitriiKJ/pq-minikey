//! Mutation tests: every cell the design claims to constrain is corrupted in turn and the
//! constraint check must notice. This does not prove soundness, but it catches constraints
//! that were forgotten or are gated by the wrong selector.

use std::ops::Range;
use std::panic::{catch_unwind, AssertUnwindSafe};

use minikey_preimage_stark::air::PreimageAir;
use minikey_preimage_stark::layout::*;
use minikey_preimage_stark::trace::{generate, public_values};
use p3_air::check_constraints;
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::KoalaBear;
use p3_matrix::dense::RowMajorMatrix;

type F = KoalaBear;

const MINIKEY: &[u8] = b"S6c56bnXQiBjk9mqSYE7ykVQ7NzrRy";

fn bits(off: usize, n: usize) -> Range<usize> {
    off..off + n
}
fn regs(off: usize, n: usize) -> Range<usize> {
    b::NUM + off..b::NUM + off + n
}

fn accepts(air: &PreimageAir<F>, trace: &RowMajorMatrix<F>, public: &[F]) -> bool {
    catch_unwind(AssertUnwindSafe(|| check_constraints(air, trace, public))).is_ok()
}

fn rng(seed: u64) -> impl FnMut(usize) -> usize {
    let mut state = seed;
    move |bound| {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        ((state >> 33) as usize) % bound
    }
}

#[test]
fn corrupted_cells_are_rejected() {
    let msg = [0xa5u8; 32];
    let air = PreimageAir::<F>::new(MINIKEY.len());
    let (trace, sk) = generate::<F>(MINIKEY, &msg).unwrap();
    let public = public_values::<F>(&sk, &msg);
    assert!(accepts(&air, &trace, &public));

    let rounds: Vec<usize> = (0..ROUNDS).collect();
    let regions: Vec<(&str, Vec<usize>, Range<usize>)> = vec![
        ("working state bits", rounds.clone(), bits(b::A, 128)),
        ("message word", rounds.clone(), bits(b::W, 32)),
        ("round carries", rounds.clone(), bits(b::CA_LO, 12)),
        ("schedule carries", (15..63).collect(), bits(b::CW_LO, 4)),
        ("c, d, g, h, maj, ch", rounds.clone(), regs(r::C, 12)),
        ("schedule accumulators", rounds, regs(r::PEND, 30)),
        ("final a", vec![FIN], bits(b::A, 32)),
        ("final e", vec![FIN], bits(b::E, 32)),
        ("output carries", vec![FIN], bits(b::FC, 16)),
        ("transaction digest", vec![BIND], regs(r::BINDV, 16)),
    ];

    std::panic::set_hook(Box::new(|_| {}));
    let mut next = rng(0x9e3779b97f4a7c15);
    let mut missed = Vec::new();
    let mut total = 0;
    for (name, rows, cols) in regions {
        for _ in 0..80 {
            let row = rows[next(rows.len())];
            let col = cols.start + next(cols.len());
            let mut bad = trace.clone();
            let cell = &mut bad.values[row * WIDTH + col];
            // Bits are flipped, registers nudged by one.
            *cell = if col < b::NUM { F::ONE - *cell } else { *cell + F::ONE };
            total += 1;
            if accepts(&air, &bad, &public) {
                missed.push(format!("{name} (row {row}, col {col})"));
            }
        }
    }
    let _ = std::panic::take_hook();
    assert!(missed.is_empty(), "{} of {total} corruptions went unnoticed:\n{}", missed.len(), missed.join("\n"));
}

#[test]
fn non_boolean_bits_are_rejected() {
    let msg = [0x3cu8; 32];
    let air = PreimageAir::<F>::new(MINIKEY.len());
    let (trace, sk) = generate::<F>(MINIKEY, &msg).unwrap();
    let public = public_values::<F>(&sk, &msg);

    std::panic::set_hook(Box::new(|_| {}));
    let mut next = rng(0x243f6a8885a308d3);
    let mut missed = Vec::new();
    for _ in 0..400 {
        let (row, col) = (next(N), next(b::NUM));
        let mut bad = trace.clone();
        bad.values[row * WIDTH + col] += F::TWO;
        if accepts(&air, &bad, &public) {
            missed.push(format!("row {row}, col {col}"));
        }
    }
    let _ = std::panic::take_hook();
    assert!(missed.is_empty(), "non-boolean values accepted:\n{}", missed.join("\n"));
}

#[test]
fn wrong_public_values_are_rejected() {
    let msg = [1u8; 32];
    let air = PreimageAir::<F>::new(MINIKEY.len());
    let (trace, sk) = generate::<F>(MINIKEY, &msg).unwrap();
    std::panic::set_hook(Box::new(|_| {}));
    for i in 0..NUM_PUBLIC {
        let mut public = public_values::<F>(&sk, &msg);
        public[i] += F::ONE;
        assert!(!accepts(&air, &trace, &public), "public value {i} is not bound");
    }
    let _ = std::panic::take_hook();
}

/// A trace for one length must not satisfy the AIR of the other: the padding is fixed.
#[test]
fn length_is_part_of_the_statement() {
    let msg = [2u8; 32];
    let (trace, sk) = generate::<F>(MINIKEY, &msg).unwrap();
    std::panic::set_hook(Box::new(|_| {}));
    let ok = accepts(&PreimageAir::<F>::new(22), &trace, &public_values::<F>(&sk, &msg));
    let _ = std::panic::take_hook();
    assert!(!ok);
}
