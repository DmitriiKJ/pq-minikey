//! Mutation tests: every cell the design claims to constrain is corrupted in turn and the
//! constraint check must notice. This does not prove soundness, but it catches constraints
//! that were forgotten or are gated by the wrong selector.

use std::ops::Range;
use std::panic::{catch_unwind, AssertUnwindSafe};

use minikey_stark::air::MinikeyAir;
use minikey_stark::layout::*;
use minikey_stark::trace::{generate, public_values};
use p3_air::check_constraints;
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::KoalaBear;
use p3_matrix::dense::RowMajorMatrix;

type F = KoalaBear;

struct Region {
    name: &'static str,
    rows: Vec<usize>,
    cols: Range<usize>,
}

fn bits(off: usize, n: usize) -> Range<usize> {
    off..off + n
}
fn regs(off: usize, n: usize) -> Range<usize> {
    b::NUM + off..b::NUM + off + n
}

fn regions(trace: &RowMajorMatrix<F>) -> Vec<Region> {
    let cell = |row: usize, col: usize| trace.values[row * WIDTH + col].as_canonical_u32();
    let round_rows: Vec<usize> =
        [SHA_A, SHA_B1, SHA_B2].iter().flat_map(|&s| s..s + 64).collect();
    let sched_rows: Vec<usize> =
        [SHA_A, SHA_B1, SHA_B2].iter().flat_map(|&s| s + 15..s + 63).collect();
    let fin_rows = vec![FIN_A, FIN_B1, FIN_B2];
    let sha_all: Vec<usize> = round_rows.iter().chain(&fin_rows).copied().collect();

    // Windows that perform an addition: only there are the reduction witnesses constrained.
    let active: Vec<usize> = (0..NUM_ADDS)
        .map(|i| EC0 + ROWS_PER_ADD * i)
        .filter(|&row| cell(row, b::DA) == 1)
        .collect();
    assert!(active.len() > 40, "test key should exercise most windows");
    let witness_rows: Vec<usize> = active.iter().flat_map(|&r| [r, r + 3, r + 6]).collect();
    let carry_rows: Vec<usize> = active.iter().flat_map(|&r| [r + 1, r + 2, r + 4, r + 5, r + 7, r + 8]).collect();
    let high_carry_rows: Vec<usize> = active.iter().flat_map(|&r| [r + 2, r + 5, r + 8]).collect();
    let ec_all: Vec<usize> = (EC0..EO).collect();
    // The accumulator registers mean something once a point has been loaded.
    let started: Vec<usize> = ec_all.iter().copied().filter(|&r| cell(r, b::S) == 1).collect();
    let rmd_rows: Vec<usize> = (RM0..RF).collect();
    let rmd_all: Vec<usize> = (RM0..=RF).collect();

    vec![
        Region { name: "sha working state bits", rows: round_rows.clone(), cols: bits(b::A, 192) },
        Region { name: "sha final a", rows: fin_rows.clone(), cols: bits(b::A, 32) },
        Region { name: "sha final e", rows: fin_rows.clone(), cols: bits(b::E, 32) },
        Region { name: "sha message word", rows: round_rows.clone(), cols: bits(b::W, 32) },
        Region { name: "sha round carries", rows: round_rows.clone(), cols: bits(b::CA_LO, 12) },
        Region { name: "sha schedule carries", rows: sched_rows, cols: bits(b::CW_LO, 4) },
        Region { name: "sha d, h", rows: round_rows.clone(), cols: regs(r::D, 4) },
        Region { name: "sha schedule accumulators", rows: round_rows.clone(), cols: regs(r::PEND, 30) },
        Region { name: "sha chaining value", rows: sha_all, cols: regs(r::CH, 16) },
        Region { name: "sha digest (words 0-3)", rows: fin_rows.clone(), cols: bits(b::hout(0), 64) },
        Region { name: "sha digest (words 4-7)", rows: fin_rows.clone(), cols: bits(b::hout(64), 64) },
        Region { name: "sha digest carries", rows: fin_rows, cols: bits(b::FC, 16) },
        Region { name: "sha message registers", rows: (SHA_B1..=SHA_B2).collect(), cols: regs(r::MSG, 2) },
        Region { name: "sha message registers (queue)", rows: (SHA_B1..SHA_B1 + 15).collect(), cols: regs(r::MSG, 4) },
        Region { name: "ec value and quotient", rows: witness_rows, cols: bits(b::V, b::V_QUADS + b::Q_QUADS) },
        Region { name: "ec carries", rows: carry_rows.clone(), cols: bits(b::ECW, b::ECW_QUADS * b::ECW_PER_ROW) },
        Region { name: "ec value and quotient limbs", rows: carry_rows, cols: regs(r::VL, 44) },
        Region { name: "ec carry link", rows: high_carry_rows, cols: regs(r::WLINK, 1) },
        Region { name: "ec digit / flags", rows: ec_all.clone(), cols: bits(b::OH, 18) },
        Region { name: "ec accumulator", rows: started, cols: regs(r::X1, 44) },
        Region { name: "ec lambda", rows: active.iter().flat_map(|&r| r + 3..r + 9).collect(), cols: regs(r::LAM, 22) },
        Region { name: "ec x3", rows: active.iter().flat_map(|&r| r + 6..r + 9).collect(), cols: regs(r::X3, 22) },
        Region { name: "ec scalar register", rows: (EC0..EC0 + 9).collect(), cols: regs(r::SK, 11) },
        Region { name: "ec scalar register (head)", rows: ec_all, cols: regs(r::SK, 1) },
        Region { name: "ec-out bits", rows: vec![EO], cols: bits(b::XB, 2 * b::COORD_QUADS) },
        Region { name: "ec-out registers", rows: vec![EO], cols: regs(r::X1, 46) },
        Region { name: "ec-out started flag", rows: vec![EO], cols: bits(b::S, 1) },
        Region { name: "rmd line bits", rows: rmd_rows.clone(), cols: bits(b::RL, 268) },
        Region { name: "rmd state bits (final)", rows: vec![RF], cols: bits(b::RL + b::R_B, 96) },
        Region { name: "rmd state bits (final, right)", rows: vec![RF], cols: bits(b::RR + b::R_B, 96) },
        Region { name: "rmd output carries", rows: vec![RF], cols: bits(b::RFC, 20) },
        Region { name: "rmd registers", rows: rmd_all, cols: regs(r::RA_L, 24) },
        Region { name: "rmd message", rows: rmd_rows, cols: regs(r::XR, 16) },
        Region { name: "transaction digest", rows: vec![BIND], cols: regs(r::BINDV, 16) },
    ]
}

fn accepts(air: &MinikeyAir<F>, trace: &RowMajorMatrix<F>, public: &[F]) -> bool {
    catch_unwind(AssertUnwindSafe(|| check_constraints(air, trace, public))).is_ok()
}

#[test]
fn corrupted_cells_are_rejected() {
    let minikey = b"S6c56bnXQiBjk9mqSYE7ykVQ7NzrRy";
    let msg = [0xa5u8; 32];
    let air = MinikeyAir::<F>::new(minikey.len());
    let (trace, h160) = generate::<F>(minikey, &msg).unwrap();
    let public = public_values::<F>(&h160, &msg);
    assert!(accepts(&air, &trace, &public));

    std::panic::set_hook(Box::new(|_| {}));
    let mut state = 0x9e3779b97f4a7c15u64;
    let mut next = |bound: usize| -> usize {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        ((state >> 33) as usize) % bound
    };

    let mut missed = Vec::new();
    let mut total = 0;
    for region in regions(&trace) {
        for _ in 0..50 {
            let row = region.rows[next(region.rows.len())];
            let col = region.cols.start + next(region.cols.len());
            let mut bad = trace.clone();
            let cell = &mut bad.values[row * WIDTH + col];
            // Bits are flipped, base-4 digits and registers nudged by one (digits wrap, so
            // the corrupted value is still a valid digit and the range check cannot be
            // what rejects it).
            let quad_row = (EC0..=EO).contains(&row) || [FIN_A, FIN_B1, FIN_B2].contains(&row);
            *cell = if col < b::DUAL && quad_row {
                if *cell == F::from_u8(3) { F::ZERO } else { *cell + F::ONE }
            } else if col < b::NUM {
                F::ONE - *cell
            } else {
                *cell + F::ONE
            };
            total += 1;
            if accepts(&air, &bad, &public) {
                missed.push(format!("{} (row {row}, col {col})", region.name));
            }
        }
    }
    let _ = std::panic::take_hook();
    assert!(missed.is_empty(), "{} of {total} corruptions went unnoticed:\n{}", missed.len(), missed.join("\n"));
}

/// Columns of the digit pool hold base-4 digits only where the layout says so. Everywhere
/// else a 2 or a 3 must be rejected, and no column may hold a 4.
#[test]
fn out_of_range_digits_are_rejected() {
    let minikey = b"S6c56bnXQiBjk9mqSYE7ykVQ7NzrRy";
    let msg = [0x3cu8; 32];
    let air = MinikeyAir::<F>::new(minikey.len());
    let (trace, h160) = generate::<F>(minikey, &msg).unwrap();
    let public = public_values::<F>(&h160, &msg);

    let sha_rounds: Vec<usize> = [SHA_A, SHA_B1, SHA_B2].iter().flat_map(|&s| s..s + 64).collect();
    let fin_rows = vec![FIN_A, FIN_B1, FIN_B2];
    let ec_rows: Vec<usize> = (EC0..=EO).collect();
    // (name, rows, columns, what to add to the cell)
    let cases: Vec<(&str, Vec<usize>, Range<usize>, u8)> = vec![
        ("bit rows: sha", sha_rounds, 0..b::NUM, 2),
        ("bit rows: rmd", (RM0..=RF).collect(), 0..b::NUM, 2),
        ("bit rows: idle", (RF + 1..BIND).collect(), 0..b::NUM, 2),
        ("finalisation: a", fin_rows.clone(), bits(b::A, 32), 2),
        ("finalisation: e", fin_rows.clone(), bits(b::E, 32), 2),
        ("finalisation: carries", fin_rows.clone(), bits(b::FC, 16), 2),
        ("ec: digit and flags", ec_rows.clone(), bits(b::OH, 18), 2),
        ("ec: always-bit columns", ec_rows.clone(), b::DUAL..b::NUM, 2),
        ("ec: digit above 3", ec_rows, 0..b::DUAL, 4),
        ("finalisation: digit above 3", fin_rows, 0..b::DUAL, 4),
    ];

    std::panic::set_hook(Box::new(|_| {}));
    let mut state = 0x243f6a8885a308d3u64;
    let mut next = |bound: usize| -> usize {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        ((state >> 33) as usize) % bound
    };
    let mut missed = Vec::new();
    for (name, rows, cols, delta) in cases {
        for _ in 0..40 {
            let row = rows[next(rows.len())];
            let col = cols.start + next(cols.len());
            let mut bad = trace.clone();
            bad.values[row * WIDTH + col] += F::from_u8(delta);
            if accepts(&air, &bad, &public) {
                missed.push(format!("{name} (row {row}, col {col})"));
            }
        }
    }
    let _ = std::panic::take_hook();
    assert!(missed.is_empty(), "out-of-range digits accepted:\n{}", missed.join("\n"));
}

#[test]
fn wrong_public_values_are_rejected() {
    let minikey = b"S6c56bnXQiBjk9mqSYE7ykVQ7NzrRy";
    let msg = [1u8; 32];
    let air = MinikeyAir::<F>::new(minikey.len());
    let (trace, h160) = generate::<F>(minikey, &msg).unwrap();
    std::panic::set_hook(Box::new(|_| {}));
    for i in 0..NUM_PUBLIC {
        let mut public = public_values::<F>(&h160, &msg);
        public[i] += F::ONE;
        assert!(!accepts(&air, &trace, &public), "public value {i} is not bound");
    }
    let _ = std::panic::take_hook();
}
