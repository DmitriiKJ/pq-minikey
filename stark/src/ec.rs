//! secp256k1 helpers: limb representation and the fixed-base window table.
//!
//! Field elements are 256-bit integers split into 22 limbs of 12 bits (the top limb has 4
//! bits). 12 bits is the largest limb for which a 22-term sum of limb products stays below
//! the 31-bit prime of the proof field.

use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::ProjectivePoint;
use num_bigint::BigUint;
use num_traits::{One, Zero};

use crate::layout::NUM_ADDS;

pub const LIMB_BITS: usize = 12;
pub const NL: usize = 22;
pub const LIMB_BASE: i64 = 1 << LIMB_BITS;

/// Number of coefficients of a product of two limb polynomials.
pub const NC: usize = 2 * NL - 1;

/// The field prime p = 2^256 - 2^32 - 977 as a sparse polynomial in x = 2^12 with signed
/// coefficients: 16 x^21 - 256 x^2 - 977. Using this form instead of the 22 canonical
/// limbs keeps the `q * p` term of the reduction identity tiny.
pub const P_POLY: [(usize, i64); 3] = [(21, 16), (2, -256), (0, -977)];

/// 2^257 * p in the same form. Added to every reduction identity so that the quotient is
/// never negative.
pub const CP_POLY: [(usize, i64); 3] = [(42, 512), (23, -8192), (21, -31264)];

pub fn field_prime() -> BigUint {
    (BigUint::one() << 256) - (BigUint::one() << 32) - BigUint::from(977u32)
}

/// 2^257 * p.
pub fn offset_multiple() -> BigUint {
    field_prime() << 257
}

/// Splits a value below 2^264 into 22 limbs of 12 bits, least significant first.
pub fn to_limbs(v: &BigUint) -> [i64; NL] {
    let mut out = [0i64; NL];
    let digits = v.to_u64_digits();
    for (i, limb) in out.iter_mut().enumerate() {
        let bit = i * LIMB_BITS;
        let (word, shift) = (bit / 64, bit % 64);
        let mut x = digits.get(word).copied().unwrap_or(0) >> shift;
        if shift + LIMB_BITS > 64 {
            x |= digits.get(word + 1).copied().unwrap_or(0) << (64 - shift);
        }
        *limb = (x & (LIMB_BASE as u64 - 1)) as i64;
    }
    debug_assert!(v.bits() <= (NL * LIMB_BITS) as u64);
    out
}

/// Bit `i` of a value.
pub fn bit(v: &BigUint, i: usize) -> bool {
    v.bit(i as u64)
}

/// One entry of the window table in limb form: 22 limbs of x followed by 22 limbs of y.
pub type TableEntry = [i64; 2 * NL];

/// Affine point as integers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Affine {
    pub x: BigUint,
    pub y: BigUint,
}

fn affine_of(p: &ProjectivePoint) -> Affine {
    let enc = p.to_affine().to_encoded_point(false);
    Affine {
        x: BigUint::from_bytes_be(enc.x().expect("finite point")),
        y: BigUint::from_bytes_be(enc.y().expect("finite point")),
    }
}

/// `table[i][k-1] = k * 16^i * G` for every window `i` and every non-zero digit `k`.
pub fn window_table() -> Vec<[Affine; 15]> {
    let mut base = ProjectivePoint::GENERATOR;
    let mut out = Vec::with_capacity(NUM_ADDS);
    for _ in 0..NUM_ADDS {
        let mut acc = base;
        let entries: [Affine; 15] = core::array::from_fn(|_| {
            let a = affine_of(&acc);
            acc += base;
            a
        });
        out.push(entries);
        // After 15 additions `acc` is 16 * base.
        base = acc;
    }
    out
}

pub fn entry_limbs(a: &Affine) -> TableEntry {
    let mut out = [0i64; 2 * NL];
    out[..NL].copy_from_slice(&to_limbs(&a.x));
    out[NL..].copy_from_slice(&to_limbs(&a.y));
    out
}

/// Witness of one reduction identity
///
/// ```text
///     a * b + lin + 2^257 p  =  q * p          (over the integers)
/// ```
///
/// checked limb-wise: with every value written as a polynomial in x = 2^12, the left side
/// minus the right side is divisible by (x - 2^12), and `carries` are the coefficients of
/// that quotient.
pub struct Reduction {
    pub q: BigUint,
    pub carries: [i64; NC - 1],
}

/// Computes the quotient and carries. `a`, `b`, `lin` are limb vectors (possibly signed).
/// Panics if the identity does not hold, i.e. if `a * b + lin` is not a multiple of p.
pub fn reduce(a: &[i64; NL], b: &[i64; NL], lin: &[i64; NL]) -> Reduction {
    use num_bigint::BigInt;
    let eval = |limbs: &[i64; NL]| -> BigInt {
        limbs
            .iter()
            .rev()
            .fold(BigInt::zero(), |acc, &l| (acc << LIMB_BITS) + BigInt::from(l))
    };
    let p = BigInt::from(field_prime());
    let total = eval(a) * eval(b) + eval(lin) + BigInt::from(offset_multiple());
    let (q, rem) = num_integer::Integer::div_rem(&total, &p);
    assert!(rem.is_zero(), "reduction identity does not hold");
    let q = q.to_biguint().expect("quotient is non-negative by construction");
    assert!(q.bits() <= (NL * LIMB_BITS) as u64);
    let ql = to_limbs(&q);

    let coeffs = identity_coeffs(a, b, lin, &ql);
    let mut carries = [0i64; NC - 1];
    let mut prev = 0i64;
    for i in 0..NC - 1 {
        // c_i = w_{i-1} - 2^12 w_i
        let num = prev - coeffs[i];
        assert_eq!(num % LIMB_BASE, 0);
        carries[i] = num / LIMB_BASE;
        assert!(carries[i].abs() < 1 << 17, "carry out of range");
        prev = carries[i];
    }
    assert_eq!(coeffs[NC - 1], prev);
    Reduction { q, carries }
}

/// Coefficients of `a(x) b(x) + lin(x) + CP(x) - q(x) P(x)`.
pub fn identity_coeffs(a: &[i64; NL], b: &[i64; NL], lin: &[i64; NL], q: &[i64; NL]) -> [i64; NC] {
    let mut c = [0i64; NC];
    for i in 0..NL {
        for j in 0..NL {
            c[i + j] += a[i] * b[j];
        }
        c[i] += lin[i];
        for &(deg, coef) in &P_POLY {
            c[i + deg] -= q[i] * coef;
        }
    }
    for &(deg, coef) in &CP_POLY {
        c[deg] += coef;
    }
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_forms_evaluate_correctly() {
        let eval = |poly: &[(usize, i64)]| -> num_bigint::BigInt {
            poly.iter()
                .map(|&(d, c)| num_bigint::BigInt::from(c) << (d * LIMB_BITS))
                .sum()
        };
        assert_eq!(eval(&P_POLY), field_prime().into());
        assert_eq!(eval(&CP_POLY), offset_multiple().into());
    }

    #[test]
    fn table_starts_with_generator_multiples() {
        let t = window_table();
        assert_eq!(t.len(), NUM_ADDS);
        let g = affine_of(&ProjectivePoint::GENERATOR);
        assert_eq!(t[0][0], g);
        let g16 = affine_of(&(ProjectivePoint::GENERATOR * k256::Scalar::from(16u64)));
        assert_eq!(t[1][0], g16);
        let g48 = affine_of(&(ProjectivePoint::GENERATOR * k256::Scalar::from(48u64)));
        assert_eq!(t[1][2], g48);
    }

    #[test]
    fn limbs_roundtrip() {
        let v = field_prime() - BigUint::from(12345u32);
        let l = to_limbs(&v);
        let back = l.iter().rev().fold(BigUint::zero(), |acc, &x| (acc << LIMB_BITS) + BigUint::from(x as u64));
        assert_eq!(back, v);
        assert!(l[NL - 1] < 16);
    }
}
