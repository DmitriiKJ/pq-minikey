//! The constraints.
//!
//! Every constraint is multiplied by a periodic selector that is 1 on the rows it applies
//! to, so no constraint needs the framework's first-row / transition selectors. The last
//! row is idle, which makes the wrap-around from the last row to the first harmless.
//!
//! Maximum degree is 5, so the quotient has 4 chunks and the blowup factor must be at least
//! 4. Two kinds of constraint reach it: a gated product of a limb of lambda and a table limb
//! selected by a one-hot digit, and the range check of the digit pool (see `layout`).

use std::borrow::Cow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};

use crate::consts::*;
use crate::ec::{CP_POLY, LIMB_BITS, NC, NL, P_POLY};
use crate::layout::*;
use crate::periodic;

pub struct MinikeyAir<F> {
    periodic: Vec<Vec<F>>,
    pub minikey_len: usize,
}

impl<F: Field> MinikeyAir<F> {
    pub fn new(minikey_len: usize) -> Self {
        let periodic = periodic::build(minikey_len)
            .into_iter()
            .map(|col| col.into_iter().map(F::from_u32).collect())
            .collect();
        Self { periodic, minikey_len }
    }
}

impl<F: Field> BaseAir<F> for MinikeyAir<F> {
    fn width(&self) -> usize {
        WIDTH
    }
    fn num_periodic_columns(&self) -> usize {
        p::NUM
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        Cow::Borrowed(&self.periodic)
    }
    fn num_public_values(&self) -> usize {
        NUM_PUBLIC
    }
    /// Columns whose next-row value appears in some constraint. The rest (most of the wide
    /// EC witness) is opened at one point instead of two.
    fn main_next_row_columns(&self) -> Vec<usize> {
        // Digit pool: SHA-256 working state and schedule word (which also covers the output
        // digits of the finalisation row), RIPEMD-160 state of both lines, the EC digit and
        // flags, and the carries of the finalisation row. Registers: all of them.
        let sha = b::A..b::W + 32;
        let rmd = (b::RL + b::R_B..b::RL + b::R_D + 32).chain(b::RR + b::R_B..b::RR + b::R_D + 32);
        let ec = b::OH..b::DA + 1;
        let fin = b::FC..b::FC + 16;
        let mut cols: Vec<usize> = sha.chain(rmd).chain(ec).chain(fin).chain(b::NUM..WIDTH).collect();
        cols.sort_unstable();
        cols.dedup();
        cols
    }
}

fn konst<E: PrimeCharacteristicRing>(v: i64) -> E {
    if v >= 0 { E::from_u64(v as u64) } else { -E::from_u64(v.unsigned_abs()) }
}

/// Weighted sum of bits, least significant first.
fn pack<E: PrimeCharacteristicRing>(bits: &[E]) -> E {
    bits.iter()
        .enumerate()
        .fold(E::ZERO, |acc, (i, b)| acc + b.clone() * E::from_u64(1 << i))
}

/// Weighted sum of base-4 digits, least significant first.
fn pack4<E: PrimeCharacteristicRing>(quads: &[E]) -> E {
    quads
        .iter()
        .enumerate()
        .fold(E::ZERO, |acc, (i, q)| acc + q.clone() * E::from_u64(1 << (2 * i)))
}

/// A 32-bit word given by its bits, as (lo, hi) 16-bit limbs.
fn limbs16<E: PrimeCharacteristicRing>(bits: &[E]) -> [E; 2] {
    [pack(&bits[..16]), pack(&bits[16..32])]
}

fn xor2<E: PrimeCharacteristicRing>(a: &E, b: &E) -> E {
    a.clone() + b.clone() - (a.clone() * b.clone()).double()
}

fn xor3<E: PrimeCharacteristicRing>(a: &E, b: &E, c: &E) -> E {
    let ab = a.clone() * b.clone();
    let pair = ab.clone() + b.clone() * c.clone() + a.clone() * c.clone();
    a.clone() + b.clone() + c.clone() - pair.double() + (ab * c.clone()).double().double()
}

/// Coefficients of `a(x) b(x) + lin(x) + CP(x) - q(x) P(x)` as expressions.
fn reduction_coeffs<E: PrimeCharacteristicRing>(a: &[E], b: &[E], lin: &[E], q: &[E]) -> Vec<E> {
    let mut c: Vec<E> = (0..NC).map(|_| E::ZERO).collect();
    for i in 0..NL {
        for j in 0..NL {
            c[i + j] = c[i + j].clone() + a[i].clone() * b[j].clone();
        }
        c[i] = c[i].clone() + lin[i].clone();
        for &(deg, coef) in &P_POLY {
            c[i + deg] = c[i + deg].clone() - q[i].clone() * konst::<E>(coef);
        }
    }
    for &(deg, coef) in &CP_POLY {
        c[deg] = c[deg].clone() + konst::<E>(coef);
    }
    c
}

/// Asserts `a * b + lin + 2^257 p - q p == 0` over the integers, limb by limb: the
/// coefficient polynomial must equal `(x - 2^12) * w(x)`, i.e.
/// `c_i = w_{i-1} - 2^12 w_i` with `w_{-1} = w_{NC-1} = 0`.
///
/// The 43 equations are spread over two rows. `low` is the gate of the row holding
/// carries `0..21` and checking equations `0..21`; `high` is the gate of the row holding
/// carries `21..42` and checking the rest, which receives carry 20 through `link`.
fn assert_reduction<AB: AirBuilder>(
    builder: &mut AB,
    low: &AB::Expr,
    high: &AB::Expr,
    a: &[AB::Expr],
    b: &[AB::Expr],
    lin: &[AB::Expr],
    q: &[AB::Expr],
    carries: &[AB::Expr],
    link: &AB::Expr,
) {
    let c = reduction_coeffs(a, b, lin, q);
    let base = AB::Expr::from_u64(1 << LIMB_BITS);
    let per_row = carries.len();
    for (i, coeff) in c.iter().enumerate() {
        let (gate, e) = if i < per_row {
            let prev = if i > 0 { carries[i - 1].clone() } else { AB::Expr::ZERO };
            (low, coeff.clone() - prev + carries[i].clone() * base.clone())
        } else {
            let prev = if i == per_row { link.clone() } else { carries[i - per_row - 1].clone() };
            let cur = if i < NC - 1 { carries[i - per_row].clone() * base.clone() } else { AB::Expr::ZERO };
            (high, coeff.clone() - prev + cur)
        };
        builder.assert_zero(gate.clone() * e);
    }
}

impl<AB: AirBuilder> Air<AB> for MinikeyAir<AB::F>
where
    AB::F: Field,
{
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let (cur, nxt) = (main.current_slice(), main.next_slice());
        let per: Vec<AB::Expr> = builder.periodic_values().iter().map(|&v| v.into()).collect();
        let pubs: Vec<AB::Expr> = builder.public_values().iter().map(|&v| v.into()).collect();

        let lb = |i: usize| -> AB::Expr { cur[i].into() };
        let nb = |i: usize| -> AB::Expr { nxt[i].into() };
        let lr = |i: usize| -> AB::Expr { cur[b::NUM + i].into() };
        let nr = |i: usize| -> AB::Expr { nxt[b::NUM + i].into() };
        let lbits = |off: usize, n: usize| -> Vec<AB::Expr> { (0..n).map(|i| lb(off + i)).collect() };
        let nbits = |off: usize, n: usize| -> Vec<AB::Expr> { (0..n).map(|i| nb(off + i)).collect() };
        let k = |v: i64| -> AB::Expr { konst::<AB::Expr>(v) };
        let two16 = AB::Expr::from_u64(1 << 16);

        // Every column of the digit pool holds a bit, except that the first `b::DUAL` columns
        // hold a base-4 digit on the rows marked by QROW:
        //   c (c - 1) (QROW (c - 2)(c - 3) + 1 - QROW) = 0.
        let qrow = per[p::QROW].clone();
        for i in 0..b::DUAL {
            let c = lb(i);
            let boolean = c.clone() * (c.clone() - AB::Expr::ONE);
            let rest = (c.clone() - k(2)) * (c - k(3));
            builder.assert_zero(boolean * (qrow.clone() * (rest - AB::Expr::ONE) + AB::Expr::ONE));
        }
        for i in b::DUAL..b::NUM {
            builder.assert_bool(cur[i]);
        }

        // =====================================================================
        // SHA-256
        // =====================================================================
        {
            let rnd = per[p::RND].clone();
            let a = lbits(b::A, 32);
            let bb = lbits(b::B, 32);
            let c = lbits(b::C, 32);
            let e = lbits(b::E, 32);
            let f = lbits(b::F, 32);
            let g = lbits(b::G, 32);
            let w = lbits(b::W, 32);

            let mut s1 = Vec::with_capacity(32);
            let mut ch = Vec::with_capacity(32);
            let mut s0 = Vec::with_capacity(32);
            let mut maj = Vec::with_capacity(32);
            let mut sg0 = Vec::with_capacity(32);
            let mut sg1 = Vec::with_capacity(32);
            for i in 0..32 {
                // Bit i of ROTR_r(x) is bit (i + r) mod 32 of x.
                s1.push(xor3(&e[(i + 6) % 32], &e[(i + 11) % 32], &e[(i + 25) % 32]));
                ch.push(g[i].clone() + e[i].clone() * (f[i].clone() - g[i].clone()));
                s0.push(xor3(&a[(i + 2) % 32], &a[(i + 13) % 32], &a[(i + 22) % 32]));
                let ab = a[i].clone() * bb[i].clone();
                maj.push(
                    ab.clone() + a[i].clone() * c[i].clone() + bb[i].clone() * c[i].clone()
                        - (ab * c[i].clone()).double(),
                );
                sg0.push(if i + 3 < 32 {
                    xor3(&w[(i + 7) % 32], &w[(i + 18) % 32], &w[i + 3])
                } else {
                    xor2(&w[(i + 7) % 32], &w[(i + 18) % 32])
                });
                sg1.push(if i + 10 < 32 {
                    xor3(&w[(i + 17) % 32], &w[(i + 19) % 32], &w[i + 10])
                } else {
                    xor2(&w[(i + 17) % 32], &w[(i + 19) % 32])
                });
            }
            let (s1, ch, s0, maj) = (limbs16(&s1), limbs16(&ch), limbs16(&s0), limbs16(&maj));
            let (sg0, sg1) = (limbs16(&sg0), limbs16(&sg1));
            let wl = limbs16(&w);
            let d = [lr(r::D), lr(r::D + 1)];
            let h = [lr(r::H), lr(r::H + 1)];
            let kk = [per[p::K_LO].clone(), per[p::K_HI].clone()];
            let an = limbs16(&nbits(b::A, 32));
            let en = limbs16(&nbits(b::E, 32));
            let ca = [pack(&lbits(b::CA_LO, 3)), pack(&lbits(b::CA_HI, 3))];
            let ce = [pack(&lbits(b::CE_LO, 3)), pack(&lbits(b::CE_HI, 3))];

            // T1 = h + Sigma1(e) + Ch(e,f,g) + K + W;  a' = T1 + Sigma0(a) + Maj(a,b,c);  e' = d + T1
            for l in 0..2 {
                let t1 = h[l].clone() + s1[l].clone() + ch[l].clone() + kk[l].clone() + wl[l].clone();
                let carry_in = |c: &[AB::Expr; 2]| if l == 0 { AB::Expr::ZERO } else { c[0].clone() };
                builder.assert_zero(
                    rnd.clone()
                        * (t1.clone() + s0[l].clone() + maj[l].clone() + carry_in(&ca)
                            - an[l].clone()
                            - ca[l].clone() * two16.clone()),
                );
                builder.assert_zero(
                    rnd.clone()
                        * (t1 + d[l].clone() + carry_in(&ce) - en[l].clone() - ce[l].clone() * two16.clone()),
                );
            }
            // The other working variables shift. Not after the last round: the finalisation
            // row keeps only the new `a` and `e` and takes the rest from this row.
            let shift = per[p::RND_NL].clone();
            for i in 0..32 {
                builder.assert_zero(shift.clone() * (nb(b::B + i) - a[i].clone()));
                builder.assert_zero(shift.clone() * (nb(b::C + i) - bb[i].clone()));
                builder.assert_zero(shift.clone() * (nb(b::F + i) - e[i].clone()));
                builder.assert_zero(shift.clone() * (nb(b::G + i) - f[i].clone()));
            }
            let cl = limbs16(&c);
            let gl = limbs16(&g);
            for l in 0..2 {
                builder.assert_zero(shift.clone() * (nr(r::D + l) - cl[l].clone()));
                builder.assert_zero(shift.clone() * (nr(r::H + l) - gl[l].clone()));
            }
            for i in 0..16 {
                builder.assert_zero(rnd.clone() * (nr(r::CH + i) - lr(r::CH + i)));
            }

            // Message schedule. pend[k] accumulates W[t+k] = s1(W[t+k-2]) + W[t+k-7] +
            // s0(W[t+k-15]) + W[t+k-16]; each word adds its four contributions when it is
            // consumed and the accumulators shift down by one.
            let pend = |slot: usize, l: usize| lr(r::PEND + 2 * (slot - 1) + l);
            for l in 0..2 {
                for slot in 1..=14 {
                    let mut v = pend(slot + 1, l);
                    match slot {
                        1 => v = v + sg1[l].clone(),
                        6 => v = v + wl[l].clone(),
                        14 => v = v + sg0[l].clone(),
                        _ => {}
                    }
                    builder.assert_zero(shift.clone() * (nr(r::PEND + 2 * (slot - 1) + l) - v));
                }
                builder.assert_zero(shift.clone() * (nr(r::PEND + 2 * 14 + l) - wl[l].clone()));
            }
            let sched = per[p::SCHED].clone();
            let wn = limbs16(&nbits(b::W, 32));
            let cw = [pack(&lbits(b::CW_LO, 2)), pack(&lbits(b::CW_HI, 2))];
            builder.assert_zero(
                sched.clone() * (pend(1, 0) - wn[0].clone() - cw[0].clone() * two16.clone()),
            );
            builder.assert_zero(
                sched * (pend(1, 1) + cw[0].clone() - wn[1].clone() - cw[1].clone() * two16.clone()),
            );
            let blk_first = per[p::BLK_FIRST].clone();
            for i in 0..30 {
                builder.assert_zero(blk_first.clone() * lr(r::PEND + i));
            }

            // Where the first 16 words come from: fixed padding, the message registers, or
            // nothing at all (free witness: the minikey).
            builder.assert_zero(per[p::WFIX_LO].clone() * wl[0].clone() - per[p::WVAL_LO].clone());
            builder.assert_zero(per[p::WFIX_HI].clone() * wl[1].clone() - per[p::WVAL_HI].clone());
            let wreg = per[p::WREG].clone();
            for l in 0..2 {
                builder.assert_zero(wreg.clone() * (wl[l].clone() - lr(r::MSG + l)));
            }
            let keep = per[p::MSG_KEEP].clone();
            for i in 0..2 * r::MSG_WORDS {
                if i + 2 < 2 * r::MSG_WORDS {
                    builder.assert_zero(wreg.clone() * (nr(r::MSG + i) - lr(r::MSG + i + 2)));
                }
                builder.assert_zero(keep.clone() * (nr(r::MSG + i) - lr(r::MSG + i)));
            }

            // A fresh message starts from the IV.
            let iv = per[p::IV_FIRST].clone();
            for (word, off) in [(0, b::A), (1, b::B), (2, b::C), (4, b::E), (5, b::F), (6, b::G)] {
                for i in 0..32 {
                    let bit = (SHA_IV[word] >> i) & 1;
                    builder.assert_zero(iv.clone() * (lb(off + i) - k(bit as i64)));
                }
            }
            for l in 0..2 {
                let limb = |w: u32| k(((w >> (16 * l)) & 0xffff) as i64);
                builder.assert_zero(iv.clone() * (lr(r::D + l) - limb(SHA_IV[3])));
                builder.assert_zero(iv.clone() * (lr(r::H + l) - limb(SHA_IV[7])));
                for (word, &v) in SHA_IV.iter().enumerate() {
                    builder.assert_zero(iv.clone() * (lr(r::CH + 2 * word + l) - limb(v)));
                }
            }

            // Finalisation, checked on the last round row with the output on the next row:
            // out = chaining value + final state, where the final state is
            // (a', a, b, c, e', e, f, g) in terms of this row and the new a', e'.
            let last = rnd.clone() - per[p::RND_NL].clone();
            let al = limbs16(&a);
            let bl = limbs16(&bb);
            let el = limbs16(&e);
            let fl = limbs16(&f);
            let state = [an.clone(), al, bl, cl, en.clone(), el, fl, gl];
            // Output word i as (lo, hi) limbs of 8 base-4 digits each, on a given row.
            let out_limbs = |get: &dyn Fn(usize) -> AB::Expr, i: usize| -> [AB::Expr; 2] {
                let quads: Vec<AB::Expr> = (0..16).map(|q| get(b::hout(16 * i + q))).collect();
                [pack4(&quads[..8]), pack4(&quads[8..])]
            };
            for i in 0..8 {
                let ho = out_limbs(&nb, i);
                let c0 = nb(b::FC + 2 * i);
                let c1 = nb(b::FC + 2 * i + 1);
                builder.assert_zero(
                    last.clone()
                        * (lr(r::CH + 2 * i) + state[i][0].clone() - ho[0].clone() - c0.clone() * two16.clone()),
                );
                builder.assert_zero(
                    last.clone()
                        * (lr(r::CH + 2 * i + 1) + state[i][1].clone() + c0 - ho[1].clone() - c1 * two16.clone()),
                );
            }
            // The finalisation row is a base-4 row, so the bits of a' and e' need their own
            // booleanity check there.
            let fin = per[p::FIN].clone();
            for off in [b::A, b::E] {
                for i in 0..32 {
                    let x = lb(off + i);
                    builder.assert_zero(fin.clone() * x.clone() * (x - AB::Expr::ONE));
                }
            }
            let hout: Vec<[AB::Expr; 2]> = (0..8).map(|i| out_limbs(&lb, i)).collect();
            // Digit q of the output, counted from the least significant digit of word i.
            let hout_quad = |i: usize, q: usize| lb(b::hout(16 * i + q));

            // The output is the starting state of the next block of the same message,
            let chain = per[p::FIN_CHAIN].clone();
            for (word, off) in [(0, b::A), (1, b::B), (2, b::C), (4, b::E), (5, b::F), (6, b::G)] {
                // The next row holds bits, so equal limbs mean equal bits.
                let next = limbs16(&nbits(off, 32));
                for l in 0..2 {
                    builder.assert_zero(chain.clone() * (next[l].clone() - hout[word][l].clone()));
                }
            }
            for (i, ho) in hout.iter().enumerate() {
                for l in 0..2 {
                    builder.assert_zero(chain.clone() * (nr(r::CH + 2 * i + l) - ho[l].clone()));
                    if i == 3 {
                        builder.assert_zero(chain.clone() * (nr(r::D + l) - ho[l].clone()));
                    }
                    if i == 7 {
                        builder.assert_zero(chain.clone() * (nr(r::H + l) - ho[l].clone()));
                    }
                }
            }

            // ... or the private key, handed to the EC section as 24-bit chunks,
            let fin_sk = per[p::FIN_SK].clone();
            // Base-4 digit m of the big-endian digest read as an integer.
            let sk_quad = |m: usize| hout_quad(7 - m / 16, m % 16);
            for j in 0..r::SK_CHUNKS {
                let quads: Vec<AB::Expr> = (12 * j..(12 * j + 12).min(128)).map(sk_quad).collect();
                builder.assert_zero(fin_sk.clone() * (nr(r::SK + j) - pack4(&quads)));
            }

            // ... or the RIPEMD-160 message, whose words are little-endian.
            let fin_rmd = per[p::FIN_RMD].clone();
            for i in 0..8 {
                let byte = |n: usize| pack4(&(0..4).map(|q| hout_quad(i, 4 * n + q)).collect::<Vec<_>>());
                let lo = byte(3) + byte(2) * k(256);
                let hi = byte(1) + byte(0) * k(256);
                builder.assert_zero(fin_rmd.clone() * (nr(r::XR + 2 * i) - lo));
                builder.assert_zero(fin_rmd.clone() * (nr(r::XR + 2 * i + 1) - hi));
            }
        }

        // =====================================================================
        // secp256k1: P = sk * G with 4-bit windows
        // =====================================================================
        {
            let oh = lbits(b::OH, 16);
            let s = lb(b::S);
            let da = lb(b::DA);

            // Table point selected by the digit (unused when the digit is zero).
            let tab = |coord: usize, j: usize| -> AB::Expr {
                (1..16).fold(AB::Expr::ZERO, |acc, d| {
                    acc + oh[d].clone() * per[p::TAB + (d - 1) * p::TAB_ENTRY + coord * NL + j].clone()
                })
            };
            let tx: Vec<AB::Expr> = (0..NL).map(|j| tab(0, j)).collect();
            let ty: Vec<AB::Expr> = (0..NL).map(|j| tab(1, j)).collect();

            // 12-bit limbs of a value stored as `total` base-4 digits starting at `off`.
            let limbs12 = |off: usize, total: usize| -> Vec<AB::Expr> {
                (0..NL)
                    .map(|j| {
                        let from = j * LIMB_BITS / 2;
                        let to = (from + LIMB_BITS / 2).min(total);
                        pack4(&lbits(off + from, to - from))
                    })
                    .collect()
            };
            let reg = |off: usize| -> Vec<AB::Expr> { (0..NL).map(|j| lr(off + j)).collect() };
            let (x1, y1, lam, x3) = (reg(r::X1), reg(r::Y1), reg(r::LAM), reg(r::X3));
            let (vl, ql) = (reg(r::VL), reg(r::QL));
            let sub = |a: &[AB::Expr], b: &[AB::Expr]| -> Vec<AB::Expr> {
                a.iter().zip(b).map(|(a, b)| a.clone() - b.clone()).collect()
            };

            // --- first row of a window: the digit ---
            let ew = per[p::EW].clone();
            let digit = (1..16).fold(AB::Expr::ZERO, |acc, d| acc + oh[d].clone() * k(d as i64));
            let oh_sum = oh.iter().fold(AB::Expr::ZERO, |acc, x| acc + x.clone());
            builder.assert_zero(ew.clone() * (oh_sum - AB::Expr::ONE));
            builder.assert_zero(ew * (da.clone() - s.clone() * (AB::Expr::ONE - oh[0].clone())));
            // The scalar register gives up its lowest digit; at the end of a 24-bit chunk
            // nothing may be left of it and the next chunk moves in.
            let e1nb = per[p::E1NB].clone();
            let skb = per[p::SKB].clone();
            builder.assert_zero(e1nb.clone() * (lr(r::SK) - digit.clone() - nr(r::SK) * k(16)));
            builder.assert_zero(skb.clone() * (lr(r::SK) - digit));
            for j in 0..r::SK_CHUNKS - 1 {
                builder.assert_zero(e1nb.clone() * (nr(r::SK + j + 1) - lr(r::SK + j + 1)));
                builder.assert_zero(skb.clone() * (nr(r::SK + j) - lr(r::SK + j + 1)));
            }

            // --- witness row of a multiplication: bits of the new value and of the quotient,
            //     handed to the two carry rows as limbs ---
            let em0 = per[p::EM0].clone();
            let em1 = per[p::EM1].clone();
            let v_bits = limbs12(b::V, b::V_QUADS);
            let q_bits = limbs12(b::Q, b::Q_QUADS);
            for j in 0..NL {
                builder.assert_zero(em0.clone() * (nr(r::VL + j) - v_bits[j].clone()));
                builder.assert_zero(em0.clone() * (nr(r::QL + j) - q_bits[j].clone()));
                builder.assert_zero(em1.clone() * (nr(r::VL + j) - vl[j].clone()));
                builder.assert_zero(em1.clone() * (nr(r::QL + j) - ql[j].clone()));
            }

            // --- carry rows ---
            let carries: Vec<AB::Expr> = (0..b::ECW_PER_ROW)
                .map(|i| pack4(&lbits(b::ECW + b::ECW_QUADS * i, b::ECW_QUADS)) - k(1 << 17))
                .collect();
            let link = lr(r::WLINK);
            builder.assert_zero(em1 * da.clone() * (nr(r::WLINK) - carries[b::ECW_PER_ROW - 1].clone()));
            let gate = |m: usize, half: usize| per[p::ERED + 2 * m + half].clone() * da.clone();
            // lambda * (tx - x1) = ty - y1, with lambda the value of this multiplication
            assert_reduction(builder, &gate(0, 0), &gate(0, 1), &vl, &sub(&tx, &x1), &sub(&y1, &ty), &ql, &carries, &link);
            // lambda^2 = x1 + tx + x3
            let lin2: Vec<AB::Expr> =
                (0..NL).map(|j| -(x1[j].clone() + tx[j].clone() + vl[j].clone())).collect();
            assert_reduction(builder, &gate(1, 0), &gate(1, 1), &lam, &lam, &lin2, &ql, &carries, &link);
            // lambda * (x1 - x3) = y1 + y3
            let lin3: Vec<AB::Expr> = (0..NL).map(|j| -(y1[j].clone() + vl[j].clone())).collect();
            assert_reduction(builder, &gate(2, 0), &gate(2, 1), &lam, &sub(&x1, &x3), &lin3, &ql, &carries, &link);

            // --- last row of each multiplication: where its value goes ---
            let (end1, end2, end3) =
                (per[p::EEND].clone(), per[p::EEND + 1].clone(), per[p::EEND + 2].clone());
            // New accumulator: the sum, the table point (first non-zero digit), or unchanged.
            let first = AB::Expr::ONE - oh[0].clone() - da.clone();
            for j in 0..NL {
                builder.assert_zero(end1.clone() * (nr(r::LAM + j) - vl[j].clone()));
                builder.assert_zero(end2.clone() * (nr(r::X3 + j) - vl[j].clone()));
                let nx = da.clone() * x3[j].clone() + first.clone() * tx[j].clone() + oh[0].clone() * x1[j].clone();
                let ny = da.clone() * vl[j].clone() + first.clone() * ty[j].clone() + oh[0].clone() * y1[j].clone();
                builder.assert_zero(end3.clone() * (nr(r::X1 + j) - nx));
                builder.assert_zero(end3.clone() * (nr(r::Y1 + j) - ny));
            }
            builder.assert_zero(
                end3 * (nb(b::S) - AB::Expr::ONE + (AB::Expr::ONE - s.clone()) * oh[0].clone()),
            );

            // --- things that stay put inside a window ---
            let keep_acc = per[p::KEEP_ACC].clone();
            let keep_lam = per[p::KEEP_LAM].clone();
            let keep_x3 = per[p::KEEP_X3].clone();
            let keep_sk = per[p::KEEP_SK].clone();
            for j in 0..NL {
                builder.assert_zero(keep_acc.clone() * (nr(r::X1 + j) - x1[j].clone()));
                builder.assert_zero(keep_acc.clone() * (nr(r::Y1 + j) - y1[j].clone()));
                builder.assert_zero(keep_lam.clone() * (nr(r::LAM + j) - lam[j].clone()));
                builder.assert_zero(keep_x3.clone() * (nr(r::X3 + j) - x3[j].clone()));
            }
            for d in 0..16 {
                builder.assert_zero(keep_acc.clone() * (nb(b::OH + d) - oh[d].clone()));
            }
            builder.assert_zero(keep_acc.clone() * (nb(b::S) - s.clone()));
            builder.assert_zero(keep_acc * (nb(b::DA) - da));
            for j in 0..r::SK_CHUNKS {
                builder.assert_zero(keep_sk.clone() * (nr(r::SK + j) - lr(r::SK + j)));
            }
            builder.assert_zero(per[p::EC_FIRST].clone() * s.clone());

            // --- EC-OUT: canonical bits of the result, packed into SHA-256 message words ---
            let eo = per[p::EO].clone();
            let xb = lbits(b::XB, b::COORD_QUADS);
            let yb = lbits(b::YB, b::COORD_QUADS);
            let xl = limbs12(b::XB, b::COORD_QUADS);
            let yl = limbs12(b::YB, b::COORD_QUADS);
            for j in 0..NL {
                builder.assert_zero(eo.clone() * (xl[j].clone() - x1[j].clone()));
                builder.assert_zero(eo.clone() * (yl[j].clone() - y1[j].clone()));
            }
            // The scalar was not zero.
            builder.assert_zero(eo.clone() * (s - AB::Expr::ONE));
            // p = 2^256 - 2^32 - 977 has ones in bits 34..256, i.e. base-4 digits 17..128 all
            // equal to 3. A 256-bit value with a smaller digit somewhere in that range is
            // below p. The sum of the gaps is at most 333, so it is zero only if every gap is.
            for (quads, inv) in [(&xb, r::INVX), (&yb, r::INVY)] {
                let gaps = (17..b::COORD_QUADS).fold(AB::Expr::ZERO, |acc, i| acc + k(3) - quads[i].clone());
                builder.assert_zero(eo.clone() * (gaps * lr(inv) - AB::Expr::ONE));
            }
            // Message 04 || x || y, big-endian, then 0x80.
            let msg_byte = |i: usize| -> AB::Expr {
                match i {
                    0 => k(4),
                    1..=32 => pack4(&xb[4 * (32 - i)..4 * (32 - i) + 4]),
                    33..=64 => pack4(&yb[4 * (64 - i)..4 * (64 - i) + 4]),
                    65 => k(0x80),
                    _ => AB::Expr::ZERO,
                }
            };
            for w in 0..r::MSG_WORDS {
                let hi = msg_byte(4 * w) * k(256) + msg_byte(4 * w + 1);
                let lo = msg_byte(4 * w + 2) * k(256) + msg_byte(4 * w + 3);
                builder.assert_zero(eo.clone() * (nr(r::MSG + 2 * w) - lo));
                builder.assert_zero(eo.clone() * (nr(r::MSG + 2 * w + 1) - hi));
            }
        }

        // =====================================================================
        // RIPEMD-160
        // =====================================================================
        {
            let rm = per[p::RM].clone();
            let rm_first = per[p::RM_FIRST].clone();
            let rf = per[p::RF].clone();
            let lines = [
                (b::RL, r::RA_L, r::RE_L, p::SELXL, p::XCL_LO, p::KL_LO, p::WLOL, p::WHIL, false),
                (b::RR, r::RA_R, r::RE_R, p::SELXR, p::XCR_LO, p::KR_LO, p::WLOR, p::WHIR, true),
            ];
            // Final state of each line as limbs, for the output row: [A, B, C, D, E].
            let mut fin_state: Vec<[[AB::Expr; 2]; 5]> = Vec::new();

            for (base, ra, re, selx, xc, kc, wlo, whi, reversed) in lines {
                let bb = lbits(base + b::R_B, 32);
                let c = lbits(base + b::R_C, 32);
                let d = lbits(base + b::R_D, 32);
                let sb = lbits(base + b::R_S, 32);
                let a = [lr(ra), lr(ra + 1)];
                let e = [lr(re), lr(re + 1)];

                // The five round functions, bit by bit.
                let mut f: [Vec<AB::Expr>; 5] = core::array::from_fn(|_| Vec::with_capacity(32));
                for i in 0..32 {
                    let (x, y, z) = (&bb[i], &c[i], &d[i]);
                    let one = AB::Expr::ONE;
                    f[0].push(xor3(x, y, z));
                    f[1].push(z.clone() + x.clone() * (y.clone() - z.clone()));
                    f[2].push(xor2(&(one.clone() - y.clone() + x.clone() * y.clone()), z));
                    f[3].push(y.clone() + z.clone() * (x.clone() - y.clone()));
                    f[4].push(xor2(x, &(one - z.clone() + y.clone() * z.clone())));
                }
                let f: Vec<[AB::Expr; 2]> = f.iter().map(|bits| limbs16(bits)).collect();

                let c1 = [pack(&lbits(base + b::R_C1LO, 2)), pack(&lbits(base + b::R_C1HI, 2))];
                let c2 = [lb(base + b::R_C2LO), lb(base + b::R_C2HI)];
                let sl = limbs16(&sb);
                let bn = limbs16(&nbits(base + b::R_B, 32));

                for l in 0..2 {
                    // S = A + f(B,C,D) + X[r] + K   (mod 2^32)
                    let xw = (0..8).fold(per[xc + l].clone(), |acc, i| {
                        acc + per[selx + i].clone() * lr(r::XR + 2 * i + l)
                    });
                    let fsel = (0..5).fold(AB::Expr::ZERO, |acc, round| {
                        let idx = if reversed { 4 - round } else { round };
                        acc + per[p::RS + round].clone() * f[idx][l].clone()
                    });
                    let carry_in = if l == 0 { AB::Expr::ZERO } else { c1[0].clone() };
                    builder.assert_zero(
                        rm.clone() * (a[l].clone() + carry_in - sl[l].clone() - c1[l].clone() * two16.clone())
                            + xw
                            + per[kc + l].clone()
                            + fsel,
                    );
                    // B' = ROL_s(S) + E   (mod 2^32); the rotation is a re-weighting of the bits.
                    let weights = if l == 0 { wlo } else { whi };
                    let rot = (0..32).fold(AB::Expr::ZERO, |acc, i| acc + sb[i].clone() * per[weights + i].clone());
                    let carry_in = if l == 0 { AB::Expr::ZERO } else { c2[0].clone() };
                    builder.assert_zero(
                        rot + rm.clone() * (e[l].clone() + carry_in - bn[l].clone() - c2[l].clone() * two16.clone()),
                    );
                }
                // A' = E, E' = D, D' = ROL_10(C), C' = B
                let dl = limbs16(&d);
                for l in 0..2 {
                    builder.assert_zero(rm.clone() * (nr(ra + l) - e[l].clone()));
                    builder.assert_zero(rm.clone() * (nr(re + l) - dl[l].clone()));
                }
                for i in 0..32 {
                    builder.assert_zero(rm.clone() * (nb(base + b::R_C + i) - bb[i].clone()));
                    builder.assert_zero(rm.clone() * (nb(base + b::R_D + (i + 10) % 32) - c[i].clone()));
                }

                // Both lines start from the IV.
                for l in 0..2 {
                    let limb = |w: u32| k(((w >> (16 * l)) & 0xffff) as i64);
                    builder.assert_zero(rm_first.clone() * (a[l].clone() - limb(RMD_IV[0])));
                    builder.assert_zero(rm_first.clone() * (e[l].clone() - limb(RMD_IV[4])));
                }
                for i in 0..32 {
                    let bit = |w: u32| k(((w >> i) & 1) as i64);
                    builder.assert_zero(rm_first.clone() * (bb[i].clone() - bit(RMD_IV[1])));
                    builder.assert_zero(rm_first.clone() * (c[i].clone() - bit(RMD_IV[2])));
                    builder.assert_zero(rm_first.clone() * (d[i].clone() - bit(RMD_IV[3])));
                }

                fin_state.push([a, limbs16(&bb), limbs16(&c), dl, e]);
            }
            for i in 0..16 {
                builder.assert_zero(rm.clone() * (nr(r::XR + i) - lr(r::XR + i)));
            }

            // Output: h_i = IV_{i+1} + L_{i+2} + R_{i+3} (indices mod 5), equal to the public hash.
            let (left, right) = (&fin_state[0], &fin_state[1]);
            for i in 0..5 {
                let iv = RMD_IV[(i + 1) % 5];
                let u = &left[(i + 2) % 5];
                let w = &right[(i + 3) % 5];
                let c0 = pack(&lbits(b::RFC + 4 * i, 2));
                let c1 = pack(&lbits(b::RFC + 4 * i + 2, 2));
                builder.assert_zero(
                    rf.clone()
                        * (k((iv & 0xffff) as i64) + u[0].clone() + w[0].clone()
                            - pubs[PUB_H160 + 2 * i].clone()
                            - c0.clone() * two16.clone()),
                );
                builder.assert_zero(
                    rf.clone()
                        * (k((iv >> 16) as i64) + u[1].clone() + w[1].clone() + c0
                            - pubs[PUB_H160 + 2 * i + 1].clone()
                            - c1 * two16.clone()),
                );
            }
        }

        // =====================================================================
        // Binding to the spending transaction
        // =====================================================================
        let bind = per[p::BIND].clone();
        for i in 0..16 {
            builder.assert_zero(bind.clone() * (lr(r::BINDV + i) - pubs[PUB_MSG + i].clone()));
        }
    }
}
