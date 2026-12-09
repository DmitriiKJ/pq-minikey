//! The constraints: one SHA-256 compression whose output is public.
//!
//! Every constraint is multiplied by a periodic selector that is 1 on the rows it applies
//! to, so the wrap-around from the last row to the first is harmless. Maximum degree is 4
//! (a selector times a three-way XOR).

use std::borrow::Cow;

use minikey_stark::consts::{SHA_IV, SHA_K};
use minikey_stark::periodic::minikey_block_layout;
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};

use crate::layout::*;

pub struct PreimageAir<F> {
    periodic: Vec<Vec<F>>,
    pub minikey_len: usize,
}

/// Periodic columns as integers (`cols[column][row]`).
pub fn periodic_columns(minikey_len: usize) -> Vec<Vec<u32>> {
    let mut cols = vec![vec![0u32; N]; p::NUM];
    for t in 0..ROUNDS {
        cols[p::RND][t] = 1;
        if t < ROUNDS - 1 {
            cols[p::RND_NL][t] = 1;
        }
        if (15..63).contains(&t) {
            cols[p::SCHED][t] = 1;
        }
        cols[p::K_LO][t] = SHA_K[t] & 0xffff;
        cols[p::K_HI][t] = SHA_K[t] >> 16;
    }
    // The minikey is free witness, the padding is fixed.
    for (t, limbs) in minikey_block_layout(minikey_len).iter().enumerate() {
        if let Some(v) = limbs[0] {
            cols[p::WFIX_LO][t] = 1;
            cols[p::WVAL_LO][t] = v;
        }
        if let Some(v) = limbs[1] {
            cols[p::WFIX_HI][t] = 1;
            cols[p::WVAL_HI][t] = v;
        }
    }
    cols[p::FIRST][0] = 1;
    cols[p::BIND][BIND] = 1;
    cols
}

impl<F: Field> PreimageAir<F> {
    pub fn new(minikey_len: usize) -> Self {
        let periodic = periodic_columns(minikey_len)
            .into_iter()
            .map(|col| col.into_iter().map(F::from_u32).collect())
            .collect();
        Self { periodic, minikey_len }
    }
}

impl<F: Field> BaseAir<F> for PreimageAir<F> {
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
    /// Columns whose next-row value appears in some constraint: the working state, the
    /// schedule word and the registers. The carries are read on their own row only.
    fn main_next_row_columns(&self) -> Vec<usize> {
        (b::A..b::W + 32).chain(b::NUM..WIDTH).collect()
    }
}

/// Weighted sum of bits, least significant first.
fn pack<E: PrimeCharacteristicRing>(bits: &[E]) -> E {
    bits.iter()
        .enumerate()
        .fold(E::ZERO, |acc, (i, b)| acc + b.clone() * E::from_u64(1 << i))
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

impl<AB: AirBuilder> Air<AB> for PreimageAir<AB::F>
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
        let k = |v: u32| AB::Expr::from_u64(v as u64);
        let two16 = AB::Expr::from_u64(1 << 16);

        for i in 0..b::NUM {
            builder.assert_bool(cur[i]);
        }

        let rnd = per[p::RND].clone();
        let a = lbits(b::A, 32);
        let bb = lbits(b::B, 32);
        let e = lbits(b::E, 32);
        let f = lbits(b::F, 32);
        let w = lbits(b::W, 32);

        let mut s1 = Vec::with_capacity(32);
        let mut s0 = Vec::with_capacity(32);
        let mut sg0 = Vec::with_capacity(32);
        let mut sg1 = Vec::with_capacity(32);
        for i in 0..32 {
            // Bit i of ROTR_r(x) is bit (i + r) mod 32 of x.
            s1.push(xor3(&e[(i + 6) % 32], &e[(i + 11) % 32], &e[(i + 25) % 32]));
            s0.push(xor3(&a[(i + 2) % 32], &a[(i + 13) % 32], &a[(i + 22) % 32]));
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
        let (s1, s0) = (limbs16(&s1), limbs16(&s0));
        let maj = [lr(r::MAJ), lr(r::MAJ + 1)];
        let ch = [lr(r::CH), lr(r::CH + 1)];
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
                rnd.clone() * (t1 + d[l].clone() + carry_in(&ce) - en[l].clone() - ce[l].clone() * two16.clone()),
            );
        }
        // The other working variables shift. Not after the last round: row FIN keeps only
        // the new `a` and `e`, the rest of the final state is read from the last round row.
        let shift = per[p::RND_NL].clone();
        let an_bits = nbits(b::A, 32);
        let en_bits = nbits(b::E, 32);
        let mut maj_next = Vec::with_capacity(32);
        let mut ch_next = Vec::with_capacity(32);
        for i in 0..32 {
            builder.assert_zero(shift.clone() * (nb(b::B + i) - a[i].clone()));
            builder.assert_zero(shift.clone() * (nb(b::F + i) - e[i].clone()));
            // On the next row the variables are (a', a, b) and (e', e, f).
            let (x, y, z) = (an_bits[i].clone(), a[i].clone(), bb[i].clone());
            let xy = x.clone() * y.clone();
            maj_next.push(xy.clone() + x * z.clone() + y * z.clone() - (xy * z).double());
            ch_next.push(f[i].clone() + en_bits[i].clone() * (e[i].clone() - f[i].clone()));
        }
        let (maj_next, ch_next) = (limbs16(&maj_next), limbs16(&ch_next));
        let bl = limbs16(&bb);
        let fl = limbs16(&f);
        let cl = [lr(r::C), lr(r::C + 1)];
        let gl = [lr(r::G), lr(r::G + 1)];
        for l in 0..2 {
            builder.assert_zero(shift.clone() * (nr(r::C + l) - bl[l].clone()));
            builder.assert_zero(shift.clone() * (nr(r::D + l) - cl[l].clone()));
            builder.assert_zero(shift.clone() * (nr(r::G + l) - fl[l].clone()));
            builder.assert_zero(shift.clone() * (nr(r::H + l) - gl[l].clone()));
            builder.assert_zero(shift.clone() * (nr(r::MAJ + l) - maj_next[l].clone()));
            builder.assert_zero(shift.clone() * (nr(r::CH + l) - ch_next[l].clone()));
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
        builder.assert_zero(sched.clone() * (pend(1, 0) - wn[0].clone() - cw[0].clone() * two16.clone()));
        builder.assert_zero(sched * (pend(1, 1) + cw[0].clone() - wn[1].clone() - cw[1].clone() * two16.clone()));

        // The first 16 words: fixed padding or free witness (the minikey).
        builder.assert_zero(per[p::WFIX_LO].clone() * wl[0].clone() - per[p::WVAL_LO].clone());
        builder.assert_zero(per[p::WFIX_HI].clone() * wl[1].clone() - per[p::WVAL_HI].clone());

        // The first row starts from the IV with empty accumulators.
        let first = per[p::FIRST].clone();
        for (word, off) in [(0, b::A), (1, b::B), (4, b::E), (5, b::F)] {
            for i in 0..32 {
                builder.assert_zero(first.clone() * (lb(off + i) - k((SHA_IV[word] >> i) & 1)));
            }
        }
        let iv_maj = (SHA_IV[0] & SHA_IV[1]) ^ (SHA_IV[0] & SHA_IV[2]) ^ (SHA_IV[1] & SHA_IV[2]);
        let iv_ch = (SHA_IV[4] & SHA_IV[5]) ^ (!SHA_IV[4] & SHA_IV[6]);
        for l in 0..2 {
            let limb = |w: u32| k((w >> (16 * l)) & 0xffff);
            for (reg, value) in [
                (r::C, SHA_IV[2]),
                (r::D, SHA_IV[3]),
                (r::G, SHA_IV[6]),
                (r::H, SHA_IV[7]),
                (r::MAJ, iv_maj),
                (r::CH, iv_ch),
            ] {
                builder.assert_zero(first.clone() * (lr(reg + l) - limb(value)));
            }
        }
        for i in 0..30 {
            builder.assert_zero(first.clone() * lr(r::PEND + i));
        }

        // Output, checked on the last round row: IV + final state = the public private
        // key, where the final state is (a', a, b, c, e', e, f, g) in terms of this row
        // and the new a', e' on the next one, which also holds the carries.
        let last = rnd - per[p::RND_NL].clone();
        let state = [an, limbs16(&a), bl, cl, en, limbs16(&e), fl, gl];
        for (i, word) in state.iter().enumerate() {
            let iv = |l: usize| k((SHA_IV[i] >> (16 * l)) & 0xffff);
            let c0 = nb(b::FC + 2 * i);
            let c1 = nb(b::FC + 2 * i + 1);
            builder.assert_zero(
                last.clone() * (iv(0) + word[0].clone() - pubs[PUB_SK + 2 * i].clone() - c0.clone() * two16.clone()),
            );
            builder.assert_zero(
                last.clone() * (iv(1) + word[1].clone() + c0 - pubs[PUB_SK + 2 * i + 1].clone() - c1 * two16.clone()),
            );
        }

        // Binding to the spending transaction.
        let bind = per[p::BIND].clone();
        for i in 0..16 {
            builder.assert_zero(bind.clone() * (lr(r::BINDV + i) - pubs[PUB_MSG + i].clone()));
        }
    }
}
