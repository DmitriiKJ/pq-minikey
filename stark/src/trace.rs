//! Witness generation: fills the execution trace for a given minikey and transaction digest.

use minikey_relation::{derive, Derived};
use num_bigint::BigUint;
use num_traits::ToPrimitive;
use p3_field::Field;
use p3_matrix::dense::RowMajorMatrix;

use crate::consts::*;
use crate::ec::{self, entry_limbs, reduce, to_limbs, window_table, Affine, NL};
use crate::layout::*;

struct Grid<F> {
    v: Vec<F>,
}

impl<F: Field> Grid<F> {
    fn new() -> Self {
        Self { v: F::zero_vec(N * WIDTH) }
    }
    fn bit(&mut self, row: usize, off: usize, val: bool) {
        debug_assert!(off < b::NUM);
        self.v[row * WIDTH + off] = F::from_bool(val);
    }
    /// Writes the low `n` bits of `val`, least significant first.
    fn bits(&mut self, row: usize, off: usize, n: usize, val: u64) {
        debug_assert!(n == 64 || val >> n == 0, "value does not fit in {n} bits");
        for i in 0..n {
            self.bit(row, off + i, (val >> i) & 1 == 1);
        }
    }
    /// Writes one base-4 digit into a dual-mode column.
    fn quad(&mut self, row: usize, col: usize, val: u64) {
        debug_assert!(col < b::DUAL && val < 4);
        self.v[row * WIDTH + col] = F::from_u64(val);
    }
    /// Writes `val` as `n` base-4 digits, least significant first.
    fn quads(&mut self, row: usize, off: usize, n: usize, val: u64) {
        debug_assert!(2 * n >= 64 || val >> (2 * n) == 0, "value does not fit in {n} digits");
        for i in 0..n {
            self.quad(row, off + i, (val >> (2 * i)) & 3);
        }
    }
    fn quads_big(&mut self, row: usize, off: usize, n: usize, val: &BigUint) {
        debug_assert!(val.bits() <= 2 * n as u64);
        for i in 0..n {
            let digit = val.bit(2 * i as u64) as u64 + 2 * val.bit(2 * i as u64 + 1) as u64;
            self.quad(row, off + i, digit);
        }
    }
    fn reg(&mut self, row: usize, off: usize, val: u64) {
        debug_assert!(off < r::NUM);
        self.v[row * WIDTH + b::NUM + off] = F::from_u64(val);
    }
    fn reg_f(&mut self, row: usize, off: usize, val: F) {
        self.v[row * WIDTH + b::NUM + off] = val;
    }
    /// A 32-bit word as two 16-bit limbs (lo, hi).
    fn word_reg(&mut self, row: usize, off: usize, w: u32) {
        self.reg(row, off, lo(w));
        self.reg(row, off + 1, hi(w));
    }
    fn limbs(&mut self, row: usize, off: usize, limbs: &[i64; NL]) {
        for (j, &l) in limbs.iter().enumerate() {
            self.reg(row, off + j, l as u64);
        }
    }
}

fn lo(w: u32) -> u64 {
    (w & 0xffff) as u64
}
fn hi(w: u32) -> u64 {
    (w >> 16) as u64
}
fn join(lo: u64, hi: u64) -> u32 {
    ((lo & 0xffff) | ((hi & 0xffff) << 16)) as u32
}

/// Adds limb-wise and returns (result, carry out of lo, carry out of hi).
fn add_limbs(lo_terms: &[u64], hi_terms: &[u64]) -> (u32, u64, u64) {
    let lo_sum: u64 = lo_terms.iter().sum();
    let c_lo = lo_sum >> 16;
    let hi_sum: u64 = hi_terms.iter().sum::<u64>() + c_lo;
    let c_hi = hi_sum >> 16;
    (join(lo_sum, hi_sum), c_lo, c_hi)
}

/// Writes the 64 round rows and the finalisation row of one SHA-256 compression.
fn sha_block<F: Field>(g: &mut Grid<F>, start: usize, chaining: [u32; 8], block: [u32; 16]) -> [u32; 8] {
    let mut w = [0u32; 64];
    w[..16].copy_from_slice(&block);
    for t in 16..64 {
        let s0 = w[t - 15].rotate_right(7) ^ w[t - 15].rotate_right(18) ^ (w[t - 15] >> 3);
        let s1 = w[t - 2].rotate_right(17) ^ w[t - 2].rotate_right(19) ^ (w[t - 2] >> 10);
        w[t] = w[t - 16].wrapping_add(s0).wrapping_add(w[t - 7]).wrapping_add(s1);
    }

    let write_state = |g: &mut Grid<F>, row: usize, st: &[u32; 8]| {
        let [a, b_, c, d, e, f, gg, h] = *st;
        g.bits(row, b::A, 32, a as u64);
        g.bits(row, b::B, 32, b_ as u64);
        g.bits(row, b::C, 32, c as u64);
        g.bits(row, b::E, 32, e as u64);
        g.bits(row, b::F, 32, f as u64);
        g.bits(row, b::G, 32, gg as u64);
        g.word_reg(row, r::D, d);
        g.word_reg(row, r::H, h);
        for (i, &c) in chaining.iter().enumerate() {
            g.word_reg(row, r::CH + 2 * i, c);
        }
    };

    let mut st = chaining;
    // pend[k] = what has been accumulated so far for schedule word t + k, as (lo, hi) sums.
    let mut pend = [[0u64; 2]; 16];
    for t in 0..64 {
        let row = start + t;
        let [a, b_, c, d, e, f, gg, h] = st;
        write_state(g, row, &st);
        g.bits(row, b::W, 32, w[t] as u64);
        for k in 1..=15 {
            g.reg(row, r::PEND + 2 * (k - 1), pend[k][0]);
            g.reg(row, r::PEND + 2 * (k - 1) + 1, pend[k][1]);
        }

        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & gg);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b_) ^ (a & c) ^ (b_ & c);
        let k = SHA_K[t];

        let (a_new, ca_lo, ca_hi) = add_limbs(
            &[lo(h), lo(s1), lo(ch), lo(k), lo(w[t]), lo(s0), lo(maj)],
            &[hi(h), hi(s1), hi(ch), hi(k), hi(w[t]), hi(s0), hi(maj)],
        );
        let (e_new, ce_lo, ce_hi) = add_limbs(
            &[lo(d), lo(h), lo(s1), lo(ch), lo(k), lo(w[t])],
            &[hi(d), hi(h), hi(s1), hi(ch), hi(k), hi(w[t])],
        );
        g.bits(row, b::CA_LO, 3, ca_lo);
        g.bits(row, b::CA_HI, 3, ca_hi);
        g.bits(row, b::CE_LO, 3, ce_lo);
        g.bits(row, b::CE_HI, 3, ce_hi);

        if (15..63).contains(&t) {
            let (next_w, cw_lo, cw_hi) = add_limbs(&[pend[1][0]], &[pend[1][1]]);
            assert_eq!(next_w, w[t + 1], "schedule accumulator out of sync");
            g.bits(row, b::CW_LO, 2, cw_lo);
            g.bits(row, b::CW_HI, 2, cw_hi);
        }

        let sg0 = w[t].rotate_right(7) ^ w[t].rotate_right(18) ^ (w[t] >> 3);
        let sg1 = w[t].rotate_right(17) ^ w[t].rotate_right(19) ^ (w[t] >> 10);
        let mut next = [[0u64; 2]; 16];
        next[1..15].copy_from_slice(&pend[2..16]);
        for (slot, val) in [(1, sg1), (6, w[t]), (14, sg0), (15, w[t])] {
            next[slot][0] += lo(val);
            next[slot][1] += hi(val);
        }
        pend = next;

        st = [a_new, a, b_, c, e_new, e, f, gg];
    }

    // Finalisation row: the new a and e as bits, the digest as base-4 digits.
    let row = start + 64;
    g.bits(row, b::A, 32, st[0] as u64);
    g.bits(row, b::E, 32, st[4] as u64);
    for (i, &c) in chaining.iter().enumerate() {
        g.word_reg(row, r::CH + 2 * i, c);
    }
    let mut out = [0u32; 8];
    for i in 0..8 {
        let (o, c0, c1) = add_limbs(&[lo(chaining[i]), lo(st[i])], &[hi(chaining[i]), hi(st[i])]);
        out[i] = o;
        for q in 0..16 {
            g.quad(row, b::hout(16 * i + q), ((o >> (2 * q)) & 3) as u64);
        }
        g.bit(row, b::FC + 2 * i, c0 == 1);
        g.bit(row, b::FC + 2 * i + 1, c1 == 1);
    }
    out
}

fn words_be(bytes: &[u8]) -> Vec<u32> {
    bytes.chunks(4).map(|c| u32::from_be_bytes(c.try_into().unwrap())).collect()
}

/// SHA-256 padding of a short message into whole blocks.
fn sha_pad(msg: &[u8]) -> Vec<u8> {
    let mut out = msg.to_vec();
    out.push(0x80);
    while out.len() % 64 != 56 {
        out.push(0);
    }
    out.extend_from_slice(&((msg.len() as u64) * 8).to_be_bytes());
    out
}

fn digest_bytes(words: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, w) in words.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&w.to_be_bytes());
    }
    out
}

fn ec_section<F: Field>(g: &mut Grid<F>, d: &Derived) {
    let p = ec::field_prime();
    let sk = BigUint::from_bytes_be(&d.sk);
    let table = window_table();
    let mask24 = BigUint::from(0xff_ffffu32);
    let mut sk_reg: [u64; r::SK_CHUNKS] =
        core::array::from_fn(|j| ((&sk >> (24 * j)) & &mask24).to_u64().unwrap());

    let sub = |a: &[i64; NL], b: &[i64; NL]| -> [i64; NL] { core::array::from_fn(|i| a[i] - b[i]) };
    let neg_sum = |parts: &[&[i64; NL]]| -> [i64; NL] {
        core::array::from_fn(|i| -parts.iter().map(|p| p[i]).sum::<i64>())
    };

    let mut acc: Option<Affine> = None;
    for i in 0..NUM_ADDS {
        let row = EC0 + ROWS_PER_ADD * i;
        let digit = ((&sk >> (4 * i)) & BigUint::from(15u32)).to_usize().unwrap();
        let started = acc.is_some();
        let do_add = started && digit != 0;
        let zero = [0i64; NL];
        let (x1l, y1l) = match &acc {
            Some(a) => (to_limbs(&a.x), to_limbs(&a.y)),
            None => (zero, zero),
        };

        for rr in row..row + ROWS_PER_ADD {
            g.bit(rr, b::OH + digit, true);
            g.bit(rr, b::S, started);
            g.bit(rr, b::DA, do_add);
            g.limbs(rr, r::X1, &x1l);
            g.limbs(rr, r::Y1, &y1l);
        }

        // The scalar register gives up one digit on the first row of the window.
        for (j, &c) in sk_reg.iter().enumerate() {
            g.reg(row, r::SK + j, c);
        }
        if i % 6 == 5 || i == NUM_ADDS - 1 {
            assert_eq!(sk_reg[0], digit as u64);
            sk_reg.rotate_left(1);
            sk_reg[r::SK_CHUNKS - 1] = 0;
        } else {
            assert_eq!(sk_reg[0] & 15, digit as u64);
            sk_reg[0] >>= 4;
        }
        for rr in row + 1..row + ROWS_PER_ADD {
            for (j, &c) in sk_reg.iter().enumerate() {
                g.reg(rr, r::SK + j, c);
            }
        }

        if do_add {
            let t = &table[i][digit - 1];
            let a = acc.as_ref().unwrap();
            let dx = (&t.x + &p - &a.x) % &p;
            let dy = (&t.y + &p - &a.y) % &p;
            assert!(dx != BigUint::ZERO, "window addition hit an exceptional case");
            let lam = (&dy * dx.modpow(&(&p - BigUint::from(2u32)), &p)) % &p;
            let x3 = (&lam * &lam + &p * 2u32 - &a.x - &t.x) % &p;
            let y3 = (&lam * ((&a.x + &p - &x3) % &p) + &p - &a.y) % &p;

            let (laml, x3l, y3l) = (to_limbs(&lam), to_limbs(&x3), to_limbs(&y3));
            let tl = entry_limbs(t);
            let txl: [i64; NL] = tl[..NL].try_into().unwrap();
            let tyl: [i64; NL] = tl[NL..].try_into().unwrap();

            // lambda * (tx - x1) - (ty - y1) = 0
            let red1 = reduce(&laml, &sub(&txl, &x1l), &sub(&y1l, &tyl));
            // lambda^2 - x1 - tx - x3 = 0
            let red2 = reduce(&laml, &laml, &neg_sum(&[&x1l, &txl, &x3l]));
            // lambda * (x1 - x3) - y1 - y3 = 0
            let red3 = reduce(&laml, &sub(&x1l, &x3l), &neg_sum(&[&y1l, &y3l]));

            let muls = [(&lam, &laml, &red1), (&x3, &x3l, &red2), (&y3, &y3l, &red3)];
            for (m, (val, vl, red)) in muls.into_iter().enumerate() {
                let m0 = row + 3 * m;
                g.quads_big(m0, b::V, b::V_QUADS, val);
                g.quads_big(m0, b::Q, b::Q_QUADS, &red.q);
                let ql = to_limbs(&red.q);
                for rr in [m0 + 1, m0 + 2] {
                    g.limbs(rr, r::VL, vl);
                    g.limbs(rr, r::QL, &ql);
                }
                for (c, &w) in red.carries.iter().enumerate() {
                    let (rr, local) = (m0 + 1 + c / b::ECW_PER_ROW, c % b::ECW_PER_ROW);
                    g.quads(rr, b::ECW + b::ECW_QUADS * local, b::ECW_QUADS, (w + (1 << 17)) as u64);
                }
                // The second carry row continues the chain from the last carry of the first.
                let link = red.carries[b::ECW_PER_ROW - 1];
                g.reg_f(m0 + 2, r::WLINK, if link >= 0 { F::from_u64(link as u64) } else { -F::from_u64(link.unsigned_abs()) });
            }
            for rr in row + 3..row + ROWS_PER_ADD {
                g.limbs(rr, r::LAM, &laml);
            }
            for rr in row + 6..row + ROWS_PER_ADD {
                g.limbs(rr, r::X3, &x3l);
            }
            acc = Some(Affine { x: x3, y: y3 });
        } else if digit != 0 {
            acc = Some(table[i][digit - 1].clone());
        }
    }

    // EC-OUT: the accumulator, re-decomposed into bits and shown to be canonical.
    let a = acc.expect("the private key is not zero");
    assert_eq!(a.x.to_bytes_be(), strip_zeros(&d.pubkey[1..33]));
    assert_eq!(a.y.to_bytes_be(), strip_zeros(&d.pubkey[33..65]));
    g.limbs(EO, r::X1, &to_limbs(&a.x));
    g.limbs(EO, r::Y1, &to_limbs(&a.y));
    g.bit(EO, b::S, true);
    g.quads_big(EO, b::XB, b::COORD_QUADS, &a.x);
    g.quads_big(EO, b::YB, b::COORD_QUADS, &a.y);
    for (v, reg) in [(&a.x, r::INVX), (&a.y, r::INVY)] {
        // Sum over base-4 digits 17..128 of (3 - digit).
        let gaps: u64 = (17..b::COORD_QUADS as u64)
            .map(|k| 3 - (v.bit(2 * k) as u64 + 2 * v.bit(2 * k + 1) as u64))
            .sum();
        assert!(gaps > 0, "coordinate too close to the field prime for this circuit");
        g.reg_f(EO, reg, F::from_u64(gaps).inverse());
    }
}

fn strip_zeros(bytes: &[u8]) -> Vec<u8> {
    let v = BigUint::from_bytes_be(bytes);
    if v == BigUint::ZERO { vec![0] } else { v.to_bytes_be() }
}

fn rmd_section<F: Field>(g: &mut Grid<F>, digest: &[u8; 32]) -> [u32; 5] {
    let mut x = [0u32; 16];
    for i in 0..8 {
        x[i] = u32::from_le_bytes(digest[4 * i..4 * i + 4].try_into().unwrap());
    }
    for (i, w) in x.iter_mut().enumerate().skip(8) {
        *w = rmd_const_word(i);
    }

    let write_state = |g: &mut Grid<F>, row: usize, st: &[[u32; 5]; 2]| {
        for (line, base, ra, re) in [(0, b::RL, r::RA_L, r::RE_L), (1, b::RR, r::RA_R, r::RE_R)] {
            let [a, b_, c, d, e] = st[line];
            g.word_reg(row, ra, a);
            g.bits(row, base + b::R_B, 32, b_ as u64);
            g.bits(row, base + b::R_C, 32, c as u64);
            g.bits(row, base + b::R_D, 32, d as u64);
            g.word_reg(row, re, e);
        }
        for i in 0..8 {
            g.word_reg(row, r::XR + 2 * i, x[i]);
        }
    };

    let mut st = [RMD_IV; 2];
    for j in 0..80 {
        let row = RM0 + j;
        write_state(g, row, &st);
        let round = j / 16;
        for (line, base) in [(0, b::RL), (1, b::RR)] {
            let [a, b_, c, d, e] = st[line];
            let (f_idx, word, shift, k) = if line == 0 {
                (round, RMD_RL[j], RMD_SL[j], RMD_KL[round])
            } else {
                (4 - round, RMD_RR[j], RMD_SR[j], RMD_KR[round])
            };
            let fv = rmd_f(f_idx, b_, c, d);
            let (s, c1lo, c1hi) = add_limbs(
                &[lo(a), lo(fv), lo(x[word]), lo(k)],
                &[hi(a), hi(fv), hi(x[word]), hi(k)],
            );
            let rot = s.rotate_left(shift as u32);
            let (t, c2lo, c2hi) = add_limbs(&[lo(rot), lo(e)], &[hi(rot), hi(e)]);
            g.bits(row, base + b::R_S, 32, s as u64);
            g.bits(row, base + b::R_C1LO, 2, c1lo);
            g.bits(row, base + b::R_C1HI, 2, c1hi);
            g.bits(row, base + b::R_C2LO, 1, c2lo);
            g.bits(row, base + b::R_C2HI, 1, c2hi);
            st[line] = [e, t, b_, c.rotate_left(10), d];
        }
    }

    write_state(g, RF, &st);
    let [al, bl, cl, dl, el] = st[0];
    let [ar, br, cr, dr, er] = st[1];
    let terms = [
        (RMD_IV[1], cl, dr),
        (RMD_IV[2], dl, er),
        (RMD_IV[3], el, ar),
        (RMD_IV[4], al, br),
        (RMD_IV[0], bl, cr),
    ];
    let mut out = [0u32; 5];
    for (i, (iv, u, v)) in terms.into_iter().enumerate() {
        let (o, c0, c1) = add_limbs(&[lo(iv), lo(u), lo(v)], &[hi(iv), hi(u), hi(v)]);
        out[i] = o;
        g.bits(RF, b::RFC + 4 * i, 2, c0);
        g.bits(RF, b::RFC + 4 * i + 2, 2, c1);
    }
    out
}

/// Public values for a statement, in the order the AIR expects them.
pub fn public_values<F: Field>(h160: &[u8; 20], msg: &[u8; 32]) -> Vec<F> {
    let mut out = Vec::with_capacity(NUM_PUBLIC);
    for i in 0..5 {
        let w = u32::from_le_bytes(h160[4 * i..4 * i + 4].try_into().unwrap());
        out.push(F::from_u64(lo(w)));
        out.push(F::from_u64(hi(w)));
    }
    out.extend(msg_limbs(msg).iter().map(|&l| F::from_u64(l)));
    out
}

fn msg_limbs(msg: &[u8; 32]) -> [u64; 16] {
    core::array::from_fn(|k| ((msg[2 * k] as u64) << 8) | msg[2 * k + 1] as u64)
}

/// Builds the trace. Returns the trace and the pubkey hash it ends in.
pub fn generate<F: Field>(minikey: &[u8], msg: &[u8; 32]) -> Result<(RowMajorMatrix<F>, [u8; 20]), minikey_relation::Error> {
    let d = derive(minikey)?;
    let mut g = Grid::<F>::new();

    // sk = SHA256(minikey)
    let block_a = words_be(&sha_pad(minikey));
    assert_eq!(block_a.len(), 16, "minikey must fit in one block");
    let sk_words = sha_block(&mut g, SHA_A, SHA_IV, block_a.try_into().unwrap());
    assert_eq!(digest_bytes(&sk_words), d.sk);

    // P = sk * G
    ec_section(&mut g, &d);

    // SHA256(04 || x || y), two blocks
    let padded = words_be(&sha_pad(&d.pubkey));
    assert_eq!(padded.len(), 32);
    let mid = sha_block(&mut g, SHA_B1, SHA_IV, padded[..16].try_into().unwrap());
    let sha_pub = sha_block(&mut g, SHA_B2, mid, padded[16..].try_into().unwrap());
    assert_eq!(digest_bytes(&sha_pub), d.pubkey_sha);
    // Message registers: the words not yet consumed, the current one first.
    for t in 0..16 {
        for k in 0..r::MSG_WORDS - t {
            g.word_reg(SHA_B1 + t, r::MSG + 2 * k, padded[t + k]);
        }
    }
    for row in SHA_B1 + 16..=SHA_B2 {
        g.word_reg(row, r::MSG, padded[16]);
    }

    // RIPEMD160
    let out = rmd_section(&mut g, &d.pubkey_sha);
    let mut h160 = [0u8; 20];
    for (i, w) in out.iter().enumerate() {
        h160[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
    }
    assert_eq!(h160, d.h160);

    // Transaction digest
    for (k, &l) in msg_limbs(msg).iter().enumerate() {
        g.reg(BIND, r::BINDV + k, l);
    }

    Ok((RowMajorMatrix::new(g.v, WIDTH), h160))
}
