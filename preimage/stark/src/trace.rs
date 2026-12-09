//! Witness generation: fills the execution trace for a given minikey and transaction digest.

use minikey_stark::consts::{SHA_IV, SHA_K};
use p3_field::Field;
use p3_matrix::dense::RowMajorMatrix;
use sha2::{Digest, Sha256};

use crate::layout::*;

/// The two minikey lengths that exist.
pub fn is_valid_length(len: usize) -> bool {
    len == 30 || len == 22
}

struct Grid<F> {
    v: Vec<F>,
}

impl<F: Field> Grid<F> {
    /// Writes the low `n` bits of `val`, least significant first.
    fn bits(&mut self, row: usize, off: usize, n: usize, val: u64) {
        debug_assert!(off + n <= b::NUM && val >> n == 0);
        for i in 0..n {
            self.v[row * WIDTH + off + i] = F::from_bool((val >> i) & 1 == 1);
        }
    }
    fn reg(&mut self, row: usize, off: usize, val: u64) {
        debug_assert!(off < r::NUM);
        self.v[row * WIDTH + b::NUM + off] = F::from_u64(val);
    }
}

fn lo(w: u32) -> u64 {
    (w & 0xffff) as u64
}
fn hi(w: u32) -> u64 {
    (w >> 16) as u64
}

/// Adds limb-wise and returns (result, carry out of lo, carry out of hi).
fn add_limbs(lo_terms: &[u64], hi_terms: &[u64]) -> (u32, u64, u64) {
    let lo_sum: u64 = lo_terms.iter().sum();
    let c_lo = lo_sum >> 16;
    let hi_sum: u64 = hi_terms.iter().sum::<u64>() + c_lo;
    let c_hi = hi_sum >> 16;
    (((lo_sum & 0xffff) | ((hi_sum & 0xffff) << 16)) as u32, c_lo, c_hi)
}

fn limbs_be(bytes: &[u8; 32]) -> [u64; 16] {
    core::array::from_fn(|k| ((bytes[2 * k] as u64) << 8) | bytes[2 * k + 1] as u64)
}

/// Public values for a statement, in the order the AIR expects them.
pub fn public_values<F: Field>(sk: &[u8; 32], msg: &[u8; 32]) -> Vec<F> {
    let mut out = Vec::with_capacity(NUM_PUBLIC);
    for word in sk.chunks(4) {
        let w = u32::from_be_bytes(word.try_into().unwrap());
        out.push(F::from_u64(lo(w)));
        out.push(F::from_u64(hi(w)));
    }
    out.extend(limbs_be(msg).iter().map(|&l| F::from_u64(l)));
    out
}

/// Builds the trace. Returns the trace and the private key the minikey hashes to, or
/// `None` if the minikey does not have one of the two valid lengths.
pub fn generate<F: Field>(minikey: &[u8], msg: &[u8; 32]) -> Option<(RowMajorMatrix<F>, [u8; 32])> {
    if !is_valid_length(minikey.len()) {
        return None;
    }
    let mut g = Grid { v: F::zero_vec(N * WIDTH) };

    // One padded block.
    let mut block = [0u8; 64];
    block[..minikey.len()].copy_from_slice(minikey);
    block[minikey.len()] = 0x80;
    block[56..].copy_from_slice(&(minikey.len() as u64 * 8).to_be_bytes());
    let mut w = [0u32; 64];
    for (t, word) in block.chunks(4).enumerate() {
        w[t] = u32::from_be_bytes(word.try_into().unwrap());
    }
    for t in 16..64 {
        let s0 = w[t - 15].rotate_right(7) ^ w[t - 15].rotate_right(18) ^ (w[t - 15] >> 3);
        let s1 = w[t - 2].rotate_right(17) ^ w[t - 2].rotate_right(19) ^ (w[t - 2] >> 10);
        w[t] = w[t - 16].wrapping_add(s0).wrapping_add(w[t - 7]).wrapping_add(s1);
    }

    let mut st = SHA_IV;
    // pend[k] = what has been accumulated so far for schedule word t + k, as (lo, hi) sums.
    let mut pend = [[0u64; 2]; 16];
    for t in 0..ROUNDS {
        let [a, b_, c, d, e, f, gg, h] = st;
        let ch = (e & f) ^ (!e & gg);
        let maj = (a & b_) ^ (a & c) ^ (b_ & c);
        for (off, word) in [(b::A, a), (b::B, b_), (b::E, e), (b::F, f), (b::W, w[t])] {
            g.bits(t, off, 32, word as u64);
        }
        for (off, word) in [(r::C, c), (r::D, d), (r::G, gg), (r::H, h), (r::MAJ, maj), (r::CH, ch)] {
            g.reg(t, off, lo(word));
            g.reg(t, off + 1, hi(word));
        }
        for k in 1..=15 {
            g.reg(t, r::PEND + 2 * (k - 1), pend[k][0]);
            g.reg(t, r::PEND + 2 * (k - 1) + 1, pend[k][1]);
        }

        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let k = SHA_K[t];
        let (a_new, ca_lo, ca_hi) = add_limbs(
            &[lo(h), lo(s1), lo(ch), lo(k), lo(w[t]), lo(s0), lo(maj)],
            &[hi(h), hi(s1), hi(ch), hi(k), hi(w[t]), hi(s0), hi(maj)],
        );
        let (e_new, ce_lo, ce_hi) = add_limbs(
            &[lo(d), lo(h), lo(s1), lo(ch), lo(k), lo(w[t])],
            &[hi(d), hi(h), hi(s1), hi(ch), hi(k), hi(w[t])],
        );
        g.bits(t, b::CA_LO, 3, ca_lo);
        g.bits(t, b::CA_HI, 3, ca_hi);
        g.bits(t, b::CE_LO, 3, ce_lo);
        g.bits(t, b::CE_HI, 3, ce_hi);

        if (15..63).contains(&t) {
            let (next_w, cw_lo, cw_hi) = add_limbs(&[pend[1][0]], &[pend[1][1]]);
            assert_eq!(next_w, w[t + 1], "schedule accumulator out of sync");
            g.bits(t, b::CW_LO, 2, cw_lo);
            g.bits(t, b::CW_HI, 2, cw_hi);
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

    // Row FIN: the new a and e, and the carries of digest = IV + final state.
    g.bits(FIN, b::A, 32, st[0] as u64);
    g.bits(FIN, b::E, 32, st[4] as u64);
    let mut sk = [0u8; 32];
    for i in 0..8 {
        let (word, c0, c1) = add_limbs(&[lo(SHA_IV[i]), lo(st[i])], &[hi(SHA_IV[i]), hi(st[i])]);
        sk[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
        g.bits(FIN, b::FC + 2 * i, 1, c0);
        g.bits(FIN, b::FC + 2 * i + 1, 1, c1);
    }
    assert_eq!(sk, <[u8; 32]>::from(Sha256::digest(minikey)));

    for (k, &l) in limbs_be(msg).iter().enumerate() {
        g.reg(BIND, r::BINDV + k, l);
    }

    Some((RowMajorMatrix::new(g.v, WIDTH), sk))
}
