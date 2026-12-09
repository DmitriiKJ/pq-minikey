//! Periodic columns: everything the verifier knows about the shape of the computation.
//!
//! Row-type selectors, round constants, message padding, rotation weights and the
//! secp256k1 window table all live here. They are public parameters, not part of the
//! committed trace: the verifier evaluates them itself, so they cost nothing in proof size.

use crate::consts::*;
use crate::ec::{entry_limbs, window_table};
use crate::layout::*;

/// Message layout of the first SHA-256 block for a minikey of `len` bytes: for each of
/// the 16 words and each 16-bit limb (lo, hi), `None` if the limb is private key material
/// and `Some(value)` if it is padding.
pub fn minikey_block_layout(len: usize) -> [[Option<u32>; 2]; 16] {
    assert!(len % 2 == 0 && len <= 54, "unsupported minikey length");
    let mut bytes = [Some(0u8); 64];
    for b in bytes.iter_mut().take(len) {
        *b = None;
    }
    bytes[len] = Some(0x80);
    let bit_len = (len as u64) * 8;
    for (i, b) in bit_len.to_be_bytes().iter().enumerate() {
        bytes[56 + i] = Some(*b);
    }
    core::array::from_fn(|w| {
        let limb = |i: usize| match (bytes[i], bytes[i + 1]) {
            (None, None) => None,
            (Some(a), Some(b)) => Some(((a as u32) << 8) | b as u32),
            _ => unreachable!("even length keeps key bytes limb-aligned"),
        };
        // lo limb = last two bytes of the big-endian word, hi limb = first two.
        [limb(4 * w + 2), limb(4 * w)]
    })
}

/// Builds all periodic columns as integers (`cols[column][row]`); negative values do not occur.
pub fn build(minikey_len: usize) -> Vec<Vec<u32>> {
    let mut cols = vec![vec![0u32; N]; p::NUM];

    // ---------------- SHA-256 ----------------
    let blocks = [SHA_A, SHA_B1, SHA_B2];
    for &start in &blocks {
        for t in 0..64 {
            let row = start + t;
            cols[p::RND][row] = 1;
            if t < 63 {
                cols[p::RND_NL][row] = 1;
            }
            if (15..63).contains(&t) {
                cols[p::SCHED][row] = 1;
            }
            cols[p::K_LO][row] = SHA_K[t] & 0xffff;
            cols[p::K_HI][row] = SHA_K[t] >> 16;
        }
        cols[p::BLK_FIRST][start] = 1;
        cols[p::FIN][start + 64] = 1;
    }
    cols[p::IV_FIRST][SHA_A] = 1;
    cols[p::IV_FIRST][SHA_B1] = 1;
    cols[p::FIN_SK][FIN_A] = 1;
    cols[p::FIN_CHAIN][FIN_B1] = 1;
    cols[p::FIN_RMD][FIN_B2] = 1;

    // Block A: the minikey is free witness, the padding is fixed.
    for (t, limbs) in minikey_block_layout(minikey_len).iter().enumerate() {
        let row = SHA_A + t;
        if let Some(v) = limbs[0] {
            cols[p::WFIX_LO][row] = 1;
            cols[p::WVAL_LO][row] = v;
        }
        if let Some(v) = limbs[1] {
            cols[p::WFIX_HI][row] = 1;
            cols[p::WVAL_HI][row] = v;
        }
    }
    // Block B1: all 16 words come from the public key registers.
    for t in 0..16 {
        cols[p::WREG][SHA_B1 + t] = 1;
    }
    for row in SHA_B1 + 16..=FIN_B1 {
        cols[p::MSG_KEEP][row] = 1;
    }
    // Block B2: last key byte and 0x80 from the register, then zeros and the length (520 bits).
    cols[p::WREG][SHA_B2] = 1;
    for t in 1..16 {
        let row = SHA_B2 + t;
        cols[p::WFIX_LO][row] = 1;
        cols[p::WFIX_HI][row] = 1;
        if t == 15 {
            cols[p::WVAL_LO][row] = 65 * 8;
        }
    }

    // ---------------- EC ----------------
    let table = window_table();
    for (i, entries) in table.iter().enumerate() {
        let row = EC0 + ROWS_PER_ADD * i;
        cols[p::EW][row] = 1;
        // A 24-bit chunk of the scalar is six windows; the last chunk has only four.
        let boundary = i % 6 == 5 || i == NUM_ADDS - 1;
        cols[if boundary { p::SKB } else { p::E1NB }][row] = 1;
        for m in 0..3 {
            cols[p::EM0][row + 3 * m] = 1;
            cols[p::EM1][row + 3 * m + 1] = 1;
            cols[p::ERED + 2 * m][row + 3 * m + 1] = 1;
            cols[p::ERED + 2 * m + 1][row + 3 * m + 2] = 1;
            cols[p::EEND + m][row + 3 * m + 2] = 1;
        }
        for k in 0..ROWS_PER_ADD {
            if k < 8 {
                cols[p::KEEP_ACC][row + k] = 1;
            }
            if (3..8).contains(&k) {
                cols[p::KEEP_LAM][row + k] = 1;
            }
            if (6..8).contains(&k) {
                cols[p::KEEP_X3][row + k] = 1;
            }
            if k >= 1 {
                cols[p::KEEP_SK][row + k] = 1;
            }
        }
        for (k, entry) in entries.iter().enumerate() {
            let limbs = entry_limbs(entry);
            for (j, &l) in limbs.iter().enumerate() {
                let c = p::TAB + k * p::TAB_ENTRY + j;
                for r in row..row + ROWS_PER_ADD {
                    cols[c][r] = l as u32;
                }
            }
        }
    }
    cols[p::EC_FIRST][EC0] = 1;
    cols[p::EO][EO] = 1;

    // ---------------- RIPEMD-160 ----------------
    for j in 0..80 {
        let row = RM0 + j;
        let round = j / 16;
        cols[p::RM][row] = 1;
        cols[p::RS + round][row] = 1;
        for (line, (order, shifts, ks)) in
            [(&RMD_RL, &RMD_SL, &RMD_KL), (&RMD_RR, &RMD_SR, &RMD_KR)].into_iter().enumerate()
        {
            let (sel, xc_lo, xc_hi, k_lo, k_hi, wlo, whi) = if line == 0 {
                (p::SELXL, p::XCL_LO, p::XCL_HI, p::KL_LO, p::KL_HI, p::WLOL, p::WHIL)
            } else {
                (p::SELXR, p::XCR_LO, p::XCR_HI, p::KR_LO, p::KR_HI, p::WLOR, p::WHIR)
            };
            let word = order[j];
            if word < 8 {
                cols[sel + word][row] = 1;
            } else {
                let c = rmd_const_word(word);
                cols[xc_lo][row] = c & 0xffff;
                cols[xc_hi][row] = c >> 16;
            }
            cols[k_lo][row] = ks[round] & 0xffff;
            cols[k_hi][row] = ks[round] >> 16;
            // Left rotation by s: bit k moves to position (k + s) mod 32.
            for k in 0..32 {
                let pos = (k + shifts[j]) % 32;
                if pos < 16 {
                    cols[wlo + k][row] = 1 << pos;
                } else {
                    cols[whi + k][row] = 1 << (pos - 16);
                }
            }
        }
    }
    cols[p::RM_FIRST][RM0] = 1;
    cols[p::RF][RF] = 1;

    cols[p::BIND][BIND] = 1;

    for row in (EC0..=EO).chain([FIN_A, FIN_B1, FIN_B2]) {
        cols[p::QROW][row] = 1;
    }
    cols
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minikey_padding() {
        let l = minikey_block_layout(30);
        assert_eq!(l[6], [None, None]);
        // Word 7: two key bytes, then 0x80 0x00.
        assert_eq!(l[7], [Some(0x8000), None]);
        assert_eq!(l[8], [Some(0), Some(0)]);
        assert_eq!(l[15], [Some(240), Some(0)]);
        let l = minikey_block_layout(22);
        assert_eq!(l[5], [Some(0x8000), None]);
        assert_eq!(l[15], [Some(176), Some(0)]);
    }
}
